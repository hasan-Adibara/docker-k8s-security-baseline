#!/usr/bin/env python3
# LAB-ONLY. Offline container/K8s baseline verifier -- no cluster, no API server, no network.
# Scope: proves the README thesis (a baseline control never verified against live state is a wish)
#        by diffing documented baseline claims against embedded "live state" fixtures.
# What it proves:
#   1. Node sysctl drift: baseline says unprivileged_bpf_disabled=2; live kernel lacks the key entirely.
#   2. PSA mode confusion: namespace labeled enforce, but PSA runs warn-only -- privileged pods still schedule.
#   3. Privilege-grant persistence: a "temporary" cluster-admin ClusterRoleBinding 428 days old, no expiry.
#   4. Pod spec drift: the deployed securityContext is missing readOnlyRootFilesystem + cap drop.
#   5. Token automount: serviceAccountName set, automountServiceAccountToken not disabled.
# Expected output (verified): five controls each printing LIVE vs BASELINE and VERDICT,
#   then "SUMMARY: 5 controls checked, 0 pass, 5 fail -- the checklist was green anyway."
BASELINE = {
    "sysctl.kernel.unprivileged_bpf_disabled": "2",
    "psa.default_mode": "enforce",
    "clusterrolebinding.max_age_days": 0,
    "pod.readOnlyRootFilesystem": "true",
    "pod.automountServiceAccountToken": "false",
}

LIVE_NODE_SYSCTL = {
    # /proc/sys listing from the audited node: the key does not exist on this kernel
    "kernel.kptr_restrict": "1",
    "kernel.yama.ptrace_scope": "1",
    "net.core.bpf_jit_harden": "1",
}

LIVE_PSA = {
    "prod": {"mode": "warn", "labels": {"pod-security.kubernetes.io/enforce": "privileged"}},
}

LIVE_BINDINGS = [
    {"name": "debug-sa-cluster-admin", "role": "cluster-admin",
     "subject": "system:serviceaccount:prod:debug-sa", "age_days": 428, "expiry": None},
]

LIVE_POD_SPEC = {
    "name": "app-7d9f", "namespace": "prod", "serviceAccountName": "app-sa",
    "securityContext": {"runAsNonRoot": "true", "runAsUser": "10001",
                        "allowPrivilegeEscalation": "false"},
    "automountServiceAccountToken": None,  # field absent from the merged spec
}


def check(label, live, want, note):
    verdict = "PASS" if live == want else "FAIL"
    print("  [%s] %s" % (verdict, label))
    print("       live: %s" % (live if live is not None else "<absent>"))
    print("       baseline: %s -- %s" % (want, note))
    return verdict


def main():
    print("== Baseline vs live state (embedded fixtures, nothing queried) ==")
    results = []

    # 1. node sysctl
    live = LIVE_NODE_SYSCTL.get("kernel.unprivileged_bpf_disabled")
    results.append(check("node sysctl unprivileged_bpf_disabled",
                         live, BASELINE["sysctl.kernel.unprivileged_bpf_disabled"],
                         "key missing on this kernel; the sysctl line was a no-op"))

    # 2. PSA mode vs namespace label
    psa = LIVE_PSA["prod"]
    effective = "enforce" if psa["mode"] == "enforce" else psa["mode"]
    results.append(check("PSA enforcement for namespace prod",
                         effective, BASELINE["psa.default_mode"],
                         "warn-only + enforce:privileged label = privileged pods still schedule"))

    # 3. cluster-admin binding age
    b = LIVE_BINDINGS[0]
    results.append(check("cluster-admin ClusterRoleBinding '%s'" % b["name"],
                         "%d days, expiry=%s" % (b["age_days"], b["expiry"]),
                         "age <= 0 days, expiry set",
                         "'temporary' break-glass grant, 428 days old"))

    # 4. pod securityContext completeness
    sc = LIVE_POD_SPEC["securityContext"]
    missing = [k for k in ("readOnlyRootFilesystem", "capabilities") if k not in sc]
    results.append(check("pod securityContext completeness (%s)" % LIVE_POD_SPEC["name"],
                         "missing: %s" % (", ".join(missing) if missing else "none"),
                         "readOnlyRootFilesystem=true, capabilities.drop=ALL",
                         "Helm bump silently dropped two fields"))

    # 5. token automount
    am = LIVE_POD_SPEC["automountServiceAccountToken"]
    results.append(check("automountServiceAccountToken (%s)" % LIVE_POD_SPEC["serviceAccountName"],
                         am, BASELINE["pod.automountServiceAccountToken"],
                         "SA token mounted by default; workload never proved it needs one"))

    fails = results.count("FAIL")
    print("\nSUMMARY: %d controls checked, %d pass, %d fail -- the checklist was green anyway."
          % (len(results), len(results) - fails, fails))


if __name__ == "__main__":
    main()
