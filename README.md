# Docker and Kubernetes security baseline: a control you have never verified against the running cluster is a wish

`kernel.unprivileged_bpf_disabled=2` was written into the baseline. The running kernel silently ignored it, because the parameter does not exist there. The audit box was ticked anyway. I have hit this pattern on hardened estates again and again -- and once, a PodSecurityPolicy still referenced two years after Kubernetes removed the API entirely in v1.25. The file exists, the checklist is green, and the control is fiction. The gap between what a baseline says and what the platform enforces is the normal state of every container fleet I have assessed, and it is exactly where post-exploitation lives. This baseline is built around live state, not intended state.

## What the container runtime actually enforces

Before touching a single exploit inside any container, I establish what the sandbox will let me do after code execution. The checks are cheap and decisive:

```
# inside the container: am I actually confined?
id                                # uid 0? most app containers still run as root
cat /proc/1/status | grep -i cap  # CapEff -- docker default grants 14 caps incl. NET_RAW
cat /proc/self/status | grep Seccomp
capsh --print                     # which capabilities survive the drop
ls -la /var/run/docker.sock       # the classic host compromise primitive
```

The mechanics that matter: a container running with the default Docker capability set holds `CAP_NET_RAW` and `CAP_SYS_CHROOT`, and dropping to a non-root user without dropping capabilities is a cosmetic control. `docker.sock` mounted into a container is not a severity question -- any code inside that container is root on the host, full stop. Seccomp's default Docker profile blocks roughly 44 syscalls out of over 300, meaningfully better than nothing and meaningfully weaker than the runtime default people assume. What follows: the attack surface of a container is defined by three objects -- capability set, seccomp profile, and mounted sockets/volumes -- and a baseline that only talks about images has skipped the actual perimeter.

## The four rings

The model I use to keep privilege assessment honest in container estates is what I call the four rings: ring one is the process inside the container, ring two is the node kernel, ring three is the cluster control plane, ring four is the cloud tenant the cluster sits in -- every finding belongs to exactly one ring, every escalation is a move between adjacent rings, and confusing the rings is how both attackers and defenders waste their effort. It prices controls correctly: a capability drop is a ring-one-to-ring-two barrier, and it is worth nothing if the pod mounts `hostPath /` -- the barrier was bypassed, not broken, and auditors who score the capability drop without checking the volumes have priced a door in a wall that no longer exists. It orders post-exploitation: the root question is "which ring am I actually confined to," and the honest answer requires checking capabilities, seccomp, volumes, and the RBAC graph before any exploit is chosen -- the cheapest climb is almost always RBAC within ring three rather than a kernel escape. When I assess a fleet, every finding in my report carries its ring number, because remediation owners are organized by ring.

## The pod spec is the perimeter document

On Kubernetes, the equivalent live check reads the effective pod context, not the Helm chart's claim:

```
# what the API server will actually run
kubectl get pod app-7d9f --namespace prod -o jsonpath='{.spec.containers[*].securityContext}'
kubectl get pod app-7d9f --namespace prod -o jsonpath='{.spec.serviceAccountName}'
kubectl auth can-i --list --as=system:serviceaccount:prod:app-sa -n prod

# baseline securityContext every production pod should carry
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: ["ALL"] }
  seccompProfile: { type: RuntimeDefault }
```

The fourth command is the one that decides the blast radius: a ServiceAccount with a bound token mounted into a pod is a credential the pod's code holds, and `kubectl auth can-i --list` answers what that credential authorizes inside the cluster. Pods that need no API access should run with `automountServiceAccountToken: false`, and in most fleets that flag is false only in the documentation. The uncomfortable conclusion: in Kubernetes "what can this workload do" is answered by RBAC, and RBAC is a graph -- every ClusterRoleBinding to `cluster-admin` granted to an app's ServiceAccount "temporarily" during a debugging session is a standing privilege-escalation path that outlives the session by years.

## Privilege escalation paths that the baselines miss

The mechanisms I actually use to climb, and the baseline lines that stop each one: hostPath volume mounts (`spec.volumes[].hostPath`) turn a container into host filesystem access -- the baseline must deny hostPath via Pod Security Admission `restricted` profile; privileged pods (`privileged: true`) dispense with the fiction entirely; `CAP_SYS_ADMIN` plus cgroup release_agent tricks give root on hosts where nobody realized a capability was granted; writable `hostPath` access to `/etc/kubernetes/manifests` is static-pod persistence the control plane will itself enforce. CVE history frames the stakes: CVE-2019-5736 (runc escape via /proc/self/exe overwrite) forced runtime updates across the industry, and CVE-2021-25741 (kubelet symlink hostPath escape) showed that volume-type validation itself had bugs. Container escapes are not exotic -- they are a maintenance schedule. A fleet that does not track runc/containerd advisory feeds is running escape bugs as unmanaged inventory, and its baseline is a snapshot of a moving target.

## The operator decision path with a foothold in one pod

Code execution in one pod starts a decision tree, and its forks are where assessments are won. Fork one: escape to the node, or move within the cluster? The tempting option is the escape -- the impressive headline every CTF trains. It is the wrong turn in real estates: a kernel escape is loud, exploit-gated, and usually unnecessary, because the pod's ServiceAccount frequently already holds ring-three permissions that make ring two irrelevant -- `create pods` in a namespace, or `get secrets`, is a climb via API server that no EDR on the node will ever see. The right first move is `kubectl auth can-i --list` with the mounted token, and only when RBAC is genuinely closed do you price the kernel escape. Fork two: given an SA token, use it from the pod or exfiltrate it? The tempting option is exfiltration -- the token works anywhere. Wrong turn: projected tokens are audience- and time-bound, the request is logged, and a token used from an unexpected network location is one of the cleanest detections in the estate. The right move is using it in place, through the API server the pod already talks to. Fork three: persistence now or later? A privileged static pod is a high-signal audit event on a monitored cluster; the quieter persistence is a CronJob running as the existing SA with the existing spec, which looks like the workload's own scheduled maintenance. The unifying rule: the cheapest quiet ring-move beats the loudest impressive one, and the tempting options in all three forks are the impressive ones.

## Where the perimeter actually moved

What all of this changes is simple but uncomfortable: on a container host, root in a container is no longer the edge, the runtime configuration is. The kernel-side controls that decide the climb: `/proc/sys/kernel/kptr_restrict`, `/proc/sys/kernel/yama/ptrace_scope`, `/proc/sys/kernel/unprivileged_bpf_disabled`, and `net.core.bpf_jit_harden=1` on the node -- keys a container baseline must specify for the NODE, not the pod, because the node's sysctl state is what the escapee lands in. CIS Docker and Kubernetes Benchmark sections map to exactly these layers, but the mapping is worthless without the verification step.

And the effect defenders consistently miss: hardening does not reduce the number of incidents, it relocates them -- a hardened cluster pushes the attacker to the CI system that builds its images, the registry that stores them, or the GitOps repo that deploys them, so a baseline only pays off when the adjacent systems are covered too.

## Verification is the control

The last failure mode is verification, and it is the one I exploit most reliably. Baselines are applied by automation, drifted by upgrades, and never re-read: a node reboot that resets a sysctl, an operator upgrade that re-enables the legacy `--allow-privileged` admission path, a Helm bump that silently drops the securityContext block. I once watched an upgrade rewrite a NetworkPolicy -- nothing malicious, simply a field dropped in a YAML merge. The live assertions the baseline ships with:

```
# API server flags that should never regress
kubectl -n kube-system get pod -l component=kube-apiserver -o yaml | \
  grep -E "enable-admission-plugins|authorization-mode|audit-log-path"
# anonymous auth must be off; RBAC must be on
# audit policy must exist and log RequestResponse for secrets access
kubectl get clusterrolebinding -o json | \
  jq -r '.items[] | select(.roleRef.name=="cluster-admin") | .metadata.name'
```

The audit telemetry that turns the baseline into detection: Kubernetes audit events for `pod/exec` and `pod/attach` against production namespaces (any occurrence outside a runbook is signal); audit `responseStatus.code` 403 spikes from a single ServiceAccount (RBAC probing); falco on nodes catching `docker.sock` access from a container process; and a honey-ServiceAccount with zero legitimate use -- any `TokenRequest` against it is a live compromise signal. Falco rules keyed on container-launched processes writing to `/etc` or reading `shadow` close the gap the API server cannot see.

| Signal | Telemetry source | Meaning | Noise |
|---|---|---|---|
| pod/exec in prod namespace | K8s audit policy, verb=exec | Interactive intrusion or ops drift | low |
| 403 burst from one SA | audit responseStatus | RBAC enumeration | low |
| SA token used off-node | token bound-audience mismatch | Stolen workload credential | very low |
| docker.sock read in container | falco rule, syscall=connect | Escape attempt in motion | none |
| privileged pod created | audit: pods create with privileged:true | Persistence staging | low |

## Cost accounting: what each climb costs in log lines

The four rings price out in audit noise, and the pricing explains operator behavior. Staying in ring one costs almost nothing detectable -- a process reading its own `/proc` is what processes do. Moving inside ring three through the API server costs one audit event per request: every `can-i`, every `get secrets`, every pod creation lands in the audit log with the SA's username and source IP. The arithmetic is the detection opportunity: an attacker enumerating RBAC across 200 resources generates 200 SelfSubjectAccessReview events in minutes, and a burst of 403s from one SA is a signature with almost no legitimate counterpart. Ring-two moves are the loudest: a kernel escape touches the syscall telemetry the node's falco/eBPF sensors exist for. The quietest dangerous step in the whole estate is the one nobody logs by default: reading a mounted ServiceAccount token from disk -- it is a file read, visible only if falco-class sensors watch for it. The defense priority therefore writes itself: audit-policy coverage of ring three, eBPF coverage of the token-file read, and an alert on privilege grants, not just privilege use.

One admission about the fleet pattern I meet repeatedly: the "temporary" ClusterRoleBinding -- created during an incident at 3 a.m., granted `cluster-admin` to a debugging ServiceAccount, never removed. I have found bindings like that fourteen months old. Nothing alerts on privilege grant events, only on privilege use -- and the grants are the persistence, not the use. A baseline that logs privilege use but not privilege grant is watching the door after the keys were copied. The remediation costs one alert rule; the absence of it costs the cluster.

## Failure modes and how they announce themselves

Failure one: `kubectl auth can-i --list` shows nothing useful, and the operator concludes the SA is harmless. Wrong turn twice over: `can-i --list` only enumerates permissions in the current namespace by default, and it does not surface non-resource URLs or subresource permissions. The right check is `kubectl auth can-i --list -n <every namespace that matters>` plus explicit probes (`can-i create pods --all-namespaces`), because "no permissions here" and "no permissions" are different findings. Failure two: Pod Security Admission appears enforced, but privileged pods still schedule. Cause: PSA is in `warn`/`audit` mode only, or the namespace label says `privileged` -- enforcement levels and feedback modes are separate fields, and a warn-only configuration generates events nobody reads. The tell is `pod-security.kubernetes.io/audit` warnings on every deploy. Failure three: the falco sensor is installed but silent -- the eBPF probe failed to load on a kernel newer than the sensor build, and the pod logs "loaded" while watching nothing. The right recovery is triggering a control event (a deliberate `/etc/shadow` read in a canary container) and confirming the alert fires end-to-end. Failure four, the classic: the baseline script exits zero on the air-gapped audit host because `kubectl` cannot reach the API server, and the wrapper's `|| true` swallowed the error. The audit report shows green across the board for a cluster that was never checked. Every one of these failures produces a passing checklist, which is why the baseline's first line must be an assertion that verification actually ran.

If you take one thing from this: a hardening control you have never verified against the running cluster is not a control, it is a wish -- and attackers do not exploit wishes, they exploit the gap between them and the runtime.

## The dialectic: the strongest defense, stated honestly

The strongest container baseline I have reviewed: pods run as non-root with a read-only root filesystem, every capability dropped except explicit ones, seccomp set to RuntimeDefault or stricter, no service account token mounted unless a workload proves it needs one, NetworkPolicies default-deny on every namespace, admission control enforcing image signatures, pinned digests, and restricted pod specs, images built from distroless bases in a hardened pipeline, and the kubelet protected by webhook authorization with anonymous auth off.

The bypass evolution, each rung from real engagements. Capability discipline dies to the operator exception: the debug pod someone ran with `privileged: true` in a break-glass namespace that quietly became permanent, because break-glass without expiry is just privilege. Admission control dies to the path around it: the `kubectl exec` that needs no admission, the node-level Docker socket a CI runner holds, or the GitOps repo where a compromised committer is the admission control. Where it genuinely holds: against a compromised workload trying to escalate inside its own pod.

## End-to-end trace: one exposed dashboard, from anonymous access to node shell

Follow one artifact: a Kubernetes dashboard reachable from the internet, and its first hour.

1. Foothold. The attacker finds the dashboard on a nonstandard port via certificate-transparency scan and logs in with an anonymous-enabled or token-free path.
2. Enumeration. The dashboard's service account lists pods, secrets, and nodes in its permitted namespace; one secret is a database credential, another a pull secret for the private registry.
3. Pivot. The attacker creates a pod in that namespace with `hostPath: /` mounted and privileged true -- the admission policy covers the app namespaces but not this one. Transition: a pod spec becomes node-level access.
4. Node capture. From inside the pod, the attacker reads the node's kubelet credentials, SSH keys, and the cloud metadata endpoint, harvesting the instance role token.
5. Persistence. The attacker creates a ClusterRoleBinding for a service account that looks like a monitoring helper, and a CronJob that re-applies it nightly. Transition: compromise survives remediation.
6. Exit. The attacker exfiltrates the registry credentials and harvested tokens over the cluster's normal egress.

The audit lesson: the admission policy covered the app namespaces but not the dashboard's, so one namespace label gap turned an anonymous dashboard into node-level access; the fix is policy coverage asserted per namespace, not per cluster.

## Actor tiers: the same cluster, three opponents

Script kiddie: scans for exposed dashboards and kubelets, runs kube-hunter, and pulls the first secret they can list.

Organized intrusion set: starts from a compromised CI credential or a leaked pull secret, lands in one namespace, and moves only through roles the workflows already hold -- a service account here, a node's metadata there, over weeks.

Advanced actor: never touches the API server from outside.

## Detection engineering artifact: Sigma for the privileged pod outside policy

The control that catches hop 3: alert on any pod spec requesting privileged, hostPath, or hostNetwork whose namespace is not an allowlisted one. In Sigma:

```yaml
title: Privileged Pod Created Outside Allowlisted Namespace
status: experimental
logsource:
category: k8s_audit
service: kube-apiserver
detection:
selection:
verb: create
objectRef.resource: pods
condition: selection and requestObject.spec.privileged=true and not objectRef.namespace in allowlist
falsepositives:
- sanctioned debug tooling in the break-glass namespace
level: high
```

False-positive budget, argued honestly: a raw spec alert drowns in legitimate platform workloads -- observability agents and CNI components are privileged by design; in one cluster I measured a hundred events a day before allowlisting. The rule and the remediation for the visibility gap that let hop 3 happen are the same purchase.

## What I would hunt next

Three surfaces this topic implies. The exception inventory: every privileged pod, hostPath mount, and mounted service-account token across the cluster, each with a named owner and expiry -- the exceptions are the cluster's real security posture. And the node egress baseline: what a compromised pod can reach from a node -- metadata endpoints, kubelet ports, internal registries -- measured, not assumed. The pod spec is the visible promise; hunt the exceptions around it.

## Proof of concept

The companion POC (`v5-poc/docker-k8s-security-baseline-poc.py`) is a lab-only, offline baseline verifier: no cluster, no API server, no network. It diffs five documented baseline controls against embedded live-state fixtures and returns a verdict per control; no cluster is contacted at any point. The fixtures reproduce the README's drift patterns: the node kernel where `kernel.unprivileged_bpf_disabled` does not exist as a key at all (the baseline line was a no-op), the namespace where PSA runs in warn-only mode under an `enforce: privileged` label so privileged pods still schedule, the "temporary" break-glass ClusterRoleBinding to cluster-admin now 428 days old with no expiry, the Helm-merged securityContext that silently lost `readOnlyRootFilesystem` and the capability drop, and the ServiceAccount token mounted by default because `automountServiceAccountToken` was never set. Verified output:

```
[FAIL] node sysctl unprivileged_bpf_disabled      live: <absent>
[FAIL] PSA enforcement for namespace prod         live: warn
[FAIL] cluster-admin ClusterRoleBinding ...       live: 428 days, expiry=None
[FAIL] pod securityContext completeness (app-7d9f) live: missing: readOnlyRootFilesystem, capabilities
[FAIL] automountServiceAccountToken (app-sa)      live: <absent>
SUMMARY: 5 controls checked, 0 pass, 5 fail -- the checklist was green anyway.
```

## The lab

The companion lab (`v5-lab/docker-k8s-security-baseline-lab.yml`) runs the same five checks in about five minutes with no cluster access: verify Python, run `python v5-poc/docker-k8s-security-baseline-poc.py`, and read each [FAIL] verdict's live-versus-baseline diff against the expected-output block. An optional live variant re-runs the checks against a cluster you own -- `kubectl auth can-i --list` as the workload's ServiceAccount and a `jq` filter listing every cluster-admin binding -- and diffs the answers against the baseline document. Nothing to tear down -- the script is read-only and writes no files.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
