# Docker and Kubernetes security baseline: a control you have never verified against the running cluster is a wish

`kernel.unprivileged_bpf_disabled=2` was written into the baseline. The running kernel silently ignored it, because the parameter does not exist there. The audit box was ticked anyway. I have hit this pattern on hardened estates again and again -- and once, a PodSecurityPolicy still referenced in documentation two years after Kubernetes removed the API entirely in v1.25. The file exists, the checklist is green, and the control is fiction. That gap between what a baseline says and what the platform enforces is not an edge case; it is the normal state of every container fleet I have assessed, and it is exactly where post-exploitation lives. This baseline is built around verification of live state, not documentation of intended state.

## What the container runtime actually enforces

The first thing I do inside any container, before touching a single exploit, is establish what the sandbox will let me do after I get code execution. The checks are cheap and decisive:

```
# inside the container: am I actually confined?
id                                # uid 0? most app containers still run as root
cat /proc/1/status | grep -i cap  # CapEff -- docker default grants 14 caps incl. NET_RAW
cat /proc/self/status | grep Seccomp
capsh --print                     # which capabilities survive the drop
ls -la /var/run/docker.sock       # the classic host compromise primitive
```

The mechanics that matter: a container running with the default Docker capability set holds `CAP_NET_RAW` and `CAP_SYS_CHROOT`, and dropping to a non-root user without dropping capabilities is a cosmetic control. `docker.sock` mounted into a container is not a severity question -- any code inside that container is root on the host, full stop. Seccomp's default Docker profile blocks roughly 44 syscalls out of over 300, which is meaningfully better than nothing and meaningfully weaker than the runtime default people assume. What follows from this: the attack surface of a container is defined by three objects -- capability set, seccomp profile, and mounted sockets/volumes -- and a baseline that only talks about images has skipped the actual perimeter.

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

The fourth command is the one that decides the blast radius: a ServiceAccount with a bound token mounted into a pod is a credential the pod's code holds, and `kubectl auth can-i --list` answers what that credential authorizes inside the cluster. Pods that need no API access should run with `automountServiceAccountToken: false`, and in most fleets I assess that flag is false only in the documentation. The uncomfortable conclusion: in Kubernetes the question "what can this workload do" is answered by RBAC, and RBAC is a graph -- every ClusterRoleBinding to `cluster-admin` granted to an app's ServiceAccount "temporarily" during a debugging session is a standing privilege-escalation path that outlives the session by years.

## Privilege escalation paths that the baselines miss

The mechanisms I actually use to climb, and the baseline lines that stop each one: hostPath volume mounts (`spec.volumes[].hostPath`) turn a container into host filesystem access -- the baseline must deny hostPath via Pod Security Admission `restricted` profile; privileged pods (`privileged: true`) dispense with the fiction entirely; `CAP_SYS_ADMIN` plus cgroup release_agent tricks give root on hosts where nobody realized a capability was granted; writable `hostPath` access to `/etc/kubernetes/manifests` is static-pod persistence the control plane will itself enforce. CVE history frames the stakes honestly: CVE-2019-5736 (runc container escape via /proc/self/exe overwrite) forced runtime updates across the industry, and CVE-2021-25741 (kubelet symlink hostPath escape) showed that volume-type validation itself had bugs. Container escapes are not exotic -- they are a maintenance schedule. A fleet that does not track runc/containerd advisory feeds is running escape bugs as unmanaged inventory, and its baseline is a snapshot of a moving target.

## Where the perimeter actually moved

What all of this changes is simple but uncomfortable: on a container host, root in a container is no longer the edge, the runtime configuration is. The kernel-side controls that decide the climb: `/proc/sys/kernel/kptr_restrict`, `/proc/sys/kernel/yama/ptrace_scope`, `/proc/sys/kernel/unprivileged_bpf_disabled`, and `net.core.bpf_jit_harden=1` on the node -- keys a container baseline must specify for the NODE, not the pod, because the node's sysctl state is what the escapee lands in. CIS Docker Benchmark and CIS Kubernetes Benchmark sections map to exactly these layers, but the mapping is worthless without the verification step.

And the effect defenders consistently miss: hardening does not reduce the number of incidents, it relocates them. A hardened cluster pushes the attacker to the CI system that builds its images, the registry that stores them, or the GitOps repo that deploys them. A baseline only pays off when the adjacent systems are covered too.

## Verification is the control

The last failure mode is verification, and it is the one I exploit most reliably. Baselines are applied by automation, drifted by upgrades, and never re-read: a node reboot that resets a sysctl, an operator upgrade that re-enables the legacy `--allow-privileged` admission path, a Helm bump that silently drops the securityContext block. I once watched a cluster upgrade rewrite a NetworkPolicy in a way the platform team described as "unrelated to security" -- nothing malicious, nothing reported, simply a field dropped in a YAML merge. The audit that re-verified the baseline was the only thing standing between that drift and an exposed database port. The live assertions the baseline ships with:

```
# API server flags that should never regress
kubectl -n kube-system get pod -l component=kube-apiserver -o yaml | \
  grep -E "enable-admission-plugins|authorization-mode|audit-log-path"
# anonymous auth must be off; RBAC must be on
# audit policy must exist and log RequestResponse for secrets access
kubectl get clusterrolebinding -o json | \
  jq -r '.items[] | select(.roleRef.name=="cluster-admin") | .metadata.name'
```

The audit telemetry that turns the baseline into detection: Kubernetes audit events for `pod/exec` and `pod/attach` against production namespaces (any occurrence outside a runbook is signal); API server audit `responseStatus.code` of 403 spikes from a single ServiceAccount (RBAC probing in progress); Sysmon/falco on nodes catching `runtime.sock` or `docker.sock` access from a container process; and a honey-ServiceAccount with zero legitimate use -- any `TokenRequest` against it is a live compromise signal. Falco rules keyed on container-launched processes writing to `/etc` or reading `shadow` close the gap the API server cannot see.

| Signal | Telemetry source | Meaning | Noise |
|---|---|---|---|
| pod/exec in prod namespace | K8s audit policy, verb=exec | Interactive intrusion or ops drift | low |
| 403 burst from one SA | audit responseStatus | RBAC enumeration | low |
| SA token used off-node | token bound-audience mismatch | Stolen workload credential | very low |
| docker.sock read in container | falco rule, syscall=connect | Escape attempt in motion | none |
| privileged pod created | audit: pods create with privileged:true | Persistence staging | low |

One admission about the fleet pattern I meet repeatedly: the "temporary" ClusterRoleBinding -- created during an incident at 3 a.m., granted `cluster-admin` to a debugging ServiceAccount, never removed. I have found bindings like that fourteen months old. Nobody noticed because nothing alerts on privilege grant events, only on privilege use -- and the grants are the persistence, not the use. A baseline that logs privilege use but not privilege grant is watching the door after the keys were copied. The remediation costs one alert rule; the absence of it costs the cluster.

If you take one thing from this: a hardening control you have never verified against the running cluster is not a control, it is a wish -- and attackers do not exploit wishes, they exploit the gap between them and the runtime.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
