# k8scan - Kubernetes manifest security scanner

A static analyser that reads Kubernetes YAML and reports security misconfigurations,
with severities, remediation advice, and JSON / SARIF output for CI.

## Run

    pip install pyyaml
    python k8scan.py samples/                     # text report
    python k8scan.py deploy.yaml --format json
    python k8scan.py samples/ --fail-on high --format sarif > results.sarif
    python -m unittest discover -s tests          # 19 tests

Exit code is 1 if any finding is at or above `--fail-on` (default `high`), so it drops into CI.

## Checks

| ID | Severity | Check |
|----|----------|-------|
| K8S001 | Critical | Privileged container |
| K8S002 | High | hostNetwork / hostPID / hostIPC |
| K8S003 | High | hostPath volumes |
| K8S004 | Medium | Container may run as root |
| K8S005 | Medium | allowPrivilegeEscalation not disabled (K8s default is true) |
| K8S006 | High | Dangerous capabilities (ALL, SYS_ADMIN, NET_ADMIN, ...) |
| K8S007 | Low | Writable root filesystem |
| K8S008 | Medium | Missing CPU / memory limits |
| K8S009 | Medium | Untagged or `:latest` image (registry ports handled correctly) |
| K8S010 | High | Plaintext secrets in env vars |

## Design notes

- **Rule registry.** Checks are small functions registered with `@rule(...)`. Adding one never touches the engine; duplicate IDs are rejected.
- **Workload normalisation.** Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob nest the pod spec at different depths. `extract_workload` hides that so each rule is written once. Init containers are checked too.
- **Inheritance.** Pod-level `securityContext` is honoured when a container does not override it (K8S004).
- **Concurrency with deterministic output.** Files are scanned in a thread pool, then findings are sorted (severity, file, resource, rule), so output is identical for any worker count (tested).
- **Untrusted input.** `yaml.safe_load_all` only. Malformed YAML or unreadable files produce a warning, not a crash.
- **Output.** Text, JSON, or SARIF 2.1.0.

## Limitations

Static checks only: no Helm/Kustomize rendering, no cluster state, no admission control, and
no handling of YAML anchors beyond what PyYAML resolves. Rules are a pragmatic subset of the
Pod Security Standards, not a full benchmark.
