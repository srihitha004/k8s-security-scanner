#!/usr/bin/env python3
"""k8scan - a static security scanner for Kubernetes manifests.

Design
------
* Rule registry: each check is a small function registered with @rule(...).
  Adding a check never touches the engine.
* Workload normalisation: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet,
  Job and CronJob all nest the pod spec at different depths. `extract_pod_spec`
  hides that so rules are written once against a uniform (pod_spec, containers) view.
* Concurrent scanning: files are parsed and checked in a thread pool; results
  are sorted afterwards so output is deterministic.
* Safe parsing: yaml.safe_load_all only (never yaml.load) because manifests are
  untrusted input.
* Output: human text, JSON, or SARIF 2.1.0 (for GitHub code scanning etc.).
* CI friendly: exit code 1 when any finding is at/above --fail-on severity.

Usage
-----
    python k8scan.py samples/                    # scan a directory
    python k8scan.py deploy.yaml --format json
    python k8scan.py samples/ --fail-on high --format sarif > out.sarif
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Callable, Iterable, Iterator

import yaml


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.upper()]
        except KeyError:
            raise argparse.ArgumentTypeError(f"unknown severity: {value}")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    file: str
    resource: str          # e.g. "Deployment/web"
    container: str | None  # None for pod-level findings
    message: str
    remediation: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass
class Workload:
    """Uniform view of any pod-bearing resource."""
    kind: str
    name: str
    pod_spec: dict
    file: str

    @property
    def ref(self) -> str:
        return f"{self.kind}/{self.name}"

    def containers(self) -> Iterator[dict]:
        for key in ("containers", "initContainers"):
            for c in self.pod_spec.get(key) or []:
                if isinstance(c, dict):
                    yield c


# ---------------------------------------------------------------- extraction

# kind -> path from the resource root to the pod spec
_POD_SPEC_PATHS: dict[str, tuple[str, ...]] = {
    "Pod": ("spec",),
    "Deployment": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "ReplicaSet": ("spec", "template", "spec"),
    "Job": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
}


def _dig(obj: object, path: Iterable[str]) -> dict | None:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj if isinstance(obj, dict) else None


def extract_workload(doc: object, file: str) -> Workload | None:
    if not isinstance(doc, dict):
        return None
    kind = doc.get("kind")
    path = _POD_SPEC_PATHS.get(kind)
    if not path:
        return None
    pod_spec = _dig(doc, path)
    if pod_spec is None:
        return None
    name = (doc.get("metadata") or {}).get("name", "<unnamed>")
    return Workload(kind=kind, name=str(name), pod_spec=pod_spec, file=file)


# ------------------------------------------------------------------ registry

RuleFn = Callable[[Workload], Iterator[tuple[str | None, str]]]


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str
    remediation: str
    fn: RuleFn


RULES: list[Rule] = []


def rule(rule_id: str, severity: Severity, title: str, remediation: str):
    """Register a check. The function yields (container_name_or_None, detail)."""
    def deco(fn: RuleFn) -> RuleFn:
        if any(r.id == rule_id for r in RULES):
            raise ValueError(f"duplicate rule id {rule_id}")
        RULES.append(Rule(rule_id, severity, title, remediation, fn))
        return fn
    return deco


def _sc(container: dict) -> dict:
    sc = container.get("securityContext")
    return sc if isinstance(sc, dict) else {}


# --------------------------------------------------------------------- rules

@rule("K8S001", Severity.CRITICAL, "Privileged container",
      "Remove `privileged: true`; grant only the specific capabilities needed.")
def privileged(w: Workload):
    for c in w.containers():
        if _sc(c).get("privileged") is True:
            yield c.get("name"), "container runs in privileged mode"


@rule("K8S002", Severity.HIGH, "Host namespace sharing",
      "Set hostNetwork, hostPID and hostIPC to false.")
def host_namespaces(w: Workload):
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if w.pod_spec.get(flag) is True:
            yield None, f"pod sets {flag}: true"


@rule("K8S003", Severity.HIGH, "hostPath volume mounted",
      "Use emptyDir, PVCs or ConfigMaps instead of hostPath.")
def host_path(w: Workload):
    for v in w.pod_spec.get("volumes") or []:
        if isinstance(v, dict) and "hostPath" in v:
            path = (v["hostPath"] or {}).get("path", "?")
            yield None, f"volume '{v.get('name')}' mounts host path {path}"


@rule("K8S004", Severity.MEDIUM, "Container may run as root",
      "Set securityContext.runAsNonRoot: true (and a non-zero runAsUser).")
def runs_as_root(w: Workload):
    pod_sc = w.pod_spec.get("securityContext")
    pod_sc = pod_sc if isinstance(pod_sc, dict) else {}
    for c in w.containers():
        sc = _sc(c)
        non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        user = sc.get("runAsUser", pod_sc.get("runAsUser"))
        if user == 0:
            yield c.get("name"), "runAsUser is 0 (root)"
        elif non_root is not True and user in (None, 0):
            yield c.get("name"), "runAsNonRoot not enforced"


@rule("K8S005", Severity.MEDIUM, "Privilege escalation allowed",
      "Set securityContext.allowPrivilegeEscalation: false.")
def priv_escalation(w: Workload):
    for c in w.containers():
        # Kubernetes defaults this to true when unset.
        if _sc(c).get("allowPrivilegeEscalation", True) is not False:
            yield c.get("name"), "allowPrivilegeEscalation is not false"


@rule("K8S006", Severity.HIGH, "Dangerous Linux capabilities",
      "Drop ALL capabilities and add back only what is required.")
def capabilities(w: Workload):
    risky = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_RAW"}
    for c in w.containers():
        caps = (_sc(c).get("capabilities") or {}).get("add") or []
        bad = sorted(risky & {str(x).upper() for x in caps})
        if bad:
            yield c.get("name"), f"adds capabilities: {', '.join(bad)}"


@rule("K8S007", Severity.LOW, "Writable root filesystem",
      "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir where needed.")
def writable_rootfs(w: Workload):
    for c in w.containers():
        if _sc(c).get("readOnlyRootFilesystem") is not True:
            yield c.get("name"), "root filesystem is writable"


@rule("K8S008", Severity.MEDIUM, "Missing resource limits",
      "Set resources.limits.cpu and resources.limits.memory.")
def no_limits(w: Workload):
    for c in w.containers():
        limits = (c.get("resources") or {}).get("limits") or {}
        missing = [r for r in ("cpu", "memory") if r not in limits]
        if missing:
            yield c.get("name"), f"no limit for: {', '.join(missing)}"


_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


@rule("K8S009", Severity.MEDIUM, "Unpinned image tag",
      "Pin images to a specific version tag or, better, an immutable digest.")
def unpinned_image(w: Workload):
    for c in w.containers():
        image = str(c.get("image", ""))
        if not image or _DIGEST.search(image):
            continue
        # Strip registry port (host:5000/img) before looking for a tag.
        last = image.rsplit("/", 1)[-1]
        tag = last.split(":", 1)[1] if ":" in last else None
        if tag is None or tag == "latest":
            yield c.get("name"), f"image '{image}' is untagged or uses :latest"


_SECRET_NAME = re.compile(r"(PASS(WORD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)", re.I)


@rule("K8S010", Severity.HIGH, "Plaintext secret in environment",
      "Reference a Secret via valueFrom.secretKeyRef instead of an inline value.")
def plaintext_secret(w: Workload):
    for c in w.containers():
        for env in c.get("env") or []:
            if (isinstance(env, dict) and _SECRET_NAME.search(str(env.get("name", "")))
                    and env.get("value")):
                yield c.get("name"), f"env var {env['name']} has an inline value"


# -------------------------------------------------------------------- engine

def check_workload(w: Workload) -> list[Finding]:
    out = []
    for r in RULES:
        for container, detail in r.fn(w):
            out.append(Finding(r.id, r.severity, w.file, w.ref, container,
                               f"{r.title}: {detail}", r.remediation))
    return out


def scan_file(path: Path) -> list[Finding]:
    try:
        text = path.read_text(encoding="utf-8")
        docs = list(yaml.safe_load_all(text))
    except (OSError, UnicodeDecodeError) as exc:
        print(f"warning: cannot read {path}: {exc}", file=sys.stderr)
        return []
    except yaml.YAMLError as exc:
        print(f"warning: invalid YAML in {path}: {exc}", file=sys.stderr)
        return []
    findings: list[Finding] = []
    for doc in docs:
        w = extract_workload(doc, str(path))
        if w:
            findings.extend(check_workload(w))
    return findings


def discover(targets: list[str]) -> list[Path]:
    files: list[Path] = []
    for t in targets:
        p = Path(t)
        if p.is_dir():
            files += [f for f in p.rglob("*") if f.suffix in (".yaml", ".yml") and f.is_file()]
        elif p.is_file():
            files.append(p)
        else:
            print(f"warning: {t} not found", file=sys.stderr)
    return sorted(set(files))


def scan(targets: list[str], workers: int = 8) -> list[Finding]:
    files = discover(targets)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(scan_file, files)
    findings = [f for batch in results for f in batch]
    # Deterministic order: worst first, then by location.
    findings.sort(key=lambda f: (-f.severity, f.file, f.resource, f.rule_id, f.container or ""))
    return findings


# ------------------------------------------------------------------- output

def format_text(findings: list[Finding]) -> str:
    if not findings:
        return "No issues found."
    lines = []
    for f in findings:
        where = f.resource + (f" [{f.container}]" if f.container else "")
        lines.append(f"{f.severity.name:<8} {f.rule_id}  {where}  ({f.file})")
        lines.append(f"         {f.message}")
        lines.append(f"         fix: {f.remediation}")
    counts = {s.name: sum(1 for f in findings if f.severity == s) for s in reversed(Severity)}
    lines.append("\nSummary: " + ", ".join(f"{n} {k.lower()}" for k, n in counts.items() if n))
    return "\n".join(lines)


def format_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2)


_SARIF_LEVEL = {Severity.LOW: "note", Severity.MEDIUM: "warning",
                Severity.HIGH: "error", Severity.CRITICAL: "error"}


def format_sarif(findings: list[Finding]) -> str:
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "k8scan",
                "rules": [{"id": r.id, "name": r.title,
                           "shortDescription": {"text": r.title},
                           "help": {"text": r.remediation}} for r in RULES],
            }},
            "results": [{
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.resource}: {f.message}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file}}}],
            } for f in findings],
        }],
    }
    return json.dumps(sarif, indent=2)


FORMATTERS = {"text": format_text, "json": format_json, "sarif": format_sarif}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Scan Kubernetes manifests for security issues.")
    p.add_argument("targets", nargs="+", help="YAML files or directories")
    p.add_argument("--format", choices=FORMATTERS, default="text")
    p.add_argument("--fail-on", type=Severity.parse, default=Severity.HIGH,
                   metavar="SEVERITY", help="exit 1 if any finding >= this (default: high)")
    p.add_argument("--workers", type=int, default=8)
    args = p.parse_args(argv)

    findings = scan(args.targets, args.workers)
    print(FORMATTERS[args.format](findings))
    return 1 if any(f.severity >= args.fail_on for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
