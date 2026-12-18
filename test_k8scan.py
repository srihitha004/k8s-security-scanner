import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import k8scan  # noqa: E402
from k8scan import Severity  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def pod(container: dict, pod_spec: dict | None = None) -> k8scan.Workload:
    spec = {"containers": [{"name": "c", **container}], **(pod_spec or {})}
    return k8scan.Workload("Pod", "p", spec, "t.yaml")


def ids(w: k8scan.Workload) -> set[str]:
    return {f.rule_id for f in k8scan.check_workload(w)}


class RuleTests(unittest.TestCase):
    def test_privileged(self):
        self.assertIn("K8S001", ids(pod({"securityContext": {"privileged": True}})))
        self.assertNotIn("K8S001", ids(pod({"securityContext": {"privileged": False}})))

    def test_host_namespaces(self):
        self.assertIn("K8S002", ids(pod({}, {"hostPID": True})))

    def test_host_path(self):
        w = pod({}, {"volumes": [{"name": "v", "hostPath": {"path": "/etc"}}]})
        self.assertIn("K8S003", ids(w))

    def test_run_as_root_pod_level_setting_is_honoured(self):
        w = pod({}, {"securityContext": {"runAsNonRoot": True, "runAsUser": 1000}})
        self.assertNotIn("K8S004", ids(w))
        self.assertIn("K8S004", ids(pod({"securityContext": {"runAsUser": 0}})))

    def test_privilege_escalation_defaults_to_flagged(self):
        self.assertIn("K8S005", ids(pod({})))
        self.assertNotIn("K8S005", ids(pod({"securityContext": {"allowPrivilegeEscalation": False}})))

    def test_capabilities_case_insensitive(self):
        w = pod({"securityContext": {"capabilities": {"add": ["sys_admin"]}}})
        self.assertIn("K8S006", ids(w))

    def test_limits(self):
        self.assertIn("K8S008", ids(pod({"resources": {"limits": {"cpu": "1"}}})))
        ok = pod({"resources": {"limits": {"cpu": "1", "memory": "1Gi"}}})
        self.assertNotIn("K8S008", ids(ok))

    def test_image_tags(self):
        cases = {
            "nginx": True,
            "nginx:latest": True,
            "nginx:1.25": False,
            "reg.local:5000/app": True,        # port is not a tag
            "reg.local:5000/app:2.0": False,
            "app@sha256:" + "a" * 64: False,
        }
        for image, flagged in cases.items():
            with self.subTest(image=image):
                self.assertEqual("K8S009" in ids(pod({"image": image})), flagged)

    def test_secret_env(self):
        bad = pod({"env": [{"name": "API_KEY", "value": "abc"}]})
        good = pod({"env": [{"name": "API_KEY",
                             "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}]})
        self.assertIn("K8S010", ids(bad))
        self.assertNotIn("K8S010", ids(good))

    def test_init_containers_are_checked(self):
        w = k8scan.Workload("Pod", "p", {"containers": [],
                            "initContainers": [{"name": "i", "securityContext": {"privileged": True}}]}, "t")
        self.assertIn("K8S001", ids(w))


class ExtractionTests(unittest.TestCase):
    def test_nested_kinds(self):
        for kind, doc in {
            "Deployment": {"spec": {"template": {"spec": {"containers": []}}}},
            "CronJob": {"spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": []}}}}}},
        }.items():
            w = k8scan.extract_workload({"kind": kind, "metadata": {"name": "x"}, **doc}, "f")
            self.assertIsNotNone(w, kind)

    def test_non_workloads_ignored(self):
        self.assertIsNone(k8scan.extract_workload({"kind": "Service"}, "f"))
        self.assertIsNone(k8scan.extract_workload("not a dict", "f"))
        self.assertIsNone(k8scan.extract_workload({"kind": "Deployment", "spec": None}, "f"))

    def test_duplicate_rule_id_rejected(self):
        with self.assertRaises(ValueError):
            k8scan.rule("K8S001", Severity.LOW, "dup", "x")(lambda w: iter(()))


class EndToEndTests(unittest.TestCase):
    def test_secure_sample_is_clean_of_high_findings(self):
        findings = k8scan.scan([str(SAMPLES / "secure.yaml")])
        self.assertEqual([f for f in findings if f.severity >= Severity.MEDIUM], [])

    def test_insecure_sample_flags_expected_rules(self):
        found = {f.rule_id for f in k8scan.scan([str(SAMPLES / "insecure.yaml")])}
        self.assertTrue({"K8S001", "K8S002", "K8S003", "K8S006", "K8S009", "K8S010"} <= found)

    def test_output_is_deterministic_and_sorted(self):
        a = k8scan.scan([str(SAMPLES)], workers=1)
        b = k8scan.scan([str(SAMPLES)], workers=8)
        self.assertEqual(a, b)
        sev = [f.severity for f in a]
        self.assertEqual(sev, sorted(sev, reverse=True))

    def test_exit_codes(self):
        self.assertEqual(k8scan.main([str(SAMPLES / "insecure.yaml")]), 1)
        self.assertEqual(k8scan.main([str(SAMPLES / "secure.yaml"), "--fail-on", "high"]), 0)

    def test_invalid_yaml_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "bad.yaml").write_text("key: [unclosed")
            self.assertEqual(k8scan.scan([d]), [])

    def test_sarif_is_valid_json_with_results(self):
        out = json.loads(k8scan.format_sarif(k8scan.scan([str(SAMPLES / "insecure.yaml")])))
        self.assertEqual(out["version"], "2.1.0")
        self.assertTrue(out["runs"][0]["results"])


if __name__ == "__main__":
    unittest.main()
