"""Check the real CI detector and the immutable tags written for Flux."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1]
VALUES = SCRIPTS.parents[1] / "k8s/flux/clusters/local-ha/applications-values.yaml"


def detect(*args):
    run = subprocess.run(
        [sys.executable, str(SCRIPTS / "detect-build-changes.py"), *args],
        check=True, capture_output=True, text=True,
    )
    outputs = dict(line.split("=", 1) for line in run.stdout.splitlines())
    return {name: json.loads(value) for name, value in outputs.items()}


class GatewayPromotionTest(unittest.TestCase):
    def test_docs_only_push_after_offline_or_other_branch_updates_gateway_only(self):
        plan = detect("--local-deploy", "--changed-file", "README.md")
        images = [item["service"] for item in plan["application_matrix"] if item["enabled"]]
        self.assertEqual(images, ["api-gateway"])
        self.assertEqual(plan["deployed_applications"], ["api-gateway"])
        self.assertEqual(plan["changed_canaries"], ["api-gateway"])

        # Start from an older deployment's values, like the real publish step.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "applications-values.yaml"
            old = VALUES.read_text(encoding="utf-8")
            path.write_text(old, encoding="utf-8")
            new_tag = "sha-123456789abc"
            subprocess.run(
                [sys.executable, str(SCRIPTS / "update-local-deploy-values.py"),
                 "--file", str(path), "--tag", new_tag,
                 "--applications", json.dumps(plan["deployed_applications"])],
                check=True,
            )
            expected = old.splitlines()
            index = next(i for i, line in enumerate(expected) if line.startswith("    api-gateway: "))
            expected[index] = "    api-gateway: " + new_tag
            self.assertEqual(path.read_text(encoding="utf-8").splitlines(), expected)

    def test_frontend_push_promotes_both_images(self):
        plan = detect("--local-deploy", "--changed-file", "Frontend/src/app.tsx")
        self.assertTrue(plan["frontend_changed"])
        self.assertEqual(plan["deployed_applications"], ["api-gateway", "frontend"])
        self.assertEqual(plan["changed_canaries"], ["api-gateway", "frontend"])

    def test_docs_only_pull_request_does_not_build_images(self):
        plan = detect("--changed-file", "README.md")
        self.assertFalse(any(item["enabled"] for item in plan["application_matrix"]))
        self.assertEqual(plan["deployed_applications"], [])
        self.assertEqual(plan["changed_canaries"], [])
