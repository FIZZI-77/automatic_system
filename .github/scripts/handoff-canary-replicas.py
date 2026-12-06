#!/usr/bin/env python3

import json
import subprocess


NAMESPACE = "automatic-system"
HELM_MANAGERS = {"helm", "helm-controller"}
HANDOFF_MANAGER = "flagger-replica-handoff"


def kubectl(namespace: str, *args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["kubectl", "--request-timeout=10s", "-n", namespace, *args],
        capture_output=True,
        text=True,
        **kwargs,
    )


def handoff(namespace: str, name: str) -> None:
    for attempt in range(3):
        response = kubectl(
            namespace, "get", "deployment", name, "--show-managed-fields",
            "--ignore-not-found", "-o", "json", check=True,
        )
        if not response.stdout.strip():
            return

        deployment = json.loads(response.stdout)
        metadata = deployment["metadata"]
        owners = {
            entry["manager"]
            for entry in metadata.get("managedFields", [])
            if "f:replicas" in entry.get("fieldsV1", {}).get("f:spec", {})
        }
        if not owners or owners - HELM_MANAGERS:
            return

        # Share the live value with a separate manager before Helm omits this field.
        patch = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "resourceVersion": metadata["resourceVersion"],
            },
            "spec": {"replicas": deployment["spec"]["replicas"]},
        }
        result = kubectl(
            namespace, "apply", "--server-side", f"--field-manager={HANDOFF_MANAGER}",
            "-f", "-", input=json.dumps(patch),
        )
        if result.returncode == 0:
            print(f"Preserved {name} replicas={patch['spec']['replicas']} during Helm handoff")
            return
        if "conflict" not in result.stderr.lower() or attempt == 2:
            raise RuntimeError(f"Replica handoff for {name} failed: {result.stderr.strip()}")


def main() -> None:
    response = kubectl(NAMESPACE, "get", "canaries.flagger.app", "-o", "json", check=True)
    for canary in json.loads(response.stdout)["items"]:
        labels = canary["metadata"].get("labels", {})
        target = canary["spec"]["targetRef"]
        if labels.get("helm.toolkit.fluxcd.io/name") == "applications" and target["kind"] == "Deployment":
            handoff(NAMESPACE, target["name"])


if __name__ == "__main__":
    main()
