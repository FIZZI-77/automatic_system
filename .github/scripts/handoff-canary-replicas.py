#!/usr/bin/env python3

import json
import subprocess
import time


NAMESPACE = "automatic-system"
HELM_MANAGERS = {"helm", "helm-controller"}
HANDOFF_MANAGER = "flagger-replica-handoff"


def kubectl(namespace: str, *args: str, **kwargs) -> subprocess.CompletedProcess:
    command = ["kubectl", "-n", namespace, *args]
    # kubectl 1.31 treats --request-timeout as a kubeconfig override and can
    # skip automatic ServiceAccount authentication in an ARC runner pod.
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=25, **kwargs)
    except subprocess.TimeoutExpired as error:
        stderr = error.stderr.decode(errors="replace").strip() if error.stderr else ""
        diagnostic = "kubectl timed out after 25 seconds"
        if stderr:
            diagnostic = f"{diagnostic}: {stderr}"
        return subprocess.CompletedProcess(command, 124, "", diagnostic)


def is_transient(error: str) -> bool:
    return any(message in error.lower() for message in (
        "timeout", "timed out", "deadline exceeded", "connection refused",
        "connection reset", "temporarily unavailable", "service unavailable",
        "too many requests", "unexpected eof", "i/o timeout",
    ))


def read_deployments(namespace: str, *args: str) -> dict:
    for attempt in range(3):
        response = kubectl(namespace, "get", "deployments.apps", *args, "-o", "json")
        if response.returncode == 0:
            return json.loads(response.stdout) if response.stdout.strip() else {}

        error = response.stderr.strip() or response.stdout.strip()
        if attempt == 2 or not is_transient(error):
            raise RuntimeError(f"kubectl get deployments.apps: {error or f'exit {response.returncode}'}")
        print(f"Retrying deployment read: {error}", flush=True)
        time.sleep(2 * (attempt + 1))


def replica_owners(deployment: dict) -> set[str]:
    return {
        entry["manager"]
        for entry in deployment["metadata"].get("managedFields", [])
        if "f:replicas" in entry.get("fieldsV1", {}).get("f:spec", {})
    }


def handoff(namespace: str, name: str) -> None:
    for attempt in range(3):
        deployment = read_deployments(namespace, name, "--show-managed-fields", "--ignore-not-found")
        if not deployment:
            return

        metadata = deployment["metadata"]
        owners = replica_owners(deployment)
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
        error = result.stderr.strip() or result.stdout.strip()
        if attempt == 2 or ("conflict" not in error.lower() and not is_transient(error)):
            raise RuntimeError(f"Replica handoff for {name} failed: {error or f'exit {result.returncode}'}")
        print(f"Retrying replica handoff for {name}: {error}", flush=True)
        time.sleep(2 * (attempt + 1))


def main() -> None:
    deployments = read_deployments(NAMESPACE, "--show-managed-fields")
    for deployment in deployments["items"]:
        metadata = deployment["metadata"]
        name = metadata["name"]
        release = metadata.get("labels", {}).get("helm.toolkit.fluxcd.io/name")
        owners = replica_owners(deployment)
        if release == "applications" and not name.endswith("-primary") and owners and owners <= HELM_MANAGERS:
            handoff(NAMESPACE, name)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
