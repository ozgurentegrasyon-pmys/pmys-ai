import os
from uuid import UUID

import requests

from client.models import Client


def publish_agent_command(client_uuid, message, idempotency_key=None):
    if message.get("action") not in {
        "package_dependency_check",
        "apply_policy",
        "security_audit",
    }:
        raise ValueError("Desteklenmeyen ajan görevi.")
    client = Client.objects.get(uuid=client_uuid)
    if not client.pmys_device_id:
        raise ValueError("Client has not enrolled in PMYS Main")
    token = os.environ.get("PMYS_INTERNAL_TOKEN", "")
    if not token:
        raise RuntimeError("PMYS_INTERNAL_TOKEN is required")
    payload = dict(message)
    action = payload.pop("action")
    headers = {"X-PMYS-Internal": token}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    response = requests.post(
        os.environ.get("PMYS_CONTROL_URL", "http://pmys-main:8080").rstrip("/") + "/internal/tasks",
        headers=headers,
        json={
            "device_id": str(client.pmys_device_id),
            "module": "ai",
            "action": action,
            "payload": payload,
        },
        timeout=(3, 30),
    )
    response.raise_for_status()
    result = response.json()
    task_id = result.get("id") if isinstance(result, dict) else None
    if not isinstance(task_id, str):
        raise RuntimeError("Görev kimliği alınamadı.")
    try:
        UUID(task_id)
    except ValueError as exc:
        raise RuntimeError("Görev kimliği geçersiz.") from exc
    return result


def send_package_check(client_uuid, package_name, action, job_id):
    return publish_agent_command(
        client_uuid,
        {
            "action": "package_dependency_check",
            "package_name": package_name,
            "simulation_action": action,
            "job_id": str(job_id),
        },
    )
