import os
from uuid import uuid4
from django.db import transaction
from django.utils.timezone import now
from client.models import Client, ClientLog

DEFAULT_OFFLINE_SECONDS = 300
MIN_OFFLINE_SECONDS = 60


def get_offline_timeout_seconds():
    try:
        configured = int(
            os.environ.get("PMYS_CLIENT_OFFLINE_SECONDS", str(DEFAULT_OFFLINE_SECONDS))
        )
    except (TypeError, ValueError):
        configured = DEFAULT_OFFLINE_SECONDS
    return max(MIN_OFFLINE_SECONDS, configured)


@transaction.atomic
def process_heartbeat(data, *, device_id=None):
    if not isinstance(data, dict):
        raise ValueError("heartbeat_payload_must_be_an_object")
    client_uuid = str(data.get("uuid") or "").strip()
    if not client_uuid:
        raise ValueError("heartbeat_uuid_missing")
    stats = data.get("stats")
    if not isinstance(stats, dict):
        stats = {}
    defaults = {"last_seen": now(), "status": "Online", "is_active": True}
    hostname = str(data.get("hostname") or "").strip()
    ip_address = str(data.get("ip_address") or "").strip()
    if hostname:
        defaults["hostname"] = hostname[:200]
    if ip_address:
        defaults["ip_address"] = ip_address[:200]
    if stats:
        defaults["system_info"] = stats
    if device_id is None:
        client, created = Client.objects.update_or_create(uuid=client_uuid[:200], defaults=defaults)
    else:

        def local_uuid():
            return str(uuid4()) if Client.objects.filter(uuid=device_id).exists() else device_id

        client, created = Client.objects.update_or_create(
            pmys_device_id=device_id,
            defaults=defaults,
            create_defaults={**defaults, "uuid": local_uuid},
        )
    if stats:
        ClientLog.objects.create(
            client=client,
            action="system_stats_raw",
            details={
                "cpu": stats.get("cpu_usage", stats.get("cpu")),
                "cpu_usage": stats.get("cpu_usage", stats.get("cpu")),
                "ram_usage": stats.get("ram_usage", 0),
                "swap_usage": stats.get("swap_usage", 0),
                "cpu_temp": stats.get("cpu_temp"),
                "disk_usage": stats.get("disk_usage", 0),
                "uptime_hours": stats.get("uptime_hours", 0),
                "process_count": stats.get("process_count", 0),
            },
        )
    return (client, created)
