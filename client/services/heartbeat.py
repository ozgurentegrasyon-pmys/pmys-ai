import os
from datetime import timedelta
from uuid import uuid4
from django.db import transaction
from django.db.models import Q
from django.utils.timezone import now
from client.models import Client, ClientLog
from .measurements import METRICS, measured_metrics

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


def online_cutoff():
    return now() - timedelta(seconds=get_offline_timeout_seconds())


def online_filter(cutoff):
    return Q(status="Online", is_active=True, last_seen__gte=cutoff)


def is_online(client, cutoff=None):
    return (
        client.is_active
        and client.status == "Online"
        and client.last_seen >= (cutoff or online_cutoff())
    )


def expire_inactive_clients():
    return Client.objects.filter(last_seen__lt=online_cutoff(), status="Online").update(
        status="Offline", is_active=False
    )


@transaction.atomic
def process_heartbeat(data, *, device_id=None):
    if not isinstance(data, dict):
        raise ValueError("heartbeat_payload_must_be_an_object")
    client_uuid = str(data.get("uuid") or "").strip()
    if not client_uuid:
        raise ValueError("heartbeat_uuid_missing")
    raw = data.get("stats")
    stats = dict(raw) if isinstance(raw, dict) else {}
    if stats.get("test_data") is True:
        stats = {}
    elif stats.get("error"):
        stats = {"agent_actions": stats["agent_actions"]} if "agent_actions" in stats else {}
    readings = measured_metrics(stats)
    for key in METRICS:
        if key not in readings:
            stats.pop(key, None)
    if "cpu_usage" not in readings:
        stats.pop("cpu", None)
    elif "cpu" in stats:
        stats["cpu_usage"] = readings["cpu_usage"]
    if "agent_actions" in stats:
        actions = stats["agent_actions"]
        if not isinstance(actions, list) or not all(
            isinstance(item, str) and item.strip() for item in actions
        ):
            stats["agent_actions"] = []
    capabilities_only = stats.keys() == {"agent_actions"}
    defaults = {
        "last_seen": now(),
        "status": "Online",
        "is_active": True,
        "measurements_stale": not readings,
    }
    hostname = str(data.get("hostname") or "").strip()
    ip_address = str(data.get("ip_address") or "").strip()
    if hostname:
        defaults["hostname"] = hostname[:200]
    if ip_address:
        defaults["ip_address"] = ip_address[:200]
    if "agent_actions" in stats and not capabilities_only:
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
        previous = client.system_info if isinstance(client.system_info, dict) else {}
        if capabilities_only:
            if previous.get("agent_actions") != stats["agent_actions"]:
                client.system_info = {**previous, **stats}
                client.save(update_fields=["system_info"])
            return (client, created)
        if "agent_actions" not in stats:
            client.system_info = dict(stats)
            if "agent_actions" in previous:
                client.system_info["agent_actions"] = previous["agent_actions"]
            client.save(update_fields=["system_info"])
        ClientLog.objects.create(
            client=client,
            action="system_stats_raw",
            details={
                "cpu": stats.get("cpu_usage", stats.get("cpu")),
                "cpu_usage": stats.get("cpu_usage", stats.get("cpu")),
                "ram_usage": stats.get("ram_usage"),
                "swap_usage": stats.get("swap_usage"),
                "cpu_temp": stats.get("cpu_temp"),
                "disk_usage": stats.get("disk_usage"),
                "uptime_hours": stats.get("uptime_hours"),
                "process_count": stats.get("process_count"),
            },
        )
    return (client, created)
