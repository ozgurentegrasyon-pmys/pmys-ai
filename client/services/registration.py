import uuid
from django.db import transaction
from django.utils.timezone import now
from client.models import Client


@transaction.atomic
def register_agent(data):
    mac_address = str(data.get("mac_address") or "").strip().lower()
    client = None
    if mac_address:
        client = (
            Client.objects.select_for_update()
            .filter(pmys_device_id__isnull=True, mac_address=mac_address)
            .first()
        )
    defaults = {
        "hostname": str(data.get("hostname") or "")[:200],
        "ip_address": str(data.get("ip_address") or "")[:200],
        "mac_address": mac_address[:200],
        "status": "Online",
        "is_active": True,
        "last_seen": now(),
    }
    if client is None:
        return Client.objects.create(uuid=str(uuid.uuid4()), **defaults)
    for field, value in defaults.items():
        setattr(client, field, value)
    client.save(update_fields=list(defaults))
    return client
