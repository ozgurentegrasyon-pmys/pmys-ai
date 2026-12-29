from itertools import islice

from client.models import Client

from .device_facts import asks_for_identity
from .heartbeat import is_online, online_cutoff, online_filter
from .measurements import measured_metrics


def selected_client_context(client, message):
    measurements = {} if client.measurements_stale else measured_metrics(client.system_info)
    if not is_online(client):
        return {
            "Hostname": client.hostname,
            "online": False,
            "Durum": "İstemci çevrimdışı.",
            "last_seen": client.last_seen.isoformat(timespec="seconds"),
            "last_measurements": measurements,
        }
    context = {**measurements, "Hostname": client.hostname}
    if asks_for_identity(message):
        context["online"] = True
    return context


def _measured_clients(clients):
    reports = (
        clients.filter(measurements_stale=False)
        .exclude(system_info={})
        .only("hostname", "system_info")
    )
    for client in reports.iterator(chunk_size=32):
        metrics = measured_metrics(client.system_info)
        if metrics:
            yield {**metrics, "Hostname": client.hostname}


def automatic_client_context(message):
    clients = Client.objects.filter(online_filter(online_cutoff()))
    if asks_for_identity(message):
        candidates = [
            {"Hostname": name, "online": True}
            for name in clients.values_list("hostname", flat=True)[:2]
        ]
        missing = "Çevrimiçi istemci bulunamadı."
    else:
        candidates = list(islice(_measured_clients(clients), 2))
        missing = "Çevrimiçi istemci ölçümü bulunamadı."

    if not candidates:
        return {"Durum": missing}
    if len(candidates) > 1:
        return {"Durum": "Birden fazla istemci var. Sistem analizi ekranından bir istemci seçin."}
    return candidates[0]
