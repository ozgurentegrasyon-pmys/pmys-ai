from django.db import transaction
from django.utils.timezone import now

from client.ml_utils import APP_CLEANER_REPORT_VERSION, valid_app_inventory
from client.models import Client, ClientLog


def inventory_rows(source):
    details = source.details
    return details.get("app_data") if isinstance(details, dict) else details


def valid_report(report, source):
    if (
        not isinstance(report, dict)
        or report.get("error")
        or report.get("report_version") != APP_CLEANER_REPORT_VERSION
    ):
        return False
    total = report.get("toplam_uygulama")
    count = report.get("bulunan_silinebilir_uygulama")
    rows = report.get("silinebilir_uygulamalar")
    if type(total) is not int or type(count) is not int or not 0 <= count <= total:
        return False
    if not isinstance(rows, list) or len(rows) != count:
        return False
    if not isinstance(report.get("message"), str) or not report["message"].strip():
        return False
    size = report.get("tasarruf_edilecek_alan_kb")
    if type(size) not in (float, int) or not 0 <= size < float("inf"):
        return False
    maximum = report.get("max_probability", 100)
    if type(maximum) not in (float, int) or not 0 <= maximum <= 100:
        return False
    if source is not None:
        inventory = inventory_rows(source)
        if not valid_app_inventory(inventory) or len(inventory) != total:
            return False
        packages = {item["package_name"]: item.get("total_size_kb") for item in inventory}
    seen = set()
    expected = 0
    for row in rows:
        if not isinstance(row, dict) or not all(
            isinstance(row.get(key), str) and row[key].strip()
            for key in ("package_name", "risk_seviyesi")
        ):
            return False
        name = row["package_name"]
        amount, score = row.get("total_size_kb"), row.get("silinebilir_olasiligi")
        if type(amount) not in (float, int) or not 0 <= amount < float("inf"):
            return False
        if type(score) not in (float, int) or not 0 <= score <= maximum:
            return False
        if name in seen or (source is not None and packages.get(name) != amount):
            return False
        seen.add(name)
        expected += amount
    return size == expected


def latest_report(client):
    logs = ClientLog.objects.filter(client=client, timestamp__lte=now()).order_by(
        "-timestamp", "-pk"
    )
    source = logs.filter(action="app_usage_data").first()
    latest = logs.filter(action="APP_CLEANER_REPORT").first()
    if latest and valid_report(latest.details, source):
        cached = latest.details.copy()
        source_id = cached.pop("source_log_id", None)
        if type(source_id) is int and source_id > 0 and (source is None or source_id == source.pk):
            return source, cached
    return source, None


@transaction.atomic
def save_report(source, report):
    client = Client.objects.select_for_update(no_key=True).only("pk").get(pk=source.client_id)
    current, cached = latest_report(client)
    if cached is not None or current != source:
        return cached
    if valid_report(report, current):
        ClientLog.objects.create(
            client=client,
            action="APP_CLEANER_REPORT",
            details={**report, "source_log_id": source.pk},
        )
        return report
    return None
