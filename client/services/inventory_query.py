import re
from datetime import timedelta

from django.utils.timezone import now


def normalize(text):
    return " ".join(text.replace("İ", "i").lower().replace("ı", "i").split())


ALL_CLIENTS = {
    normalize(phrase)
    for phrase in (
        "hepsi",
        "tümü",
        "tüm kayıtlar",
        "tüm cihazlar",
        "tüm istemciler",
        "tüm cihazları göster",
        "tüm istemcileri göster",
    )
}
TEXT_FIELDS = {
    field + suffix
    for field in ("hostname", "ip_address")
    for suffix in ("", "__iexact", "__icontains", "__istartswith")
}
METRIC_FILTERS = {
    f"system_info__{metric}__{op}"
    for metric in ("cpu_usage", "ram_usage", "disk_usage", "uptime_hours", "process_count")
    for op in ("gt", "gte", "lt", "lte", "exact")
}
STATUS = re.compile(
    normalize(
        r"(çevrim ?içi|çevrim ?dışı|online|offline)"
        r"(?: (?:olanları?|(?:olan )?(?:cihazları?|istemcileri?)))?"
        r"(?: (?:göster|listele))?"
    )
)
METRIC = re.compile(normalize(r"(cpu|işlemci|ram|bellek|disk)(?: kullanımı)?\s*(.+)"))
NUMBER = r"(\d{1,3}(?:[.,]\d+)?)"
SYMBOL = re.compile(r"(>=|<=|>|<|=|≥|≤)\s*(?:%\s*|yüzde )?" + NUMBER)
COMPARISON = re.compile(
    normalize(
        r"(?:%\s*|yüzde )" + NUMBER + r"(?:['’]?[iıuü]n?)? "
        r"(aşan|üzerinde|üstünde|altında|ve üzeri|ve altı)"
        r"(?: olan)?(?:lar| cihazlar| istemciler)?"
    )
)
OPERATORS = {
    "gt": (">", "aşan", "üzerinde", "üstünde"),
    "gte": (">=", "≥", "ve üzeri"),
    "lt": ("<", "altında"),
    "lte": ("<=", "≤", "ve altı"),
    "exact": ("=",),
}
LOOKUP = {normalize(word): key for key, words in OPERATORS.items() for word in words}
DESCRIPTIONS = {
    "gt": "üzerinde",
    "gte": "ve üzerinde",
    "lt": "altında",
    "lte": "ve altında",
    "exact": "",
}


def requests_all_clients(text):
    return normalize(text.replace("İ", "i").casefold()).strip(" .?!") in ALL_CLIENTS


def inventory_query(text):
    query = normalize(text).rstrip(" .?!")
    status = STATUS.fullmatch(query)
    if status:
        online = status[1].replace(" ", "") in {"çevrimiçi", "online"}
        return {
            "filters": {"status": "Online" if online else "Offline"},
            "explanation": "Çevrimiçi istemciler" if online else "Çevrimdışı istemciler",
        }

    metric = METRIC.fullmatch(query)
    if not metric:
        return None
    name, condition = metric.groups()
    comparison = SYMBOL.fullmatch(condition)
    if comparison:
        operator, number = comparison.groups()
    else:
        comparison = COMPARISON.fullmatch(condition)
        if not comparison:
            return None
        number, operator = comparison.groups()

    field = {"işlemci": "cpu", "bellek": "ram"}.get(name, name)
    op = LOOKUP[operator]
    value = float(number.replace(",", "."))
    if not 0 <= value <= 100:
        return {}
    label = {"cpu": "İşlemci", "ram": "Bellek", "disk": "Disk"}[field]
    limit = f"%{number} {DESCRIPTIONS[op]}".rstrip()
    return {
        "filters": {"status": "Online", f"system_info__{field}_usage__{op}": value},
        "explanation": f"{label} kullanımı {limit} olan çevrimiçi istemciler.",
    }


def validated_filters(filters, *, allow_empty=False):
    if not isinstance(filters, dict) or len(filters) > 12 or (not filters and not allow_empty):
        raise ValueError("Sorgu anlaşılamadı. İstemci adı veya ölçüm sınırı belirtin.")
    safe = {}
    bounds = {}
    for key, value in filters.items():
        if key in TEXT_FIELDS and isinstance(value, str) and 0 < len(value.strip()) <= 200:
            safe[key] = value.strip()
        elif (
            key in {"status", "status__iexact"}
            and isinstance(value, str)
            and value.lower() in {"online", "offline"}
        ):
            if "status" in safe and safe["status"] != value.capitalize():
                raise ValueError("İstemci durumu çelişkili.")
            safe["status"] = value.capitalize()
        elif key in METRIC_FILTERS and type(value) in (float, int):
            field = key.rsplit("__", 1)[0]
            maximum = 100 if field.endswith("_usage") else 1e9
            if not 0 <= value <= maximum:
                raise ValueError("Ölçüm sınırı geçersiz.")
            bounds[field + "__gte"] = 0
            bounds[field + "__lte"] = maximum
            safe[key] = value
        elif key == "last_seen_days_ago" and type(value) is int and 0 <= value <= 3650:
            safe["last_seen__lt"] = now() - timedelta(days=value)
        else:
            raise ValueError("Desteklenmeyen cihaz filtresi.")
    if bounds:
        safe.setdefault("status", "Online")
    return safe, bounds
