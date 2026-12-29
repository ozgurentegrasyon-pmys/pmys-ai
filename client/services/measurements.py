METRICS = (
    "cpu_usage",
    "ram_usage",
    "disk_usage",
    "swap_usage",
    "uptime_hours",
    "network_io_mb",
    "process_count",
)


def cpu_percent(stats):
    value = stats.get("cpu_usage", stats.get("cpu"))
    legacy = stats.get("cpu", value)
    if (
        type(value) in (int, float)
        and type(legacy) in (int, float)
        and value == legacy
        and 0 <= value <= 100
    ):
        return value
    return None


def measured_metrics(stats):
    if not isinstance(stats, dict):
        return {}
    result = {}
    for key in METRICS:
        value = cpu_percent(stats) if key == "cpu_usage" else stats.get(key)
        if type(value) not in (int, float) or not 0 <= value <= (
            100 if key.endswith("_usage") else 2**63 - 1
        ):
            continue
        if key == "process_count" and type(value) is not int:
            continue
        result[key] = value
    return result
