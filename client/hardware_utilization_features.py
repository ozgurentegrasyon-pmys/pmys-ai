from datetime import timedelta
import numpy as np
from django.utils.timezone import now
from client.models import ClientLog

HARDWARE_HISTORY_DAYS = 7
MIN_HISTORY_DAYS = 3
MIN_SAMPLE_COUNT = 36
MAX_CONTINUOUS_GAP_SECONDS = 15 * 60


def _number(value):
    try:
        number = float(value)
        if np.isfinite(number):
            return number
    except (TypeError, ValueError):
        pass
    return None


def build_hardware_utilization_features(client, current_stats):
    cutoff = now() - timedelta(days=HARDWARE_HISTORY_DAYS)
    logs = ClientLog.objects.filter(
        client=client, action="hardware_utilization_sample", timestamp__gte=cutoff
    ).order_by("timestamp")
    observations = []
    for log in logs:
        if not isinstance(log.details, dict):
            continue
        observations.append({"timestamp": log.timestamp, "details": log.details})
    observations.append({"timestamp": now(), "details": current_stats})
    observations.sort(key=lambda item: item["timestamp"])
    valid = []
    for observation in observations:
        details = observation["details"]
        cpu_mean = _number(details.get("cpu_mean"))
        ram_mean = _number(details.get("ram_mean"))
        if cpu_mean is None or ram_mean is None:
            continue
        valid.append(
            {
                "timestamp": observation["timestamp"],
                "cpu_mean": cpu_mean,
                "ram_mean": ram_mean,
                "cpu_p95": _number(details.get("cpu_p95")),
                "ram_p95": _number(details.get("ram_p95")),
                "window_seconds": _number(details.get("window_seconds")) or 60.0,
            }
        )
    if len(valid) < MIN_SAMPLE_COUNT:
        return {
            "ready": False,
            "reason": "insufficient_sample_count",
            "sample_count": len(valid),
        }
    first_timestamp = valid[0]["timestamp"]
    last_timestamp = valid[-1]["timestamp"]
    history_seconds = (last_timestamp - first_timestamp).total_seconds()
    history_days = history_seconds / 86400.0
    if history_days < MIN_HISTORY_DAYS:
        return {
            "ready": False,
            "reason": "learning_history_too_short",
            "history_days": round(history_days, 2),
            "sample_count": len(valid),
        }
    cpu_values = np.asarray([item["cpu_mean"] for item in valid], dtype=float)
    ram_values = np.asarray([item["ram_mean"] for item in valid], dtype=float)
    cpu_p95_values = np.asarray(
        [item["cpu_p95"] for item in valid if item["cpu_p95"] is not None], dtype=float
    )
    ram_p95_values = np.asarray(
        [item["ram_p95"] for item in valid if item["ram_p95"] is not None], dtype=float
    )
    coverage_seconds = min(valid[0]["window_seconds"], 120.0)
    previous = valid[0]
    for current in valid[1:]:
        gap = (current["timestamp"] - previous["timestamp"]).total_seconds()
        if 0 < gap <= MAX_CONTINUOUS_GAP_SECONDS:
            coverage_seconds += gap
        else:
            coverage_seconds += min(current["window_seconds"], 120.0)
        previous = current
    coverage_hours = coverage_seconds / 3600.0
    active_hours = coverage_hours / history_days
    active_hours = max(0.0, min(24.0, active_hours))
    avg_cpu = float(np.mean(cpu_values))
    avg_ram = float(np.mean(ram_values))
    long_cpu_p95 = float(np.percentile(cpu_values, 95))
    long_ram_p95 = float(np.percentile(ram_values, 95))
    if len(cpu_p95_values) > 0:
        long_cpu_p95 = max(long_cpu_p95, float(np.percentile(cpu_p95_values, 95)))
    if len(ram_p95_values) > 0:
        long_ram_p95 = max(long_ram_p95, float(np.percentile(ram_p95_values, 95)))
    return {
        "ready": True,
        "avg_cpu": round(avg_cpu, 2),
        "avg_ram": round(avg_ram, 2),
        "active_hours": round(active_hours, 2),
        "cpu_p95": round(long_cpu_p95, 2),
        "ram_p95": round(long_ram_p95, 2),
        "history_days": round(history_days, 2),
        "coverage_hours": round(coverage_hours, 2),
        "sample_count": len(valid),
    }
