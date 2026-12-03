from datetime import timedelta
import numpy as np
from django.utils.timezone import now
from client.models import ClientLog

DISK_SMART_HISTORY_DAYS = 14
DISK_SMART_ROLLING_DAYS = 7
DISK_SMART_MIN_DAYS = 3
DISK_SMART_MIN_SAMPLES = 8
SMART_RAW_FIELDS = ["smart_5", "smart_197", "smart_198", "smart_9", "smart_194"]
DISK_FAILURE_FEATURES = [
    "smart_5_raw",
    "smart_197_raw",
    "smart_198_raw",
    "smart_9_raw",
    "smart_194_raw",
    "smart_5_raw_delta1",
    "smart_5_raw_roll7_mean",
    "smart_5_raw_roll7_std",
    "smart_197_raw_delta1",
    "smart_197_raw_roll7_mean",
    "smart_197_raw_roll7_std",
    "smart_198_raw_delta1",
    "smart_198_raw_roll7_mean",
    "smart_198_raw_roll7_std",
    "smart_9_raw_delta1",
    "smart_9_raw_roll7_mean",
    "smart_9_raw_roll7_std",
    "smart_194_raw_delta1",
    "smart_194_raw_roll7_mean",
    "smart_194_raw_roll7_std",
    "disk_age_years",
    "capacity_gb",
]


def _learning_state(reason, sample_count=0, history_days=0.0):
    return {
        "ready": False,
        "reason": reason,
        "features": None,
        "sample_count": int(sample_count),
        "history_days": round(history_days, 2),
    }


def _valid_details(details):
    if not isinstance(details, dict):
        return False
    if details.get("sensor_available") is not True:
        return False
    return True


def _get_history(client, device, current_time):
    cutoff = current_time - timedelta(days=DISK_SMART_HISTORY_DAYS)
    logs = list(
        ClientLog.objects.filter(
            client=client,
            action="disk_smart_snapshot_raw",
            details__device=device,
            timestamp__gte=cutoff,
        )
        .order_by("timestamp")
        .values("timestamp", "details")
    )
    return logs


def _trim_possible_disk_replacement(points):
    if len(points) < 2:
        return points
    last_reset_index = 0
    for index in range(1, len(points)):
        previous = points[index - 1]["details"]
        current = points[index]["details"]
        try:
            previous_hours = float(previous.get("smart_9", 0))
            current_hours = float(current.get("smart_9", 0))
            if previous_hours > 100 and current_hours < previous_hours * 0.5:
                last_reset_index = index
        except (TypeError, ValueError):
            pass
    return points[last_reset_index:]


def get_disk_failure_feature_state(client, current_stats, current_time=None):
    if current_time is None:
        current_time = now()
    if not isinstance(current_stats, dict):
        return _learning_state("invalid_stats")
    if current_stats.get("sensor_available") is not True:
        return _learning_state("sensor_unavailable")
    device = str(current_stats.get("device", ""))
    if not device:
        return _learning_state("device_missing")
    history = _get_history(client, device, current_time)
    points = []
    for item in history:
        details = item.get("details")
        timestamp = item.get("timestamp")
        if timestamp is None or not _valid_details(details):
            continue
        points.append({"timestamp": timestamp, "details": details})
    points.append({"timestamp": current_time, "details": current_stats})
    points.sort(key=lambda item: item["timestamp"])
    points = _trim_possible_disk_replacement(points)
    if len(points) < 2:
        return _learning_state("not_enough_samples", sample_count=len(points))
    first_time = points[0]["timestamp"]
    history_days = (current_time - first_time).total_seconds() / 86400.0
    if history_days < DISK_SMART_MIN_DAYS:
        return _learning_state(
            "not_enough_days", sample_count=len(points), history_days=history_days
        )
    if len(points) < DISK_SMART_MIN_SAMPLES:
        return _learning_state(
            "not_enough_samples", sample_count=len(points), history_days=history_days
        )
    current = points[-1]["details"]
    previous = points[-2]["details"]
    roll_cutoff = current_time - timedelta(days=DISK_SMART_ROLLING_DAYS)
    rolling_points = [item for item in points if item["timestamp"] >= roll_cutoff]
    features = {}
    for field in SMART_RAW_FIELDS:
        try:
            value = float(current.get(field, 0))
        except (TypeError, ValueError):
            value = 0.0
        features[f"{field}_raw"] = value
    for field in SMART_RAW_FIELDS:
        try:
            current_value = float(current.get(field, 0))
            previous_value = float(previous.get(field, 0))
        except (TypeError, ValueError):
            current_value = 0.0
            previous_value = 0.0
        delta = current_value - previous_value
        if field in {"smart_5", "smart_197", "smart_198", "smart_9"}:
            delta = max(0.0, delta)
        rolling_values = []
        for item in rolling_points:
            try:
                rolling_values.append(float(item["details"].get(field, 0)))
            except (TypeError, ValueError):
                continue
        if rolling_values:
            rolling_mean = float(np.mean(rolling_values))
            rolling_std = float(np.std(rolling_values))
        else:
            rolling_mean = current_value
            rolling_std = 0.0
        features[f"{field}_raw_delta1"] = delta
        features[f"{field}_raw_roll7_mean"] = rolling_mean
        features[f"{field}_raw_roll7_std"] = rolling_std
    features["disk_age_years"] = float(current.get("disk_age_years", 0) or 0)
    features["capacity_gb"] = float(current.get("capacity_gb", 0) or 0)
    return {
        "ready": True,
        "reason": None,
        "features": features,
        "sample_count": len(points),
        "history_days": round(history_days, 2),
    }
