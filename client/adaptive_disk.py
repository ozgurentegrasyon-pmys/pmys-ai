import math
import os
from collections import defaultdict
from datetime import timedelta
from statistics import median
import numpy as np
from sklearn.linear_model import LinearRegression
from django.utils.timezone import now
from client.models import ClientLog

DISK_BASELINE_DAYS = max(1, min(int(os.environ.get("DISK_BASELINE_DAYS", "14")), 14))
DISK_MIN_DAYS = max(1, min(int(os.environ.get("DISK_MIN_DAYS", "3")), DISK_BASELINE_DAYS))
DISK_MIN_HOURLY_POINTS = max(12, int(os.environ.get("DISK_MIN_HOURLY_POINTS", "24")))


def capacity_warning_text(details):
    def decimal(key, places):
        try:
            value = float(details[key])
        except (KeyError, TypeError, ValueError, OverflowError):
            return None
        if not math.isfinite(value):
            return None
        return f"{value:.{places}f}".rstrip("0").rstrip(".").replace(".", ",")

    usage = decimal("current_usage", 1)
    growth = decimal("growth_gb_per_day", 2)
    days = decimal("days_remaining", 2)
    history = decimal("history_days", 2)
    if None in (usage, growth, days, history):
        return details.get("reason") or "Disk kapasite uyarısı."
    return (
        f"Disk kapasite uyarısı! '{details.get('partition', '/')}' bölümü şu anda %{usage} dolu. "
        f"Son {history} günlük ölçümlerde kullanım günde yaklaşık {growth} GiB artmış. "
        f"Bu eğilim sürerse bölümün {days} gün içinde dolması bekleniyor."
    )


def _learning_state(reason, sample_count=0, hourly_points=0, history_days=0.0):
    source = "learning"
    if history_days >= DISK_BASELINE_DAYS - 0.1 and reason in {
        "not_enough_points",
        "invalid_trend",
    }:
        source = "insufficient_data"
    return {
        "ready": False,
        "source": source,
        "reason": reason,
        "sample_count": int(sample_count),
        "hourly_points": int(hourly_points),
        "history_days": round(history_days, 2),
        "days_left": None,
    }


def _get_history(client, partition):
    cutoff = now() - timedelta(days=DISK_BASELINE_DAYS)
    return list(
        ClientLog.objects.filter(
            client=client,
            action="disk_usage_snapshot",
            timestamp__gte=cutoff,
            details__partition=partition,
        )
        .order_by("timestamp")
        .values("timestamp", "details")
    )


def _build_hourly_points(history, current_stats=None, current_timestamp=None):
    buckets = defaultdict(list)
    timestamps = {}
    for item in history:
        details = item.get("details")
        timestamp = item.get("timestamp")
        if not isinstance(details, dict) or timestamp is None:
            continue
        try:
            used_bytes = int(details["used_bytes"])
        except (KeyError, TypeError, ValueError):
            continue
        bucket = timestamp.replace(minute=0, second=0, microsecond=0)
        buckets[bucket].append(used_bytes)
        timestamps[bucket] = bucket
    if isinstance(current_stats, dict) and current_timestamp is not None:
        try:
            current_used = int(current_stats["used_bytes"])
            bucket = current_timestamp.replace(minute=0, second=0, microsecond=0)
            buckets[bucket].append(current_used)
            timestamps[bucket] = bucket
        except (KeyError, TypeError, ValueError):
            pass
    points = []
    for bucket in sorted(buckets.keys()):
        values = buckets[bucket]
        if not values:
            continue
        points.append({"timestamp": timestamps[bucket], "used_bytes": float(median(values))})
    return points


def get_disk_forecast(client, current_stats, current_timestamp=None):
    if current_timestamp is None:
        current_timestamp = now()
    if not isinstance(current_stats, dict):
        return _learning_state(reason="invalid_current_stats")
    partition = str(current_stats.get("partition", "/"))
    try:
        total_bytes = int(current_stats["total_bytes"])
        current_used_bytes = int(current_stats["used_bytes"])
    except (KeyError, TypeError, ValueError):
        return _learning_state(reason="invalid_current_stats")
    history = _get_history(client, partition)
    points = _build_hourly_points(
        history, current_stats=current_stats, current_timestamp=current_timestamp
    )
    if not points:
        return _learning_state(reason="no_history", sample_count=len(history))
    first_timestamp = points[0]["timestamp"]
    history_days = (current_timestamp - first_timestamp).total_seconds() / 86400.0
    if history_days < DISK_MIN_DAYS:
        return _learning_state(
            reason="not_enough_days",
            sample_count=len(history),
            hourly_points=len(points),
            history_days=history_days,
        )
    if len(points) < DISK_MIN_HOURLY_POINTS:
        return _learning_state(
            reason="not_enough_points",
            sample_count=len(history),
            hourly_points=len(points),
            history_days=history_days,
        )
    origin = points[0]["timestamp"]
    X = []
    y = []
    for point in points:
        elapsed_days = (point["timestamp"] - origin).total_seconds() / 86400.0
        X.append([elapsed_days])
        y.append(point["used_bytes"])
    X = np.asarray(X, dtype=float)
    y = np.asarray(y, dtype=float)
    model = LinearRegression()
    model.fit(X, y)
    growth_bytes_per_day = float(model.coef_[0])
    r2_score = float(model.score(X, y))
    growth_gb_per_day = growth_bytes_per_day / 1024**3
    if growth_bytes_per_day <= 0:
        return {
            "ready": True,
            "source": "personal_disk_linear_regression",
            "reason": "stable_or_decreasing",
            "days_left": None,
            "growth_gb_per_day": round(growth_gb_per_day, 4),
            "r2_score": round(r2_score, 4),
            "sample_count": len(history),
            "hourly_points": len(points),
            "history_days": round(history_days, 2),
        }
    remaining_bytes = max(0, total_bytes - current_used_bytes)
    days_left = remaining_bytes / growth_bytes_per_day
    return {
        "ready": True,
        "source": "personal_disk_linear_regression",
        "reason": "positive_growth",
        "days_left": round(float(days_left), 2),
        "growth_bytes_per_day": round(growth_bytes_per_day, 2),
        "growth_gb_per_day": round(growth_gb_per_day, 4),
        "r2_score": round(r2_score, 4),
        "sample_count": len(history),
        "hourly_points": len(points),
        "history_days": round(history_days, 2),
    }
