import os
import threading
from datetime import timedelta
from django.utils.timezone import now
from client.models import ClientLog
from client.ml_utils import train_personal_ransomware_model

RANSOMWARE_BASELINE_DAYS = max(1, min(int(os.environ.get("RANSOMWARE_BASELINE_DAYS", "14")), 14))
RANSOMWARE_MIN_DAYS = max(
    1, min(int(os.environ.get("RANSOMWARE_MIN_DAYS", "3")), RANSOMWARE_BASELINE_DAYS)
)
RANSOMWARE_MIN_SAMPLES = max(200, int(os.environ.get("RANSOMWARE_MIN_SAMPLES", "1000")))
RANSOMWARE_RETRAIN_HOURS = max(1, int(os.environ.get("RANSOMWARE_RETRAIN_HOURS", "24")))
RANSOMWARE_CLEANUP_HOURS = 24
_model_cache = {}
_cleanup_cache = {}
_cache_lock = threading.Lock()


def _client_key(client):
    return str(client.uuid)


def _get_cached_model(client):
    with _cache_lock:
        return _model_cache.get(_client_key(client))


def _set_cached_model(client, model_bundle, history_days):
    with _cache_lock:
        _model_cache[_client_key(client)] = {
            "model_bundle": model_bundle,
            "trained_at": now(),
            "history_days": history_days,
        }


def _cache_is_fresh(entry):
    if not entry:
        return False
    trained_at = entry.get("trained_at")
    if trained_at is None:
        return False
    return now() - trained_at < timedelta(hours=RANSOMWARE_RETRAIN_HOURS)


def _cleanup_history_if_needed(client):
    key = _client_key(client)
    current_time = now()
    with _cache_lock:
        previous = _cleanup_cache.get(key)
        if previous and current_time - previous < timedelta(hours=RANSOMWARE_CLEANUP_HOURS):
            return
        _cleanup_cache[key] = current_time
    cutoff = current_time - timedelta(days=RANSOMWARE_BASELINE_DAYS)
    ClientLog.objects.filter(
        client=client, action="ransomware_window_raw", timestamp__lt=cutoff
    ).delete()


def _learning_state(reason, sample_count=0, history_days=0):
    source = "learning"
    if history_days >= RANSOMWARE_BASELINE_DAYS - 0.1 and reason in {
        "not_enough_samples",
        "no_entropy_samples",
        "training_failed",
    }:
        source = "insufficient_data"
    return {
        "ready": False,
        "model": None,
        "source": source,
        "reason": reason,
        "sample_count": int(sample_count),
        "history_days": round(history_days, 2),
    }


def _get_training_rows(client):
    cutoff = now() - timedelta(days=RANSOMWARE_BASELINE_DAYS)
    logs = list(
        ClientLog.objects.filter(
            client=client, action="ransomware_window_raw", timestamp__gte=cutoff
        )
        .order_by("timestamp")
        .values("timestamp", "details")
    )
    rows = []
    first_valid_timestamp = None
    for log in logs:
        details = log.get("details")
        if not isinstance(details, dict):
            continue
        if details.get("test_data") is True:
            continue
        if details.get("training_eligible", True) is False:
            continue
        if details.get("entropy_available") is not True:
            continue
        rows.append(details)
        if first_valid_timestamp is None:
            first_valid_timestamp = log["timestamp"]
    if first_valid_timestamp is None:
        return {"rows": [], "history_days": 0.0}
    history_days = (now() - first_valid_timestamp).total_seconds() / 86400.0
    return {"rows": rows, "history_days": history_days}


def get_client_ransomware_model(client):
    cached = _get_cached_model(client)
    if _cache_is_fresh(cached):
        bundle = cached["model_bundle"]
        return {
            "ready": True,
            "model": bundle,
            "source": "personal_ransomware_cache",
            "reason": None,
            "sample_count": bundle.get("training_sample_count", 0),
            "history_days": round(cached.get("history_days", 0), 2),
        }
    history = _get_training_rows(client)
    rows = history["rows"]
    history_days = history["history_days"]
    if not rows:
        return _learning_state(reason="no_entropy_samples", sample_count=0, history_days=0)
    if history_days < RANSOMWARE_MIN_DAYS:
        return _learning_state(
            reason="not_enough_days", sample_count=len(rows), history_days=history_days
        )
    if len(rows) < RANSOMWARE_MIN_SAMPLES:
        return _learning_state(
            reason="not_enough_samples",
            sample_count=len(rows),
            history_days=history_days,
        )
    model_bundle = train_personal_ransomware_model(rows, min_samples=RANSOMWARE_MIN_SAMPLES)
    if model_bundle is None:
        return _learning_state(
            reason="training_failed", sample_count=len(rows), history_days=history_days
        )
    _set_cached_model(client, model_bundle, history_days)
    return {
        "ready": True,
        "model": model_bundle,
        "source": "personal_ransomware_trained",
        "reason": None,
        "sample_count": model_bundle.get("training_sample_count", 0),
        "history_days": round(history_days, 2),
    }
