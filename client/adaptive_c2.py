import os
import threading
from datetime import timedelta
from django.utils.timezone import now
from client.models import ClientLog
from client.ml_utils import train_personal_c2_model

C2_BASELINE_DAYS = max(1, min(int(os.environ.get("C2_BASELINE_DAYS", "14")), 14))
C2_MIN_DAYS = max(1, min(int(os.environ.get("C2_MIN_DAYS", "3")), C2_BASELINE_DAYS))
C2_MIN_SAMPLES = max(100, int(os.environ.get("C2_MIN_SAMPLES", "500")))
C2_RETRAIN_HOURS = max(1, int(os.environ.get("C2_RETRAIN_HOURS", "24")))
C2_CLEANUP_HOURS = 24
_model_cache = {}
_cleanup_cache = {}
_cache_lock = threading.Lock()


def _client_key(client):
    return str(client.uuid)


def _get_cached_model(client):
    key = _client_key(client)
    with _cache_lock:
        return _model_cache.get(key)


def _set_cached_model(client, model_bundle, history_days):
    key = _client_key(client)
    with _cache_lock:
        _model_cache[key] = {
            "model_bundle": model_bundle,
            "trained_at": now(),
            "history_days": history_days,
        }


def _cache_is_fresh(cache_entry):
    if not cache_entry:
        return False
    trained_at = cache_entry.get("trained_at")
    if trained_at is None:
        return False
    return now() - trained_at < timedelta(hours=C2_RETRAIN_HOURS)


def _cleanup_history_if_needed(client):
    key = _client_key(client)
    current_time = now()
    with _cache_lock:
        last_cleanup = _cleanup_cache.get(key)
        if last_cleanup and current_time - last_cleanup < timedelta(hours=C2_CLEANUP_HOURS):
            return
        _cleanup_cache[key] = current_time
    cutoff = current_time - timedelta(days=C2_BASELINE_DAYS)
    ClientLog.objects.filter(client=client, action="c2_window_raw", timestamp__lt=cutoff).delete()


def _learning_state(reason, sample_count=0, history_days=0):
    source = "learning"
    if history_days >= C2_BASELINE_DAYS - 0.1 and reason in {
        "not_enough_samples",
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
    cutoff = now() - timedelta(days=C2_BASELINE_DAYS)
    logs = list(
        ClientLog.objects.filter(client=client, action="c2_window_raw", timestamp__gte=cutoff)
        .order_by("timestamp")
        .values("timestamp", "details")
    )
    training_rows = []
    first_valid_timestamp = None
    for log in logs:
        details = log.get("details")
        if not isinstance(details, dict):
            continue
        if details.get("test_data") is True:
            continue
        if details.get("baseline_eligible", True) is False:
            continue
        if not details.get("dst_ip"):
            continue
        if details.get("dst_port") is None:
            continue
        training_rows.append(details)
        if first_valid_timestamp is None:
            first_valid_timestamp = log["timestamp"]
    if first_valid_timestamp is None:
        return {"rows": [], "history_days": 0.0}
    history_days = (now() - first_valid_timestamp).total_seconds() / 86400.0
    return {"rows": training_rows, "history_days": history_days}


def get_client_c2_model(client):
    cached = _get_cached_model(client)
    if _cache_is_fresh(cached):
        bundle = cached["model_bundle"]
        return {
            "ready": True,
            "model": bundle,
            "source": "personal_c2_cache",
            "reason": None,
            "sample_count": bundle.get("training_sample_count", 0),
            "history_days": round(cached.get("history_days", 0), 2),
        }
    history = _get_training_rows(client)
    training_rows = history["rows"]
    history_days = history["history_days"]
    if not training_rows:
        return _learning_state(reason="no_history", sample_count=0, history_days=0)
    if history_days < C2_MIN_DAYS:
        return _learning_state(
            reason="not_enough_days",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    if len(training_rows) < C2_MIN_SAMPLES:
        return _learning_state(
            reason="not_enough_samples",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    model_bundle = train_personal_c2_model(training_rows, min_samples=C2_MIN_SAMPLES)
    if model_bundle is None:
        return _learning_state(
            reason="training_failed",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    _set_cached_model(client, model_bundle, history_days)
    return {
        "ready": True,
        "model": model_bundle,
        "source": "personal_c2_trained",
        "reason": None,
        "sample_count": model_bundle.get("training_sample_count", 0),
        "history_days": round(history_days, 2),
    }
