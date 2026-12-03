import os
import threading
from datetime import timedelta
from django.utils.timezone import now
from client.models import ClientLog
from client.ml_utils import train_personal_dlp_model

DLP_BASELINE_DAYS = max(1, min(int(os.environ.get("DLP_BASELINE_DAYS", "14")), 14))
DLP_MIN_DAYS = max(1, min(int(os.environ.get("DLP_MIN_DAYS", "7")), DLP_BASELINE_DAYS))
DLP_MIN_SAMPLES = int(os.environ.get("DLP_MIN_SAMPLES", "50"))
DLP_RETRAIN_HOURS = int(os.environ.get("DLP_RETRAIN_HOURS", "24"))
_model_cache = {}
_cache_lock = threading.Lock()


def _normalize_username(username):
    username = username or "unknown"
    username = str(username).strip()
    return username if username else "unknown"


def _cache_key(client, username):
    return (str(client.uuid), _normalize_username(username))


def _get_cached_model(client, username):
    key = _cache_key(client, username)
    with _cache_lock:
        return _model_cache.get(key)


def _set_cached_model(client, username, model_bundle, history_days):
    key = _cache_key(client, username)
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
    return now() - trained_at < timedelta(hours=DLP_RETRAIN_HOURS)


def _learning_state(reason, sample_count=0, history_days=0):
    return {
        "ready": False,
        "model": None,
        "source": "learning",
        "reason": reason,
        "sample_count": sample_count,
        "history_days": round(history_days, 2),
    }


def get_user_dlp_model(client, username):
    username = _normalize_username(username)
    cached = _get_cached_model(client, username)
    if _cache_is_fresh(cached):
        bundle = cached["model_bundle"]
        return {
            "ready": True,
            "source": "personal_dlp_cache",
            "model": bundle,
            "sample_count": bundle.get("training_sample_count", 0),
            "history_days": round(cached.get("history_days", 0), 2),
        }
    cutoff = now() - timedelta(days=DLP_BASELINE_DAYS)
    logs = list(
        ClientLog.objects.filter(
            client=client,
            action="dlp_transfer_raw",
            timestamp__gte=cutoff,
            details__username=username,
        )
        .order_by("timestamp")
        .values("timestamp", "details")
    )
    if not logs:
        return _learning_state(reason="no_history", sample_count=0, history_days=0)
    first_timestamp = logs[0]["timestamp"]
    history_days = (now() - first_timestamp).total_seconds() / 86400.0
    if history_days < DLP_MIN_DAYS:
        return _learning_state(
            reason="not_enough_days", sample_count=len(logs), history_days=history_days
        )
    training_rows = []
    for log in logs:
        details = log.get("details")
        if not isinstance(details, dict):
            continue
        if details.get("test_data") is True:
            continue
        if details.get("baseline_eligible", True) is False:
            continue
        training_rows.append(details)
    if len(training_rows) < DLP_MIN_SAMPLES:
        return _learning_state(
            reason="not_enough_samples",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    model_bundle = train_personal_dlp_model(training_rows)
    if model_bundle is None:
        return _learning_state(
            reason="training_failed",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    _set_cached_model(client, username, model_bundle, history_days)
    return {
        "ready": True,
        "source": "personal_dlp_trained",
        "model": model_bundle,
        "sample_count": model_bundle.get("training_sample_count", 0),
        "history_days": round(history_days, 2),
    }
