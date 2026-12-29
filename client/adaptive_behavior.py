import os
import threading
from datetime import timedelta
from django.utils.timezone import now, localtime
from client.models import ClientLog
from client.ml_utils import train_personal_user_behavior_model

USER_BEHAVIOR_BASELINE_DAYS = max(
    1, min(int(os.environ.get("USER_BEHAVIOR_BASELINE_DAYS", "14")), 14)
)
USER_BEHAVIOR_MIN_DAYS = max(
    1,
    min(int(os.environ.get("USER_BEHAVIOR_MIN_DAYS", "7")), USER_BEHAVIOR_BASELINE_DAYS),
)
USER_BEHAVIOR_MIN_SAMPLES = max(50, int(os.environ.get("USER_BEHAVIOR_MIN_SAMPLES", "200")))
USER_BEHAVIOR_RETRAIN_HOURS = max(1, int(os.environ.get("USER_BEHAVIOR_RETRAIN_HOURS", "24")))
USER_BEHAVIOR_CLEANUP_HOURS = 24
_model_cache = {}
_cleanup_cache = {}
_cache_lock = threading.Lock()


def normalize_behavior_username(username):
    if username is None:
        return "unknown"
    username = str(username).strip()
    if not username:
        return "unknown"
    return username[:150]


def _cache_key(client, username):
    return (str(client.uuid), normalize_behavior_username(username))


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
    return now() - trained_at < timedelta(hours=USER_BEHAVIOR_RETRAIN_HOURS)


def _cleanup_history_if_needed(client):
    client_key = str(client.uuid)
    current_time = now()
    with _cache_lock:
        last_cleanup = _cleanup_cache.get(client_key)
        if last_cleanup and current_time - last_cleanup < timedelta(
            hours=USER_BEHAVIOR_CLEANUP_HOURS
        ):
            return
        _cleanup_cache[client_key] = current_time
    cutoff = current_time - timedelta(days=USER_BEHAVIOR_BASELINE_DAYS)
    ClientLog.objects.filter(client=client, action="user_activity", timestamp__lt=cutoff).delete()


def _learning_state(reason, sample_count=0, history_days=0):
    source = "learning"
    if history_days >= USER_BEHAVIOR_BASELINE_DAYS - 0.1 and reason in {
        "not_enough_samples",
        "no_valid_samples",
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


def activity_sample(details):
    if not isinstance(details, dict) or details.get("test_data") is True:
        return None
    if details.get("sensor_available", True) is not True:
        return None
    user = details.get("username")
    if not isinstance(user, str) or not 0 < len(user.strip()) <= 150:
        return None
    username = normalize_behavior_username(user)
    score = details.get("activity_score")
    if username.casefold() == "unknown" or isinstance(score, bool):
        return None
    try:
        score = float(score)
    except (TypeError, ValueError, OverflowError):
        return None
    if 0 <= score <= 100:
        return username, score
    return None


def _get_training_rows(client, username):
    end = now()
    logs = (
        ClientLog.objects.filter(
            client=client,
            action="user_activity",
            timestamp__gte=end - timedelta(days=USER_BEHAVIOR_BASELINE_DAYS),
            timestamp__lte=end,
        )
        .order_by("timestamp", "pk")
        .values("timestamp", "details")
    )
    training_rows = []
    first_valid_timestamp = None
    for log in logs.iterator():
        details = log["details"]
        sample = activity_sample(details)
        if sample is None or sample[0] != username:
            continue
        activity_score = sample[1]
        timestamp = localtime(log["timestamp"])
        hour = details.get("hour")
        weekday = details.get("weekday")
        if type(hour) not in (int, float) or not 0 <= hour < 24:
            hour = timestamp.hour + timestamp.minute / 60.0
        if type(weekday) is not int or not 0 <= weekday < 7:
            weekday = timestamp.weekday()
        row = dict(details)
        row["activity_score"] = activity_score
        row["hour"] = hour
        row["weekday"] = weekday
        training_rows.append(row)
        if first_valid_timestamp is None:
            first_valid_timestamp = log["timestamp"]
    if first_valid_timestamp is None:
        return {"rows": [], "history_days": 0.0}
    history_days = (now() - first_valid_timestamp).total_seconds() / 86400.0
    return {"rows": training_rows, "history_days": history_days}


def get_user_behavior_model(client, username):
    username = normalize_behavior_username(username)
    if username == "unknown":
        return _learning_state(reason="unknown_user", sample_count=0, history_days=0)
    cached = _get_cached_model(client, username)
    if _cache_is_fresh(cached):
        bundle = cached["model_bundle"]
        return {
            "ready": True,
            "model": bundle,
            "source": "personal_behavior_cache",
            "reason": None,
            "sample_count": bundle.get("training_sample_count", 0),
            "history_days": round(cached.get("history_days", 0), 2),
        }
    history = _get_training_rows(client, username)
    training_rows = history["rows"]
    history_days = history["history_days"]
    if not training_rows:
        return _learning_state(reason="no_valid_samples", sample_count=0, history_days=history_days)
    if history_days < USER_BEHAVIOR_MIN_DAYS:
        return _learning_state(
            reason="not_enough_days",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    if len(training_rows) < USER_BEHAVIOR_MIN_SAMPLES:
        return _learning_state(
            reason="not_enough_samples",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    model_bundle = train_personal_user_behavior_model(
        training_rows, min_samples=USER_BEHAVIOR_MIN_SAMPLES
    )
    if model_bundle is None:
        return _learning_state(
            reason="training_failed",
            sample_count=len(training_rows),
            history_days=history_days,
        )
    _set_cached_model(client, username, model_bundle, history_days)
    return {
        "ready": True,
        "model": model_bundle,
        "source": "personal_behavior_trained",
        "reason": None,
        "sample_count": model_bundle.get("training_sample_count", 0),
        "history_days": round(history_days, 2),
    }
