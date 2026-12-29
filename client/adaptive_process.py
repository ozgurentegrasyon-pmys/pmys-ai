import os
import threading
from collections import OrderedDict, defaultdict
from time import monotonic
from datetime import timedelta
from django.utils.timezone import now
from client.models import ClientLog
from client.ml_utils import train_personal_process_model

PROCESS_BASELINE_DAYS = max(1, min(int(os.environ.get("PROCESS_BASELINE_DAYS", "14")), 14))
PROCESS_MIN_DAYS = max(1, min(int(os.environ.get("PROCESS_MIN_DAYS", "3")), PROCESS_BASELINE_DAYS))
PROCESS_MIN_SNAPSHOTS = max(1, int(os.environ.get("PROCESS_MIN_SNAPSHOTS", "500")))
PROCESS_MIN_OBSERVATIONS = max(1, int(os.environ.get("PROCESS_MIN_OBSERVATIONS", "5000")))
PROCESS_MIN_PROCESS_SAMPLES = max(20, int(os.environ.get("PROCESS_MIN_PROCESS_SAMPLES", "50")))
PROCESS_RETRAIN_HOURS = max(1, int(os.environ.get("PROCESS_RETRAIN_HOURS", "24")))
PROCESS_RETENTION_HOURS = 24
LEARNING_CACHE_SECONDS = 180
LEARNING_CACHE_LIMIT = 4096
_learning_cache = OrderedDict()
_model_cache = {}
_cleanup_cache = {}
_cache_lock = threading.Lock()


def _normalize_process_name(process_name):
    if process_name is None:
        return None
    name = str(process_name).strip()
    if not name:
        return None
    return name[:100]


def _cache_key(client, process_name):
    return (str(client.uuid), _normalize_process_name(process_name))


def _get_cached_model(client, process_name):
    key = _cache_key(client, process_name)
    with _cache_lock:
        return _model_cache.get(key)


def _set_cached_model(
    client, process_name, model_bundle, history_days, snapshot_count, observation_count
):
    key = _cache_key(client, process_name)
    with _cache_lock:
        _learning_cache.pop(key, None)
        _model_cache[key] = {
            "model_bundle": model_bundle,
            "trained_at": now(),
            "history_days": history_days,
            "snapshot_count": snapshot_count,
            "observation_count": observation_count,
        }


def _cache_is_fresh(cache_entry):
    if not cache_entry:
        return False
    trained_at = cache_entry.get("trained_at")
    if trained_at is None:
        return False
    return now() - trained_at < timedelta(hours=PROCESS_RETRAIN_HOURS)


def _cleanup_history_if_needed(client):
    client_key = str(client.uuid)
    current_time = now()
    with _cache_lock:
        last_cleanup = _cleanup_cache.get(client_key)
        if last_cleanup and current_time - last_cleanup < timedelta(hours=PROCESS_RETENTION_HOURS):
            return
        _cleanup_cache[client_key] = current_time
    cutoff = current_time - timedelta(days=PROCESS_BASELINE_DAYS)
    ClientLog.objects.filter(
        client=client, action="process_snapshot_raw", timestamp__lt=cutoff
    ).delete()


def _base_state(
    ready,
    source,
    reason,
    history_days,
    snapshot_count,
    observation_count,
    process_sample_count=0,
    model=None,
):
    return {
        "ready": ready,
        "source": source,
        "reason": reason,
        "model": model,
        "history_days": round(history_days, 2),
        "snapshot_count": int(snapshot_count),
        "observation_count": int(observation_count),
        "process_sample_count": int(process_sample_count),
    }


def _not_ready_source(history_days):
    if history_days >= PROCESS_BASELINE_DAYS - 0.1:
        return "insufficient_data"
    return "learning"


def _load_client_process_history(client, requested_process_names):
    requested_names = {
        name
        for name in (
            _normalize_process_name(process_name) for process_name in requested_process_names
        )
        if name
    }
    cutoff = now() - timedelta(days=PROCESS_BASELINE_DAYS)
    logs = (
        ClientLog.objects.filter(
            client=client, action="process_snapshot_raw", timestamp__gte=cutoff
        )
        .order_by("timestamp")
        .values_list("timestamp", "details")
        .iterator(chunk_size=32)
    )
    first_timestamp = None
    snapshot_count = 0
    observation_count = 0
    rows_by_name = defaultdict(list)
    for timestamp, details in logs:
        if first_timestamp is None:
            first_timestamp = timestamp
        if not isinstance(details, dict):
            continue
        if details.get("test_data") is True:
            continue
        processes = details.get("processes", [])
        if not isinstance(processes, list):
            continue
        snapshot_count += 1
        for process in processes:
            if not isinstance(process, dict):
                continue
            observation_count += 1
            process_name = _normalize_process_name(process.get("name"))
            if not process_name or process_name not in requested_names:
                continue
            is_zombie = (
                process.get("is_zombie") is True
                or str(process.get("status", "")).lower() == "zombie"
            )
            if is_zombie:
                continue
            if process.get("test_data") is True:
                continue
            rows_by_name[process_name].append(process)
    return {
        "logs_exist": first_timestamp is not None,
        "history_days": (now() - first_timestamp).total_seconds() / 86400.0
        if first_timestamp
        else 0.0,
        "snapshot_count": snapshot_count,
        "observation_count": observation_count,
        "rows_by_name": dict(rows_by_name),
    }


def get_client_process_model_states(client, process_names):
    normalized_names = []
    seen = set()
    for process_name in process_names:
        normalized = _normalize_process_name(process_name)
        if not normalized:
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        normalized_names.append(normalized)
    if not normalized_names:
        return {}
    _cleanup_history_if_needed(client)
    states = {}
    missing_names = []
    for process_name in normalized_names:
        cached = _get_cached_model(client, process_name)
        if _cache_is_fresh(cached):
            bundle = cached["model_bundle"]
            states[process_name] = _base_state(
                ready=True,
                source="personal_process_cache",
                reason=None,
                history_days=cached.get("history_days", 0),
                snapshot_count=cached.get("snapshot_count", 0),
                observation_count=cached.get("observation_count", 0),
                process_sample_count=bundle.get("training_sample_count", 0),
                model=bundle,
            )
        else:
            key = _cache_key(client, process_name)
            with _cache_lock:
                pending = _learning_cache.get(key)
                if pending and pending[0] > monotonic():
                    states[process_name] = pending[1].copy()
                    continue
                _learning_cache.pop(key, None)
            missing_names.append(process_name)
    if not missing_names:
        return states
    updates = _train_process_states(client, missing_names)
    expires = monotonic() + LEARNING_CACHE_SECONDS
    with _cache_lock:
        for name, state in updates.items():
            if state["ready"] or state["reason"] == "training_failed":
                continue
            key = _cache_key(client, name)
            _learning_cache[key] = (expires, state.copy())
            _learning_cache.move_to_end(key)
        while len(_learning_cache) > LEARNING_CACHE_LIMIT:
            _learning_cache.popitem(last=False)
    states.update(updates)
    return states


def _train_process_states(client, missing_names):
    states = {}
    history = _load_client_process_history(client, missing_names)
    history_days = history["history_days"]
    snapshot_count = history["snapshot_count"]
    observation_count = history["observation_count"]
    if not history["logs_exist"]:
        for process_name in missing_names:
            states[process_name] = _base_state(
                ready=False,
                source="learning",
                reason="no_history",
                history_days=0,
                snapshot_count=0,
                observation_count=0,
                process_sample_count=0,
                model=None,
            )
        return states
    if history_days < PROCESS_MIN_DAYS:
        for process_name in missing_names:
            process_rows = history["rows_by_name"].get(process_name, [])
            states[process_name] = _base_state(
                ready=False,
                source="learning",
                reason="not_enough_days",
                history_days=history_days,
                snapshot_count=snapshot_count,
                observation_count=observation_count,
                process_sample_count=len(process_rows),
                model=None,
            )
        return states
    if snapshot_count < PROCESS_MIN_SNAPSHOTS:
        source = _not_ready_source(history_days)
        for process_name in missing_names:
            process_rows = history["rows_by_name"].get(process_name, [])
            states[process_name] = _base_state(
                ready=False,
                source=source,
                reason="not_enough_snapshots",
                history_days=history_days,
                snapshot_count=snapshot_count,
                observation_count=observation_count,
                process_sample_count=len(process_rows),
                model=None,
            )
        return states
    if observation_count < PROCESS_MIN_OBSERVATIONS:
        source = _not_ready_source(history_days)
        for process_name in missing_names:
            process_rows = history["rows_by_name"].get(process_name, [])
            states[process_name] = _base_state(
                ready=False,
                source=source,
                reason="not_enough_observations",
                history_days=history_days,
                snapshot_count=snapshot_count,
                observation_count=observation_count,
                process_sample_count=len(process_rows),
                model=None,
            )
        return states
    for process_name in missing_names:
        training_rows = history["rows_by_name"].get(process_name, [])
        process_sample_count = len(training_rows)
        if process_sample_count < PROCESS_MIN_PROCESS_SAMPLES:
            source = _not_ready_source(history_days)
            states[process_name] = _base_state(
                ready=False,
                source=source,
                reason="not_enough_process_samples",
                history_days=history_days,
                snapshot_count=snapshot_count,
                observation_count=observation_count,
                process_sample_count=process_sample_count,
                model=None,
            )
            continue
        model_bundle = train_personal_process_model(
            training_rows, min_samples=PROCESS_MIN_PROCESS_SAMPLES
        )
        if model_bundle is None:
            states[process_name] = _base_state(
                ready=False,
                source="learning",
                reason="training_failed",
                history_days=history_days,
                snapshot_count=snapshot_count,
                observation_count=observation_count,
                process_sample_count=process_sample_count,
                model=None,
            )
            continue
        _set_cached_model(
            client,
            process_name,
            model_bundle,
            history_days,
            snapshot_count,
            observation_count,
        )
        states[process_name] = _base_state(
            ready=True,
            source="personal_process_trained",
            reason=None,
            history_days=history_days,
            snapshot_count=snapshot_count,
            observation_count=observation_count,
            process_sample_count=model_bundle.get("training_sample_count", 0),
            model=model_bundle,
        )
    return states
