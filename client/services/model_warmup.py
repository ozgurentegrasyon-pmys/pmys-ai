import fcntl
import json
import logging
import time
from pathlib import Path

from django.http import JsonResponse
from django.views.decorators.http import require_GET

from client.ai_service import AIService, AIServiceUnavailable

logger = logging.getLogger(__name__)
STATE = Path("/app/data/model-warmup.lock")


def model_tag(name):
    if ":" not in name.rsplit("/", 1)[-1]:
        return name + ":latest"
    return name


def model_list(service, endpoint):
    response = service._get_session().get(
        service.host + endpoint, timeout=(service.connect_timeout, service.health_timeout)
    )
    response.raise_for_status()
    rows = response.json()["models"]
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("name"), str) for row in rows
    ):
        raise ValueError("Model listesi okunamadı.")
    return rows


def is_ready(service, rows):
    return any(
        model_tag(row["name"]) == model_tag(service.model)
        and (not row.get("context_length") or row["context_length"] >= service.num_ctx)
        for row in rows
    )


def profile_key(service):
    return [service.host, service.model, service.num_ctx, service.keep_alive]


def worker_status(service):
    try:
        with STATE.open() as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                key, status = json.load(stream)
                if key == profile_key(service):
                    return status
    except (OSError, ValueError):
        pass
    return None


@require_GET
def model_status(request):
    name = ""
    status = "unavailable"
    try:
        service = AIService()
        name = service.model
        pending = worker_status(service)
        if pending == "loading":
            status = "loading"
        elif is_ready(service, model_list(service, "/api/ps")):
            status = "ready"
        elif pending != "unavailable":
            available = model_list(service, "/api/tags")
            if any(model_tag(row["name"]) == model_tag(name) for row in available):
                status = "idle"
    except (AIServiceUnavailable, OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    result = JsonResponse({"model": name, "status": status})
    result["Cache-Control"] = "no-store"
    return result


class Warmup:
    def __init__(self, stream):
        self.stream = stream
        self.prepared = None
        self.last_state = None
        self.loaded_at = 0

    def mark(self, key, status):
        state = [key, status]
        if self.last_state != state:
            self.stream.seek(0)
            self.stream.truncate()
            json.dump(state, self.stream)
            self.stream.flush()
            self.last_state = state

    def check(self):
        service = AIService()
        key = profile_key(service)
        if not service.local_host or service.keep_alive in (0, "0"):
            self.prepared = None
            self.mark(key, "idle")
            return
        if self.prepared == key and service.keep_alive != -1:
            return
        try:
            rows = model_list(service, "/api/ps")
            if self.prepared == key and is_ready(service, rows):
                self.mark(key, "ready")
                return
            if self.prepared == key and time.monotonic() - self.loaded_at < 60:
                self.mark(key, "idle")
                return
            target = model_tag(service.model)
            running = {model_tag(row["name"]) for row in rows}
            previous = (
                model_tag(self.prepared[1])
                if self.prepared is not None and self.prepared[0] == service.host
                else None
            )
            if running and target not in running and running != {previous}:
                self.mark(key, "idle")
                return
            self.mark(key, "loading")
            response = service._get_session().post(
                service.host + "/api/generate",
                json={
                    "model": service.model,
                    "options": {"num_ctx": service.num_ctx},
                    "keep_alive": service.keep_alive,
                    "stream": False,
                },
                timeout=(service.connect_timeout, service.max_read_timeout),
            )
            response.raise_for_status()
            if response.json().get("done") is not True or not is_ready(
                service, model_list(service, "/api/ps")
            ):
                raise ValueError("Model belleğe yüklenemedi.")
        except (AIServiceUnavailable, OSError, ValueError, TypeError, KeyError, AttributeError):
            self.mark(key, "unavailable")
            raise
        self.prepared = key
        self.loaded_at = time.monotonic()
        self.mark(key, "ready")


def maintain_model():
    delay = 5
    while True:
        try:
            with STATE.open("a+") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                worker = Warmup(stream)
                while True:
                    try:
                        worker.check()
                        delay = 5
                    except (
                        AIServiceUnavailable,
                        OSError,
                        ValueError,
                        TypeError,
                        KeyError,
                        AttributeError,
                    ) as exc:
                        if delay == 5:
                            logger.warning("Model hazırlığı ertelendi (%s).", type(exc).__name__)
                        time.sleep(delay)
                        delay = min(delay * 2, 300)
                    else:
                        time.sleep(20)
        except OSError as exc:
            logger.warning("Model hazırlık durumu açılamadı (%s).", type(exc).__name__)
            time.sleep(60)
