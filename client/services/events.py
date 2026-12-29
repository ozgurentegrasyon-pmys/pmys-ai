import logging
from datetime import timedelta

from django.apps import apps
from django.db import transaction
from django.utils.timezone import now

from client.models import AgentEvent

logger = logging.getLogger(__name__)


MODEL_EVENTS = ("package_simulation_result",)


def process_next_event(*, model_only=None, process_only=None):
    with transaction.atomic():
        pending = AgentEvent.objects.select_for_update(skip_locked=True).filter(
            processed_at__isnull=True,
            retry_at__lte=now(),
            attempts__lt=5,
        )
        if model_only is True:
            pending = pending.filter(payload__action__in=MODEL_EVENTS)
        elif model_only is False:
            pending = pending.exclude(payload__action__in=MODEL_EVENTS)
        if process_only is True:
            pending = pending.filter(payload__action="process_telemetry")
        elif process_only is False:
            pending = pending.exclude(payload__action="process_telemetry")
        event = pending.order_by("received_at", "pk").first()
        if not event:
            return False
        try:
            with transaction.atomic():
                apps.get_app_config("client").process_telemetry(event.payload)
            event.processed_at = now()
            event.error = ""
        except Exception as exc:
            event.attempts += 1
            event.retry_at = now() + timedelta(seconds=min(300, 10**event.attempts))
            event.error = str(exc)[:1000]
            logger.exception("AI event processing failed for %s", event.event_id)
        event.save(update_fields=["processed_at", "attempts", "retry_at", "error"])
        return True
