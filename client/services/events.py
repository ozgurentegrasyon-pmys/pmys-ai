import logging
from datetime import timedelta

from django.apps import apps
from django.db import transaction
from django.utils.timezone import now

from client.models import AgentEvent

logger = logging.getLogger(__name__)


def process_next_event():
    with transaction.atomic():
        event = (
            AgentEvent.objects.select_for_update(skip_locked=True)
            .filter(
                processed_at__isnull=True,
                retry_at__lte=now(),
                attempts__lt=5,
            )
            .order_by("received_at")
            .first()
        )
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
