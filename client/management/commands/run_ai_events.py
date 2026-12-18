import time
from concurrent.futures import ThreadPoolExecutor

from django.apps import apps
from django.core.management.base import BaseCommand
from django.db import close_old_connections

from client.services.events import process_next_event
from client.services.model_loader import load_active_models
from policy.delivery import process_next_policy_delivery


def process_model_event():
    close_old_connections()
    try:
        return process_next_event(model_only=True)
    finally:
        close_old_connections()


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        load_active_models(apps.get_app_config("client"))
        if options["once"]:
            close_old_connections()
            process_next_event()
            process_next_policy_delivery()
            return
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="pmys-analysis") as pool:
            analysis = None
            next_check = 0.0
            while True:
                close_old_connections()
                if analysis is not None and analysis.done():
                    next_check = time.monotonic() + (0 if analysis.result() else 2)
                    analysis = None
                if analysis is None and time.monotonic() >= next_check:
                    analysis = pool.submit(process_model_event)
                processed = process_next_event(model_only=False)
                policy_processed = process_next_policy_delivery()
                if not processed and not policy_processed:
                    time.sleep(2)
