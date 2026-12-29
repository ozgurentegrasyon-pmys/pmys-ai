import time
from concurrent.futures import ThreadPoolExecutor

from django.apps import apps
from django.core.management.base import BaseCommand
from django.db import close_old_connections

from client.services.events import process_next_event
from client.services.model_loader import load_active_models
from policy.delivery import process_next_policy_delivery


def process_background_event(filters):
    close_old_connections()
    try:
        return process_next_event(**filters)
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
        queues = ({"model_only": True}, {"process_only": True})
        running = {}
        next_check = [0.0] * len(queues)
        with ThreadPoolExecutor(
            max_workers=len(queues), thread_name_prefix="pmys-analysis"
        ) as pool:
            while True:
                close_old_connections()
                for index, filters in enumerate(queues):
                    future = running.get(index)
                    if future is not None:
                        if not future.done():
                            continue
                        next_check[index] = time.monotonic() + (0 if future.result() else 2)
                        del running[index]
                    if time.monotonic() >= next_check[index]:
                        running[index] = pool.submit(process_background_event, filters)
                processed = process_next_event(model_only=False, process_only=False)
                policy_processed = process_next_policy_delivery()
                if not processed and not policy_processed:
                    time.sleep(2)
