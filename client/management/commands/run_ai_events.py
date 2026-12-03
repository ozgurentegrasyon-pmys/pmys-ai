import time

from django.apps import apps
from django.core.management.base import BaseCommand
from django.db import close_old_connections

from client.services.events import process_next_event
from client.services.model_loader import load_active_models
from policy.delivery import process_next_policy_delivery


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        load_active_models(apps.get_app_config("client"))
        while True:
            close_old_connections()
            processed = process_next_event()
            policy_processed = process_next_policy_delivery()
            if options["once"]:
                return
            if not processed and not policy_processed:
                time.sleep(2)
