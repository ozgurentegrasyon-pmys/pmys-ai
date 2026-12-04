import threading
from django.apps import apps
from django.core.management.base import BaseCommand

from client.services.model_warmup import maintain_model


class Command(BaseCommand):
    help = "Modeli hazırlar, istemci bağlantılarını ve günlüklerin saklama süresini denetler."

    def handle(self, *args, **options):
        config = apps.get_app_config("client")
        threads = [
            threading.Thread(target=maintain_model, name="pmys-model-warmup", daemon=True),
            threading.Thread(target=config.check_connections, name="pmys-connection-check"),
            threading.Thread(target=config.database_cleanup_task, name="pmys-log-cleanup"),
        ]
        for thread in threads:
            thread.start()
        self.stdout.write(self.style.SUCCESS("Bakım görevleri başlatıldı."))
        for thread in threads:
            thread.join()
