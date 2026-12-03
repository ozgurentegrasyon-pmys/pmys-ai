import threading
from django.apps import apps
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "İstemci bağlantı kontrolü ve log retention görevlerini çalıştırır."

    def handle(self, *args, **options):
        config = apps.get_app_config("client")
        threads = [
            threading.Thread(target=config.check_connections, name="pmys-connection-check"),
            threading.Thread(target=config.database_cleanup_task, name="pmys-log-cleanup"),
        ]
        for thread in threads:
            thread.start()
        self.stdout.write(self.style.SUCCESS("PMYS maintenance görevleri başlatıldı."))
        for thread in threads:
            thread.join()
