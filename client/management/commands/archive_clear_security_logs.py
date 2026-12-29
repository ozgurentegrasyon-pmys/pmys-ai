import json
import os
from datetime import datetime, timezone
from pathlib import Path
from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import transaction
from client.models import ClientLog

SECURITY_ACTIONS = ("SECURITY_ALERT", "SYSTEM_WARNING", "RESOURCE_WASTE")


class Command(BaseCommand):
    help = "Mevcut güvenlik loglarını JSON dosyasına arşivler ve --execute verilirse veritabanından temizler."

    def add_arguments(self, parser):
        parser.add_argument(
            "--execute",
            action="store_true",
            help="Arşiv başarıyla yazıldıktan sonra kayıtları sil.",
        )
        parser.add_argument(
            "--output", help="Arşiv dosyası yolu (varsayılan: security_log_backups/)."
        )

    def handle(self, *args, **options):
        queryset = (
            ClientLog.objects.filter(action__in=SECURITY_ACTIONS)
            .select_related("client")
            .order_by("id")
        )
        count = queryset.count()
        if not options["execute"]:
            self.stdout.write(
                self.style.WARNING(
                    f"Kuru çalıştırma: {count} güvenlik logu arşivlenip silinecek. Gerçek işlem için --execute kullanın."
                )
            )
            return
        default_directory = Path(
            os.environ.get("PMYS_AI_LOG_ARCHIVE_DIR")
            or Path(settings.BASE_DIR) / "security_log_backups"
        )
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output_path = Path(
            options["output"] or default_directory / f"security_logs_{timestamp}.json"
        ).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        records = [
            {
                "id": log.id,
                "client_uuid": log.client.uuid,
                "client_hostname": log.client.hostname,
                "action": log.action,
                "timestamp": log.timestamp.isoformat(),
                "details": log.details,
            }
            for log in queryset.iterator(chunk_size=1000)
        ]
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(output_path, flags, 384)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as archive:
                json.dump(
                    {
                        "archive_version": 1,
                        "created_at": datetime.now(timezone.utc).isoformat(),
                        "actions": list(SECURITY_ACTIONS),
                        "count": len(records),
                        "records": records,
                    },
                    archive,
                    ensure_ascii=False,
                    indent=2,
                )
        except Exception:
            output_path.unlink(missing_ok=True)
            raise
        with transaction.atomic():
            deleted_count, _ = ClientLog.objects.filter(
                id__in=[record["id"] for record in records], action__in=SECURITY_ACTIONS
            ).delete()
        self.stdout.write(
            self.style.SUCCESS(
                f"{deleted_count} güvenlik logu temizlendi. Geri yüklenebilir arşiv: {output_path}"
            )
        )
