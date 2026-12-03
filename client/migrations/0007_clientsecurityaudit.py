import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0006_client_last_seen_client_status_client_system_info")]
    operations = [
        migrations.CreateModel(
            name="ClientSecurityAudit",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                (
                    "sshd_config",
                    models.TextField(blank=True, null=True, verbose_name="SSH Ayarları"),
                ),
                (
                    "password_policy",
                    models.TextField(blank=True, null=True, verbose_name="Parola Politikası"),
                ),
                (
                    "pending_patches",
                    models.JSONField(
                        blank=True,
                        default=list,
                        null=True,
                        verbose_name="Bekleyen Yamalar",
                    ),
                ),
                (
                    "total_missing_patches",
                    models.IntegerField(default=0, verbose_name="Toplam Eksik Yama"),
                ),
                (
                    "last_audit_time",
                    models.DateTimeField(
                        default=django.utils.timezone.now,
                        verbose_name="Son Denetim Zamanı",
                    ),
                ),
                (
                    "client",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="security_audit",
                        to="client.client",
                    ),
                ),
            ],
        )
    ]
