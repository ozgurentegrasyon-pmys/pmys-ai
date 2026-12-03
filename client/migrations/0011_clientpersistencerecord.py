import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0010_clientcommandaudit_remove_bloatwarereport_client_and_more")]
    operations = [
        migrations.CreateModel(
            name="ClientPersistenceRecord",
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
                    "item_type",
                    models.CharField(
                        choices=[
                            ("cron", "Cron Job"),
                            ("systemd", "Systemd Service"),
                            ("timer", "Systemd Timer"),
                            ("other", "Other"),
                        ],
                        max_length=20,
                    ),
                ),
                (
                    "source_path",
                    models.CharField(blank=True, max_length=500, null=True),
                ),
                ("content", models.TextField(verbose_name="İçerik / Komut")),
                (
                    "analysis_report",
                    models.TextField(blank=True, null=True, verbose_name="AI Analiz Özeti"),
                ),
                (
                    "risk_score",
                    models.IntegerField(default=0, verbose_name="Risk Skoru (0-10)"),
                ),
                ("is_suspicious", models.BooleanField(default=False)),
                ("detected_at", models.DateTimeField(auto_now_add=True)),
                ("last_seen_at", models.DateTimeField(auto_now=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="persistence_records",
                        to="client.client",
                    ),
                ),
            ],
        )
    ]
