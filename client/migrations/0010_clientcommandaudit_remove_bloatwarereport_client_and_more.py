import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0009_bloatwarerule_bloatwarereport")]
    operations = [
        migrations.CreateModel(
            name="ClientCommandAudit",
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
                ("command_sequence", models.TextField(verbose_name="Komut Silsilesi")),
                (
                    "analysis_report",
                    models.TextField(blank=True, null=True, verbose_name="LLM Analiz Raporu"),
                ),
                (
                    "risk_score",
                    models.IntegerField(default=0, verbose_name="Risk Skoru (0-10)"),
                ),
                ("is_detected_by_ai", models.BooleanField(default=False)),
                ("timestamp", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="command_audits",
                        to="client.client",
                    ),
                ),
            ],
        ),
        migrations.RemoveField(model_name="bloatwarereport", name="client"),
        migrations.DeleteModel(name="BloatwareRule"),
        migrations.DeleteModel(name="BloatwareReport"),
    ]
