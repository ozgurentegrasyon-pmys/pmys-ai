import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0011_clientpersistencerecord")]
    operations = [
        migrations.CreateModel(
            name="PackageSimulationReport",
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
                ("package_name", models.CharField(max_length=200)),
                ("action_type", models.CharField(default="remove", max_length=20)),
                (
                    "raw_data",
                    models.TextField(blank=True, null=True, verbose_name="Ham Bağımlılık Verisi"),
                ),
                (
                    "analysis_report",
                    models.TextField(blank=True, null=True, verbose_name="AI Risk Analizi"),
                ),
                (
                    "risk_score",
                    models.IntegerField(default=0, verbose_name="Risk Skoru (0-10)"),
                ),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="package_simulations",
                        to="client.client",
                    ),
                ),
            ],
        )
    ]
