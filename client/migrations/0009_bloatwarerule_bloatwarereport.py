import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0008_alter_client_uuid_clientzombiereport")]
    operations = [
        migrations.CreateModel(
            name="BloatwareRule",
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
                ("name", models.CharField(max_length=200)),
                ("description", models.TextField(blank=True)),
                ("logic", models.CharField(default="AND", max_length=10)),
                ("severity", models.CharField(default="warning", max_length=20)),
                ("enabled", models.BooleanField(default=True)),
                ("conditions", models.JSONField(default=list)),
                ("safelist", models.JSONField(default=list)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
        ),
        migrations.CreateModel(
            name="BloatwareReport",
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
                ("total_apps_checked", models.IntegerField(default=0)),
                ("total_wasted_mb", models.FloatField(default=0.0)),
                ("detections", models.JSONField(default=list)),
                ("threshold_used", models.FloatField(default=0.5)),
                ("model_ready", models.BooleanField(default=False)),
                ("timestamp", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="bloatware_reports",
                        to="client.client",
                    ),
                ),
            ],
        ),
    ]
