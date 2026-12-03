import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0007_clientsecurityaudit")]
    operations = [
        migrations.AlterField(
            model_name="client",
            name="uuid",
            field=models.CharField(db_index=True, max_length=200, unique=True),
        ),
        migrations.CreateModel(
            name="ClientZombieReport",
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
                ("total_processes", models.IntegerField(default=0)),
                ("zombie_count", models.IntegerField(default=0)),
                ("critical_count", models.IntegerField(default=0)),
                ("warning_count", models.IntegerField(default=0)),
                ("top_risky_processes", models.JSONField(blank=True, default=list)),
                ("timestamp", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="zombie_reports",
                        to="client.client",
                    ),
                ),
            ],
        ),
    ]
