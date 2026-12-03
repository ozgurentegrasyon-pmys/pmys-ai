import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0015_remove_clientcommandaudit_detected_technique")]
    operations = [
        migrations.AddField(
            model_name="client",
            name="pmys_device_id",
            field=models.UUIDField(blank=True, null=True, unique=True),
        ),
        migrations.CreateModel(
            name="AgentEvent",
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
                ("event_id", models.UUIDField()),
                ("payload", models.JSONField(default=dict)),
                ("received_at", models.DateTimeField(auto_now_add=True)),
                ("processed_at", models.DateTimeField(blank=True, null=True)),
                ("retry_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("attempts", models.PositiveIntegerField(default=0)),
                ("error", models.TextField(blank=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="agent_events",
                        to="client.client",
                    ),
                ),
            ],
            options={
                "indexes": [
                    models.Index(fields=["processed_at", "retry_at"], name="ai_event_pending")
                ],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("client", "event_id"), name="ai_client_event_unique"
                    )
                ],
            },
        ),
    ]
