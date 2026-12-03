import django.db.models.deletion
import django.utils.timezone
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("client", "0016_main_integration"),
        ("policy", "0004_remove_policylog_assigned_to_remove_policylog_policy"),
        ("user", "0003_remove_user_password"),
    ]

    operations = [
        migrations.CreateModel(
            name="PolicyDelivery",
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
                ("payload", models.JSONField(default=dict)),
                ("event_id", models.UUIDField(default=uuid.uuid4, unique=True)),
                ("task_id", models.UUIDField(blank=True, null=True)),
                ("status", models.CharField(default="queued", max_length=20)),
                ("attempts", models.PositiveIntegerField(default=0)),
                ("retry_at", models.DateTimeField(default=django.utils.timezone.now)),
                ("error", models.TextField(blank=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, to="client.client"
                    ),
                ),
                (
                    "policy",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, to="policy.policy"
                    ),
                ),
                (
                    "user",
                    models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, to="user.user"),
                ),
            ],
            options={
                "constraints": [
                    models.UniqueConstraint(
                        fields=("client", "user", "policy"),
                        name="ai_policy_recipient_unique",
                    )
                ],
            },
        ),
    ]
