import uuid
from django.db import migrations, models
import django.utils.timezone


def populate_package_simulation_job_ids(apps, schema_editor):
    PackageSimulationReport = apps.get_model("client", "PackageSimulationReport")
    for report in PackageSimulationReport.objects.filter(job_id__isnull=True).iterator():
        report.job_id = uuid.uuid4()
        report.save(update_fields=["job_id"])


def clear_package_simulation_job_ids(apps, schema_editor):
    PackageSimulationReport = apps.get_model("client", "PackageSimulationReport")
    PackageSimulationReport.objects.update(job_id=None)


class Migration(migrations.Migration):
    dependencies = [("client", "0012_packagesimulationreport")]
    operations = [
        migrations.AlterField(
            model_name="client",
            name="last_seen",
            field=models.DateTimeField(db_index=True, default=django.utils.timezone.now),
        ),
        migrations.AddField(
            model_name="packagesimulationreport",
            name="job_id",
            field=models.UUIDField(editable=False, null=True),
        ),
        migrations.RunPython(populate_package_simulation_job_ids, clear_package_simulation_job_ids),
        migrations.AlterField(
            model_name="packagesimulationreport",
            name="job_id",
            field=models.UUIDField(default=uuid.uuid4, editable=False, unique=True),
        ),
        migrations.AddField(
            model_name="packagesimulationreport",
            name="status",
            field=models.CharField(
                choices=[
                    ("pending", "Pending"),
                    ("completed", "Completed"),
                    ("failed", "Failed"),
                ],
                db_index=True,
                default="pending",
                max_length=20,
            ),
        ),
        migrations.AddField(
            model_name="packagesimulationreport",
            name="error_message",
            field=models.TextField(blank=True, default=""),
        ),
        migrations.AddField(
            model_name="packagesimulationreport",
            name="analysis_data",
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AddField(
            model_name="packagesimulationreport",
            name="completed_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddIndex(
            model_name="clientlog",
            index=models.Index(
                fields=["client", "action", "-timestamp"], name="cl_client_action_ts"
            ),
        ),
        migrations.AddIndex(
            model_name="clientlog",
            index=models.Index(fields=["action", "-timestamp"], name="cl_action_ts"),
        ),
        migrations.AddIndex(
            model_name="clientzombiereport",
            index=models.Index(fields=["client", "-timestamp"], name="cz_client_ts"),
        ),
        migrations.AddIndex(
            model_name="clientcommandaudit",
            index=models.Index(fields=["client", "-timestamp"], name="cca_client_ts"),
        ),
        migrations.AddIndex(
            model_name="clientpersistencerecord",
            index=models.Index(fields=["client", "-detected_at"], name="cpr_client_detected"),
        ),
        migrations.AddIndex(
            model_name="clientpersistencerecord",
            index=models.Index(fields=["client", "item_type"], name="cpr_client_type"),
        ),
        migrations.AddIndex(
            model_name="packagesimulationreport",
            index=models.Index(fields=["client", "-created_at"], name="psr_client_created"),
        ),
    ]
