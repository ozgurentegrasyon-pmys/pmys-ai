from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0005_alter_script_details")]
    operations = [
        migrations.AddField(
            model_name="client",
            name="last_seen",
            field=models.DateTimeField(auto_now=True),
        ),
        migrations.AddField(
            model_name="client",
            name="status",
            field=models.CharField(default="Offline", max_length=50),
        ),
        migrations.AddField(
            model_name="client",
            name="system_info",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
