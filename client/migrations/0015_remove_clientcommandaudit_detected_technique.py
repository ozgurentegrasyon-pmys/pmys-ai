from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("client", "0014_clientcommandaudit_detected_technique")]
    operations = [
        migrations.RemoveField(model_name="clientcommandaudit", name="detected_technique")
    ]
