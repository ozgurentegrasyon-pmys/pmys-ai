from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("policy", "0003_policy_parameters")]
    operations = [
        migrations.RemoveField(model_name="policylog", name="assigned_to"),
        migrations.RemoveField(model_name="policylog", name="policy"),
    ]
