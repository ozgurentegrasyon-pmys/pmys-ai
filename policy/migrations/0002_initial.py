import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = [("policy", "0001_initial"), ("user", "0001_initial")]
    operations = [
        migrations.AddField(
            model_name="policyassignment",
            name="assigned_to",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="policy_assignments",
                to="user.user",
            ),
        ),
        migrations.AddField(
            model_name="policyassignment",
            name="policy",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="assignments",
                to="policy.policy",
            ),
        ),
        migrations.AddField(
            model_name="policylog",
            name="assigned_to",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="policy_logs",
                to="user.user",
            ),
        ),
        migrations.AddField(
            model_name="policylog",
            name="policy",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="logs",
                to="policy.policy",
            ),
        ),
        migrations.AddField(
            model_name="policy",
            name="policy_type",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="policies",
                to="policy.policytype",
            ),
        ),
    ]
