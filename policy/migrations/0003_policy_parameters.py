from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("policy", "0002_initial")]
    operations = [
        migrations.AddField(
            model_name="policy",
            name="parameters",
            field=models.JSONField(blank=True, default=dict),
        )
    ]
