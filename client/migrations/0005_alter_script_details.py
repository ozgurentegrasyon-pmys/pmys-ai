from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0004_script")]
    operations = [
        migrations.AlterField(
            model_name="script",
            name="details",
            field=models.JSONField(blank=True, default=dict, null=True),
        )
    ]
