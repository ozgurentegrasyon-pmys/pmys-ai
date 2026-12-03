from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0013_runtime_reliability")]
    operations = [
        migrations.AddField(
            model_name="clientcommandaudit",
            name="detected_technique",
            field=models.CharField(
                blank=True,
                default="",
                max_length=255,
                verbose_name="Tespit Edilen Teknik",
            ),
        )
    ]
