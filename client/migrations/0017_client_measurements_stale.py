from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0016_main_integration")]
    operations = [
        migrations.AddField(
            model_name="client",
            name="measurements_stale",
            field=models.BooleanField(default=False, editable=False),
        ),
    ]
