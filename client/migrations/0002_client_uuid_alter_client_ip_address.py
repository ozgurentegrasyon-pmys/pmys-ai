from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0001_initial")]
    operations = [
        migrations.AddField(
            model_name="client",
            name="uuid",
            field=models.CharField(default="none", max_length=200),
            preserve_default=False,
        ),
        migrations.AlterField(
            model_name="client",
            name="ip_address",
            field=models.CharField(blank=True, max_length=200),
        ),
    ]
