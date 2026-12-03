from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("client", "0002_client_uuid_alter_client_ip_address")]
    operations = [migrations.RemoveField(model_name="client", name="name")]
