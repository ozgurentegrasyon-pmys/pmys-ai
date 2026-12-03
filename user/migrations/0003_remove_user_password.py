from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("user", "0002_remove_user_is_staff")]
    operations = [migrations.RemoveField(model_name="user", name="password")]
