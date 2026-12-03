from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from policy.models import PolicyType


class Command(BaseCommand):
    def handle(self, *args, **options):
        user, created = get_user_model().objects.get_or_create(
            username="pmys-gateway",
            defaults={"is_staff": True, "is_superuser": True, "is_active": True},
        )
        if created:
            user.set_unusable_password()
            user.save(update_fields=["password"])
        for name, description, parameters in (
            ("auto_lock_screen", "Ekran kilidi", {"time": 5}),
            (
                "password_expiration_interval",
                "Parola geçerlilik süresi",
                {"max_days": 90, "warning_before": 7},
            ),
        ):
            PolicyType.objects.get_or_create(
                name=name,
                defaults={"description": description, "parameters": parameters},
            )
