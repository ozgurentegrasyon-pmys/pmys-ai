import re

from django.db import IntegrityError, transaction
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from .models import User, Group, Organization
from .serializers import (
    GroupSerializer,
    OrganizationSerializer,
    SessionRulesSerializer,
    UserSerializer,
)


class UserViewSet(viewsets.ModelViewSet):
    queryset = User.objects.prefetch_related("groups__organization", "policies").order_by(
        "username"
    )
    serializer_class = UserSerializer

    @action(detail=False, methods=["post"], url_path="session-target")
    def session_target(self, request):
        data = request.data
        name = data.get("username") if isinstance(data, dict) else None
        if (
            not isinstance(name, str)
            or set(data) != {"username"}
            or len(name) > 150
            or not re.fullmatch(r"[\w][\w.@-]*\$?", name)
        ):
            raise ValidationError({"detail": "Geçerli bir yerel oturum adı girin."})
        email = User.session_email(name)
        try:
            user, created = User.objects.get_or_create(username=name, defaults={"email": email})
        except IntegrityError:
            if not User.objects.exclude(username=name).filter(email=email).exists():
                raise
            return Response(
                {
                    "detail": "Bu oturum adının önceki kaydı başka bir hesaba bağlı. Mevcut oturum hedeflerini kontrol edin."
                },
                status=409,
            )
        return Response(
            {
                "id": user.pk,
                "username": user.username,
                "is_active": user.is_active,
                "created": created,
            },
            status=201 if created else 200,
        )

    @action(detail=False, methods=["post"], url_path="session-rules")
    @transaction.atomic
    def session_rules(self, request):
        from policy.delivery import (
            queue_user_policies,
            synchronize_user_assignments,
            validate_policy,
            validate_recipient,
        )
        from policy.models import Policy, PolicyDelivery

        data = SessionRulesSerializer(data=request.data)
        if not data.is_valid():
            raise ValidationError({"detail": "Kullanıcı ve kural seçimlerini kontrol edin."})
        ids = set(data.validated_data["user_ids"])
        wanted = set(data.validated_data["policy_ids"])
        preserve = set(data.validated_data.get("preserve_policy_ids", []))
        if preserve & wanted:
            raise ValidationError({"detail": "Aynı kural için iki farklı seçim yapılamaz."})
        users = list(User.objects.select_for_update().filter(pk__in=ids).order_by("pk"))
        policies = list(
            Policy.objects.select_related("policy_type").filter(pk__in=wanted).order_by("pk")
        )
        if (
            len(users) != len(ids)
            or len(policies) != len(wanted)
            or (preserve and Policy.objects.filter(pk__in=preserve).count() != len(preserve))
        ):
            raise ValidationError(
                {"detail": "Seçilen oturum hedeflerinden veya kurallardan biri artık mevcut değil."}
            )
        for policy in policies:
            validate_policy(policy)
            for user in users:
                validate_recipient(policy, user.username)
        failed = set(
            PolicyDelivery.objects.filter(
                user_id__in=ids, policy_id__in=wanted, status="failed"
            ).values_list("user_id", flat=True)
        )
        changed = 0
        for user in users:
            direct = set(user.policies.values_list("pk", flat=True))
            assigned = set(user.policy_assignments.values_list("policy_id", flat=True))
            selected = wanted | ((direct | assigned) & preserve)
            if direct != selected or assigned != selected:
                user.policies.set(selected)
                synchronize_user_assignments(user, retry_policy_ids=wanted)
                changed += 1
            elif user.pk in failed and queue_user_policies(
                user, retry_failed=True, retry_policy_ids=wanted
            ):
                changed += 1
        return Response({"updated": changed})

    @transaction.atomic
    def perform_update(self, serializer):
        from policy.delivery import queue_user_policies, synchronize_user_assignments

        previous_username = serializer.instance.username
        user = serializer.save()
        if user.username != previous_username:
            user.clients.clear()
            user.policydelivery_set.filter(status="queued").delete()
        if "policies" in serializer.validated_data:
            synchronize_user_assignments(user)
        else:
            queue_user_policies(user, retry_failed=True)

    @transaction.atomic
    def perform_create(self, serializer):
        from policy.delivery import synchronize_user_assignments

        user = serializer.save()
        synchronize_user_assignments(user)


class GroupViewSet(viewsets.ModelViewSet):
    queryset = (
        Group.objects.select_related("organization").prefetch_related("users").order_by("name")
    )
    serializer_class = GroupSerializer


class OrganizationViewSet(viewsets.ModelViewSet):
    queryset = Organization.objects.prefetch_related("groups").order_by("name")
    serializer_class = OrganizationSerializer
