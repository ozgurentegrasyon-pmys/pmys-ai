import re
import uuid
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils.timezone import now
from rest_framework.exceptions import ValidationError

from client.services.messaging import publish_agent_command
from policy.models import Policy, PolicyAssignment, PolicyDelivery, PolicyLog


def validate_policy(policy):
    parameters = policy.parameters
    if not isinstance(parameters, dict):
        raise ValidationError({"detail": "Politika parametreleri bir nesne olmalıdır."})
    kind = policy.policy_type.name
    if kind not in {"auto_lock_screen", "password_expiration_interval"}:
        raise ValidationError(
            {"detail": "Bu kural türünü Yapay Zekâ ajanı desteklemiyor."}
        )
    try:
        if kind == "auto_lock_screen":
            if not 1 <= int(parameters.get("time", 0)) <= 1440:
                raise ValueError
        else:
            maximum = int(parameters.get("max_days", 90))
            warning = int(parameters.get("warning_before", 7))
            if not 1 <= maximum <= 99999 or not 0 <= warning <= maximum:
                raise ValueError
    except (ValueError, TypeError, OverflowError):
        message = (
            "Ekran kilidi süresi 1 ile 1440 dakika arasında olmalıdır."
            if kind == "auto_lock_screen"
            else "Parola süresi 1 ile 99999 gün arasında olmalı, uyarı günü bu süreyi aşmamalıdır."
        )
        raise ValidationError({"detail": message})


def validate_recipient(policy, username):
    if username in {"root", "lightdm", "nobody"}:
        raise ValidationError(
            {"detail": f"{username} bir sistem hesabıdır. Bir kullanıcı oturumu seçin."}
        )
    if policy.policy_type.name == "password_expiration_interval" and not re.fullmatch(
        r"[a-z_][a-z0-9_-]*[$]?", username
    ):
        raise ValidationError(
            {
                "detail": f"{username} için parola süresi atanamadı. Ad küçük harf veya alt çizgiyle başlamalıdır. Devamında küçük harf, rakam, alt çizgi veya kısa çizgi kullanılabilir. Sonda dolar işareti bulunabilir."
            }
        )


@transaction.atomic
def queue_user_policies(user, client=None, retry_failed=False):
    if not user.is_active:
        PolicyDelivery.objects.filter(user=user, status="queued").delete()
        return
    policies = list(
        Policy.objects.filter(Q(users=user) | Q(assignments__assigned_to=user))
        .select_related("policy_type")
        .distinct()
    )
    for policy in policies:
        validate_policy(policy)
    clients = user.clients.exclude(pmys_device_id=None)
    if client is not None:
        clients = clients.filter(pk=client.pk)
    active_ids = [policy.pk for policy in policies]
    PolicyDelivery.objects.filter(user=user).exclude(policy_id__in=active_ids).delete()
    for recipient in clients:
        for policy in policies:
            payload = {
                "username": user.username,
                "policy_type": policy.policy_type.name,
                "parameters": policy.parameters,
                "policy_id": policy.pk,
            }
            (
                delivery,
                created,
            ) = PolicyDelivery.objects.select_for_update().get_or_create(
                client=recipient,
                user=user,
                policy=policy,
                defaults={"payload": payload},
            )
            if not created and (
                delivery.payload != payload or (retry_failed and delivery.status == "failed")
            ):
                delivery.payload = payload
                delivery.event_id = uuid.uuid4()
                delivery.task_id = None
                delivery.status = "queued"
                delivery.attempts = 0
                delivery.retry_at = now()
                delivery.error = ""
                delivery.save()
                created = True
            if created:
                PolicyLog.objects.create(
                    action="policy_queued",
                    details={
                        **payload,
                        "device_id": str(recipient.pmys_device_id),
                        "policy_event_id": str(delivery.event_id),
                    },
                )


@transaction.atomic
def synchronize_user_assignments(user):
    policy_ids = list(user.policies.values_list("id", flat=True))
    PolicyAssignment.objects.filter(assigned_to=user).exclude(policy_id__in=policy_ids).delete()
    existing = set(PolicyAssignment.objects.filter(assigned_to=user).values_list("policy_id", flat=True))
    PolicyAssignment.objects.bulk_create(
        [PolicyAssignment(assigned_to=user, policy_id=pk) for pk in policy_ids if pk not in existing]
    )
    queue_user_policies(user, retry_failed=True)


@transaction.atomic
def process_next_policy_delivery():
    delivery = (
        PolicyDelivery.objects.select_for_update(skip_locked=True)
        .select_related("client", "user")
        .filter(status="queued", retry_at__lte=now())
        .order_by("retry_at", "pk")
        .first()
    )
    if not delivery:
        return False
    if not delivery.user.is_active or delivery.user.username != delivery.payload.get("username"):
        delivery.delete()
        return True
    if not delivery.client.users_logged_in.filter(pk=delivery.user_id).exists():
        delivery.retry_at = now() + timedelta(seconds=30)
        delivery.save(update_fields=["retry_at", "updated_at"])
        return True
    try:
        task = publish_agent_command(
            delivery.client.uuid,
            {
                "action": "apply_policy",
                **delivery.payload,
                "policy_event_id": str(delivery.event_id),
            },
            idempotency_key=f"ai-policy:{delivery.event_id}",
        )
        delivery.task_id = uuid.UUID(str(task["id"]))
        delivery.status = "submitted"
        delivery.error = ""
        PolicyLog.objects.create(
            action="policy_submitted",
            details={
                **delivery.payload,
                "device_id": str(delivery.client.pmys_device_id),
                "task_id": str(delivery.task_id),
            },
        )
    except Exception as error:
        delivery.attempts += 1
        delivery.error = str(error)[:1000]
        delivery.retry_at = now() + timedelta(seconds=min(300, 10**delivery.attempts))
        if delivery.attempts >= 5:
            delivery.status = "failed"
            PolicyLog.objects.create(
                action="policy_failed",
                details={
                    **delivery.payload,
                    "device_id": str(delivery.client.pmys_device_id),
                    "stage": "dispatch",
                    "error": delivery.error,
                },
            )
    delivery.save()
    return True


def complete_policy_delivery(client, result):
    delivery = (
        PolicyDelivery.objects.select_for_update()
        .filter(client=client, task_id=result.get("task_id"))
        .first()
    )
    if not delivery:
        return
    success = result.get("success") is True
    delivery.status = "applied" if success else "failed"
    delivery.error = (
        ""
        if success
        else str(result.get("error") or result.get("message") or "Uygulama başarısız.")
    )
    delivery.save(update_fields=["status", "error", "updated_at"])
    PolicyLog.objects.create(
        action="policy_applied" if success else "policy_failed",
        details={**delivery.payload, **result, "device_id": str(client.pmys_device_id)},
    )
