import json
from datetime import timedelta
from uuid import UUID

from django.db import IntegrityError, connection, transaction
from django.utils.timezone import now
from django.http import JsonResponse
from django.views.decorators.http import require_POST

from client.models import AgentEvent, Client, ClientLog
from client.services.heartbeat import process_heartbeat


def health(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        return JsonResponse({"ok": True, "module": "ai"})
    except Exception:
        return JsonResponse({"ok": False, "module": "ai"}, status=503)


def read_payload(request):
    data = json.loads(request.body)
    if not isinstance(data, dict):
        raise ValueError("Payload must be an object")
    data["device_id"] = str(UUID(str(data.get("device_id", ""))))
    return data


TELEMETRY_ACTIONS = frozenset(
    (
        "app_usage_data",
        "c2_anomaly_check",
        "crash_prediction_check",
        "disk_failure_predict",
        "disk_forecast_check",
        "dlp_anomaly_check",
        "hardware_utilization_check",
        "heartbeat",
        "network_traffic_classify",
        "oom_intervention_request",
        "package_simulation_result",
        "policy_result",
        "process_telemetry",
        "ransomware_check",
        "rootkit_check",
        "security_audit",
        "service_loop_check",
        "ssh_anomaly_check",
        "swappiness_check",
        "system_anomaly_check",
        "system_stats",
        "user_activity",
        "zombie_report",
    )
)


def store_event(client, event_id, payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("action"), str):
        raise ValueError("Invalid telemetry event")
    identifier = UUID(str(event_id))
    if payload["action"] not in TELEMETRY_ACTIONS:
        return None
    message = dict(payload)
    message["uuid"] = client.uuid
    return AgentEvent.objects.get_or_create(
        client=client,
        event_id=identifier,
        defaults={"payload": message},
    )


def session_accounts(client, names, shared):
    from user.models import User

    if shared:
        return list(User.objects.filter(username__in=names))
    users = []
    for name in sorted(set(names)):
        email = User.session_email(name)
        try:
            user, _ = User.objects.get_or_create(username=name, defaults={"email": email})
        except IntegrityError:
            if not User.objects.filter(email=email).exclude(username=name).exists():
                raise
            if not ClientLog.objects.filter(
                client=client,
                action="SYSTEM_WARNING",
                details__alert_type="session_identity_conflict",
                details__username=name,
                timestamp__gte=now() - timedelta(hours=1),
            ).exists():
                ClientLog.objects.create(
                    client=client,
                    action="SYSTEM_WARNING",
                    details={
                        "alert_type": "session_identity_conflict",
                        "username": name,
                        "reason": "Oturum adı başka bir hesapla çakışıyor. Oturum hedeflerini kontrol edin.",
                    },
                )
            continue
        users.append(user)
    return users


@require_POST
def heartbeat(request):
    try:
        data = read_payload(request)
        inventory = data.get("inventory", {})
        telemetry = data.get("telemetry", {})
        if not isinstance(inventory, dict) or not isinstance(telemetry, dict):
            raise ValueError("Inventory and telemetry must be objects")
        if any(
            not isinstance(inventory[field], str)
            for field in ("hostname", "ip_address", "mac_address")
            if field in inventory
        ):
            raise ValueError("Invalid device inventory")
        shared = data.get("shared_directory", False)
        if not isinstance(shared, bool):
            raise ValueError("Ortak dizin seçimi geçersiz.")
        events = telemetry.get("events", [])
        if not isinstance(events, list) or len(events) > 250:
            raise ValueError("At most 250 telemetry events are accepted")
        with transaction.atomic():
            client, _ = process_heartbeat(
                {
                    "uuid": data["device_id"],
                    "hostname": inventory.get("hostname", ""),
                    "ip_address": inventory.get("ip_address", ""),
                    "stats": telemetry.get("stats", {}),
                },
                device_id=data["device_id"],
            )
            if "mac_address" in inventory:
                client.mac_address = inventory["mac_address"].lower()[:200]
                client.save(update_fields=["mac_address"])
            if "users" in inventory:
                from django.apps import apps

                usernames = inventory["users"]
                if (
                    not isinstance(usernames, list)
                    or len(usernames) > 512
                    or any(
                        not isinstance(name, str)
                        or not name
                        or len(name) > 150
                        or name.strip() != name
                        or not name.isprintable()
                        for name in usernames
                    )
                ):
                    raise ValueError("Users must contain valid account names")
                users = session_accounts(client, usernames, shared)
                client.users_logged_in.set(users)
                for user in users:
                    apps.get_app_config("client").publish_user_policies(user, client=client)
            for event in events:
                if not isinstance(event, dict):
                    raise ValueError("Event must be an object")
                store_event(client, event.get("id"), event.get("payload"))
        return JsonResponse({"ok": True})
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)


@require_POST
def task_result(request):
    try:
        data = read_payload(request)
        client = Client.objects.get(pmys_device_id=data["device_id"])
        result = data.get("result", {})
        action = data.get("action")
        status = data.get("status")
        if (
            not isinstance(result, dict)
            or not isinstance(action, str)
            or not action.strip()
            or not isinstance(data.get("success"), bool)
            or not isinstance(result.get("success", True), bool)
            or not isinstance(result.get("cancelled", False), bool)
            or status not in (None, "succeeded", "failed", "cancelled")
            or (status is not None and (status == "succeeded") != data["success"])
            or (data["success"] and result.get("cancelled"))
        ):
            raise ValueError("Görev sonucu tutarsız.")
        success = data["success"] and result.get("success", True)
        if action == "package_dependency_check":
            submitted = data.get("job_id")
            returned = result.get("job_id")
            job_id = submitted or returned
            error = str(data.get("error") or result.get("error") or "")
            if submitted and returned and submitted != returned:
                success = False
                error = "Paket sorgusu ile ajanın yanıtı eşleşmiyor."
            elif status == "cancelled" or result.get("cancelled"):
                success = False
                error = "Paket sorgusu iptal edildi."
            payload = {
                "action": "package_simulation_result",
                "job_id": job_id,
                "package_name": result.get("package_name"),
                "simulation_action": result.get("simulation_action"),
                "success": success,
                "error": error,
                "output": result.get("output") if success else "",
            }
        elif action == "apply_policy":
            error = str(data.get("error") or result.get("error") or "")
            if status == "cancelled" or result.get("cancelled"):
                error = "Politika görevi iptal edildi."
            payload = {
                "action": "policy_result",
                "details": {
                    **result,
                    "task_id": str(data.get("task_id")),
                    "success": success,
                    "error": error,
                },
            }
        elif action == "security_audit":
            payload = {
                "action": "security_audit",
                "success": success,
                "configs": result.get("configs"),
                "patches": result.get("patches"),
            }
        else:
            raise ValueError("Desteklenmeyen ajan görevi.")
        event, created = store_event(client, data.get("task_id"), payload)
        if not created and event.payload != {**payload, "uuid": client.uuid}:
            return JsonResponse(
                {"error": "Bu görev için farklı bir sonuç kaydedilmiş."}, status=409
            )
        return JsonResponse({"ok": True})
    except Client.DoesNotExist:
        return JsonResponse({"error": "Bu cihaz kayıtlı değil."}, status=404)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)
