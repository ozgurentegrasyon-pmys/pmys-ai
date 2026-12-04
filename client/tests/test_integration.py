import os
import uuid
from unittest.mock import Mock, patch

from django.apps import apps
from django.core.management import call_command
from django.test import TestCase
from django.utils.timezone import now

from client.models import AgentEvent, Client, ClientLog
from client.services.events import process_next_event
from client.services.messaging import send_package_check, publish_agent_command


class GatewayTestCase(TestCase):
    def setUp(self):
        self.environment = patch.dict(
            os.environ, {"PMYS_INTERNAL_TOKEN": "test-internal-token"}
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        call_command("seed_ai", verbosity=0)
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL="test-internal-token", HTTP_X_PMYS_USER="test-admin"
        )


class IntegrationTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device_id = str(uuid.uuid4())
        self.event_id = str(uuid.uuid4())
        self.payload = {
            "device_id": self.device_id,
            "inventory": {
                "hostname": "pardus-test",
                "ip_address": "10.0.0.4",
                "mac_address": "aa:bb:cc:dd:ee:ff",
            },
            "telemetry": {
                "stats": {"cpu_usage": 12.5},
                "events": [
                    {
                        "id": self.event_id,
                        "payload": {
                            "action": "heartbeat",
                            "stats": {"cpu_usage": 12.5},
                        },
                    }
                ],
            },
        }

    def heartbeat(self, payload=None):
        return self.client.post(
            "/internal/agent/heartbeat",
            payload or self.payload,
            content_type="application/json",
        )

    def test_gateway_rejects_forged_identity_and_missing_secret(self):
        for path in ("/internal/agent/heartbeat", "/client/clients/"):
            response = self.client.post(
                path,
                {},
                content_type="application/json",
                HTTP_X_PMYS_INTERNAL="invalid",
            )
            self.assertEqual(response.status_code, 403)
        with patch.dict(os.environ, {"PMYS_INTERNAL_TOKEN": ""}):
            self.assertEqual(self.heartbeat().status_code, 403)

    def test_gateway_requires_named_user_for_legacy_endpoints(self):
        self.assertEqual(
            self.client.get("/client/clients/", HTTP_X_PMYS_USER="").status_code, 403
        )

    def test_central_identity_survives_rename_and_separates_historical_devices(self):
        legacy = Client.objects.create(uuid=self.device_id, hostname="pardus-test")
        ClientLog.objects.create(client=legacy, action="archived")
        self.assertEqual(self.heartbeat().status_code, 200)
        active = Client.objects.get(pmys_device_id=self.device_id)
        self.assertNotEqual(active.pk, legacy.pk)
        self.assertNotEqual(active.uuid, legacy.uuid)
        self.payload["inventory"]["hostname"] = "yeniden-adlandirildi"
        self.assertEqual(self.heartbeat().status_code, 200)
        active.refresh_from_db()
        self.assertEqual(active.hostname, "yeniden-adlandirildi")
        self.payload["device_id"] = str(uuid.uuid4())
        self.assertEqual(self.heartbeat().status_code, 200)
        self.assertEqual(Client.objects.filter(hostname=active.hostname).count(), 2)
        self.assertEqual(ClientLog.objects.get(action="archived").client_id, legacy.pk)
        self.assertFalse(Client.objects.exclude(pk=legacy.pk).filter(pmys_device_id=None).exists())

    def test_gateway_cannot_change_device_identity_or_fake_a_session(self):
        self.assertEqual(self.heartbeat().status_code, 200)
        path = f"/client/clients/{self.device_id}/"
        for field, value in (
            ("pmys_device_id", str(uuid.uuid4())),
            ("users_logged_in", []),
            ("uuid", "other"),
        ):
            with self.subTest(field=field):
                self.assertEqual(
                    self.client.patch(
                        path, {field: value}, content_type="application/json"
                    ).status_code,
                    400,
                )
        self.assertEqual(self.client.delete(path).status_code, 405)
        self.assertEqual(self.client.post("/client/clients/", {"uuid": "manual"}).status_code, 405)
        response = self.client.patch(
            path, {"description": "Laboratuvar"}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            Client.objects.get(pmys_device_id=self.device_id).description, "Laboratuvar"
        )

    def test_heartbeat_registers_central_uuid_and_deduplicates_events(self):
        self.assertEqual(self.heartbeat().status_code, 200)
        self.assertEqual(self.heartbeat().status_code, 200)
        client = Client.objects.get(uuid=self.device_id)
        self.assertEqual(str(client.pmys_device_id), self.device_id)
        self.assertEqual(client.system_info["cpu_usage"], 12.5)
        self.assertEqual(AgentEvent.objects.count(), 1)
        self.assertTrue(process_next_event())
        self.assertFalse(process_next_event())
        self.assertIsNotNone(AgentEvent.objects.get().processed_at)

    def test_invalid_event_rolls_back_registration_and_valid_events(self):
        self.payload["telemetry"]["events"].append(
            {"id": "invalid", "payload": {"action": "heartbeat"}}
        )
        self.assertEqual(self.heartbeat().status_code, 400)
        self.assertEqual(Client.objects.count(), 0)
        self.assertEqual(AgentEvent.objects.count(), 0)

    def test_event_retry_rolls_back_partial_business_changes(self):
        self.heartbeat()

        def failing_handler(payload):
            ClientLog.objects.create(
                client=Client.objects.get(uuid=self.device_id), action="partial"
            )
            raise RuntimeError("temporary failure")

        with patch.object(
            apps.get_app_config("client"),
            "process_telemetry",
            side_effect=failing_handler,
        ):
            self.assertTrue(process_next_event())
        self.assertFalse(ClientLog.objects.filter(action="partial").exists())
        event = AgentEvent.objects.get()
        self.assertEqual(event.attempts, 1)
        self.assertIsNone(event.processed_at)
        AgentEvent.objects.update(retry_at=now())
        self.assertTrue(process_next_event())
        self.assertFalse(process_next_event())

    def test_result_replay_is_idempotent(self):
        self.payload["telemetry"]["events"] = []
        self.heartbeat()
        result = {
            "device_id": self.device_id,
            "task_id": str(uuid.uuid4()),
            "action": "apply_policy",
            "success": True,
            "result": {"policy_type": "auto_lock_screen", "success": False},
        }
        for _ in range(2):
            self.assertEqual(
                self.client.post(
                    "/internal/agent/result", result, content_type="application/json"
                ).status_code,
                200,
            )
        self.assertEqual(AgentEvent.objects.count(), 1)
        self.assertFalse(AgentEvent.objects.get().payload["details"]["success"])

    def test_task_submission_preserves_device_action_and_payload(self):
        self.heartbeat()
        response = Mock()
        response.json.return_value = {"id": str(uuid.uuid4()), "status": "pending"}
        with patch(
            "client.services.messaging.requests.post", return_value=response
        ) as post:
            result = send_package_check(self.device_id, "curl", "remove", self.event_id)
        request = post.call_args.kwargs
        self.assertEqual(request["json"]["device_id"], self.device_id)
        self.assertEqual(request["json"]["module"], "ai")
        self.assertEqual(request["json"]["action"], "package_dependency_check")
        self.assertEqual(request["json"]["payload"]["package_name"], "curl")
        self.assertIn("id", result)

    def test_private_actions_and_payloads_are_rejected(self):
        self.heartbeat()
        for route in (
            "scripts/",
            "ai/run_script/",
            "ai/generate_script/",
            "ai/command_audits/",
            "ai/persistence/",
        ):
            self.assertEqual(self.client.get("/client/" + route).status_code, 404)
        with (
            self.assertRaises(ValueError),
            patch("client.services.messaging.requests.post") as post,
        ):
            publish_agent_command(self.device_id, {"action": "run_script"})
        post.assert_not_called()
        self.payload["telemetry"]["events"] = [
            {
                "id": str(uuid.uuid4()),
                "payload": {"action": "command_audit", "details": "private"},
            }
        ]
        self.assertEqual(self.heartbeat().status_code, 200)
        self.assertEqual(AgentEvent.objects.count(), 1)
        self.assertEqual(
            self.client.post(
                "/internal/agent/result",
                {
                    "device_id": self.device_id,
                    "task_id": self.event_id,
                    "action": "run_script",
                },
                content_type="application/json",
            ).status_code,
            400,
        )

    def test_private_relations_and_old_log_contents_are_hidden(self):
        self.heartbeat()
        device = Client.objects.get(uuid=self.device_id)
        for action, details in (
            ("SCRIPT_RESULT", {"output": "private"}),
            ("SECURITY_ALERT", {"alert_type": "suspicious_command"}),
        ):
            ClientLog.objects.create(client=device, action=action, details=details)
        ClientLog.objects.create(
            client=device, action="SECURITY_ALERT", details={"alert_type": "system"}
        )
        self.assertEqual(
            list(
                ClientLog.objects.filter(
                    action__in=["SCRIPT_RESULT", "SECURITY_ALERT"]
                ).values_list("details", flat=True)
            ),
            [{"alert_type": "system"}],
        )
        with patch(
            "client.views.AIService.translate_query_to_orm",
            return_value={"filters": {"logs__details__private": "example"}},
        ):
            response = self.client.post(
                "/client/ai/query_clients/",
                {"query": "fixture"},
                content_type="application/json",
            )
        self.assertEqual(response.status_code, 400)

    def test_empty_database_seed_is_idempotent(self):
        from django.contrib.auth import get_user_model
        from policy.models import PolicyType

        call_command("seed_ai", verbosity=0)
        self.assertEqual(
            get_user_model().objects.filter(username="pmys-gateway").count(), 1
        )
        self.assertEqual(PolicyType.objects.count(), 2)
        self.assertFalse(
            get_user_model().objects.get(username="pmys-gateway").has_usable_password()
        )
