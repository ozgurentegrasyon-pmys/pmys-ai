from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from django.utils.timezone import now

from client.ml_utils import APP_CLEANER_REPORT_VERSION, analyze_load_trends
from client.models import Client, ClientLog, PackageSimulationReport
from client.services.events import process_next_event
from client.services.heartbeat import process_heartbeat
from client.tests.test_integration import GatewayTestCase
from policy.models import Policy, PolicyAssignment, PolicyType
from user.models import User


class MeasurementIntegrityTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="lab",
            hostname="pardus",
            pmys_device_id=uuid4(),
            status="Online",
            system_info={"cpu_usage": 40, "agent_actions": ["package_dependency_check"]},
        )

    def post(self, path, payload):
        return self.client.post(path, payload, content_type="application/json")

    def update(self, **stats):
        process_heartbeat({"uuid": "lab", "stats": stats})
        self.device.refresh_from_db()

    def test_capability_update_keeps_measurements_without_inventing_a_sample(self):
        self.update(agent_actions=[])
        self.assertEqual(self.device.system_info, {"cpu_usage": 40, "agent_actions": []})
        self.assertFalse(ClientLog.objects.exists())

    def test_sensor_failure_cannot_leave_a_revoked_capability_enabled(self):
        self.update(agent_actions=[], error="sensor unavailable")
        self.assertEqual(self.device.system_info, {"cpu_usage": 40, "agent_actions": []})
        self.assertFalse(ClientLog.objects.exists())

    def test_synthetic_stats_cannot_replace_real_values_or_affect_maintenance(self):
        self.update(cpu_usage=99, test_data=True)
        self.assertEqual(self.device.system_info["cpu_usage"], 40)
        self.assertFalse(any(row["samples"] for row in analyze_load_trends(self.device.pk)))

    def test_legacy_cpu_is_visible_to_chat_and_reports(self):
        self.update(cpu=0)
        self.assertEqual(self.device.system_info.get("cpu_usage"), 0)
        self.assertEqual(ClientLog.objects.get().details["cpu_usage"], 0)

    def test_old_queued_stats_cannot_change_central_identity_or_online_state(self):
        for action in ("system_stats", "heartbeat"):
            data = {
                "device_id": str(self.device.pmys_device_id),
                "inventory": {"hostname": "pardus"},
                "telemetry": {
                    "stats": {"cpu_usage": 4, "agent_actions": []},
                    "events": [
                        {
                            "id": str(uuid4()),
                            "payload": {
                                "action": action,
                                "hostname": "eski",
                                "stats": {"cpu_usage": 91},
                            },
                        }
                    ],
                },
            }
            self.assertEqual(self.post("/internal/agent/heartbeat", data).status_code, 200)
            last = now() - timedelta(hours=2)
            Client.objects.filter(pk=self.device.pk).update(
                last_seen=last, is_active=False, status="Offline"
            )
            self.assertTrue(process_next_event())
            self.device.refresh_from_db()
            self.assertEqual(
                (self.device.hostname, self.device.system_info["cpu_usage"]), ("pardus", 4)
            )
            self.assertEqual((self.device.last_seen, self.device.is_active), (last, False))

    @patch("client.services.messaging.requests.post")
    def test_malformed_receipt_cannot_leave_package_job_pending(self, send):
        for task_id in (True, "beklemede", 42):
            send.return_value.json.return_value = {"id": task_id, "status": "queued"}
            response = self.post(
                "/client/ai/simulate_package/", {"client_uuid": "lab", "package_name": "tree"}
            )
            self.assertEqual(response.status_code, 503)
            job = PackageSimulationReport.objects.get(job_id=response.json()["job_id"])
            self.assertEqual(job.status, "failed")
            self.assertIsNotNone(job.completed_at)

    def test_stale_mixed_policy_selection_is_rejected_before_writes(self):
        user = User.objects.create(username="test", email="test@example.invalid")
        rule = Policy.objects.create(
            name="Kilit",
            policy_type=PolicyType.objects.get(name="auto_lock_screen"),
            parameters={"time": 5},
        )
        url = "/user/users/session-rules/"
        self.assertEqual(
            self.post(url, {"user_ids": [user.pk], "policy_ids": [rule.pk]}).status_code, 200
        )
        reply = self.post(
            url, {"user_ids": [user.pk], "policy_ids": [], "preserve_policy_ids": [999999]}
        )
        self.assertEqual(reply.status_code, 400)
        self.assertTrue(user.policies.filter(pk=rule.pk).exists())
        self.assertTrue(PolicyAssignment.objects.filter(assigned_to=user, policy=rule).exists())

    @patch("client.views.AIService.generate_self_report", return_value={"ok": True})
    def test_client_report_uses_trimmed_identifier(self, generate):
        response = self.post("/client/ai/generate_self_report/", {"client_uuid": "  lab  "})
        self.assertEqual(response.status_code, 200)
        generate.assert_called_once()

    def test_expired_package_result_is_reloaded_if_another_worker_finished_it(self):
        job = PackageSimulationReport.objects.create(client=self.device, package_name="tree")

        def concurrent_worker(report):
            PackageSimulationReport.objects.filter(pk=report.pk).update(
                status="failed", error_message="Paket sorgusu iptal edildi.", completed_at=now()
            )
            return 0

        with patch(
            "client.services.package_simulation.expire_stale_package_simulations",
            side_effect=concurrent_worker,
        ):
            response = self.client.get(f"/client/ai/simulate_package/{job.job_id}/")
            self.assertEqual(response.json()["status"], "failed")

    def test_future_inventory_cannot_displace_current_report(self):
        current = ClientLog.objects.create(client=self.device, action="app_usage_data", details=[])
        ClientLog.objects.create(
            client=self.device,
            action="APP_CLEANER_REPORT",
            details={
                "report_version": APP_CLEANER_REPORT_VERSION,
                "source_log_id": current.pk,
                "toplam_uygulama": 0,
                "bulunan_silinebilir_uygulama": 0,
                "silinebilir_uygulamalar": [],
                "tasarruf_edilecek_alan_kb": 0,
                "message": "Güncel.",
            },
        )
        future = ClientLog.objects.create(client=self.device, action="app_usage_data", details=[{}])
        ClientLog.objects.filter(pk=future.pk).update(timestamp=now() + timedelta(hours=1))
        result = self.post("/client/ai/analyze_app_usage/", {"client_uuid": "lab"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["message"], "Güncel.")

    def inventory(self, names, **options):
        return self.post(
            "/internal/agent/heartbeat",
            {
                "device_id": str(self.device.pmys_device_id),
                "inventory": {"users": names},
                "telemetry": {"stats": {"cpu_usage": 8}},
                **options,
            },
        )

    def test_shared_directory_flag_must_not_be_coerced_to_local_accounts(self):
        for invalid in ("true", 1, None):
            self.assertEqual(
                self.inventory(["new-local"], shared_directory=invalid).status_code, 400
            )
        self.assertFalse(User.objects.filter(username="new-local").exists())

    def test_invalid_session_names_cannot_replace_the_current_session(self):
        current = User.objects.create(username="user", email="user@example.invalid")
        self.device.users_logged_in.add(current)
        for username in (" ", " user", "user\t", "a\x00b"):
            self.assertEqual(self.inventory([username]).status_code, 400)
        self.assertEqual(list(self.device.users_logged_in.all()), [current])

    def test_renamed_session_releases_the_placeholder_email_only(self):
        placeholder = User.objects.create(username="alice", email=User.session_email("alice"))
        named = User.objects.create(username="bob", email="bob@example.invalid")
        for user in (placeholder, named):
            reply = self.client.patch(
                f"/user/users/{user.pk}/",
                {"username": f"{user.username}2"},
                content_type="application/json",
            )
            self.assertEqual(reply.status_code, 200)
            user.refresh_from_db()
        self.assertEqual(placeholder.email, User.session_email("alice2"))
        self.assertEqual(named.email, "bob@example.invalid")
        self.assertEqual(self.inventory(["alice"]).status_code, 200)
        self.assertFalse(self.device.users_logged_in.filter(pk=placeholder.pk).exists())
        self.assertTrue(self.device.users_logged_in.filter(username="alice").exists())

    def test_legacy_email_conflict_does_not_drop_telemetry_or_other_users(self):
        conflict = User.objects.create(username="renamed", email=User.session_email("old"))
        self.device.users_logged_in.add(conflict)
        self.client.raise_request_exception = False
        for _ in range(2):
            self.assertEqual(self.inventory(["old", "other"]).status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(self.device.system_info["cpu_usage"], 8)
        self.assertEqual(
            list(self.device.users_logged_in.values_list("username", flat=True)), ["other"]
        )
        self.assertFalse(User.objects.filter(username="old").exists())
        self.assertEqual(
            ClientLog.objects.filter(
                action="SYSTEM_WARNING",
                details__alert_type="session_identity_conflict",
            ).count(),
            1,
        )
