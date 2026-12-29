from unittest.mock import patch
from uuid import uuid4

from client.ml_utils import analyze_load_trends
from client.models import (
    AgentEvent,
    Client,
    ClientLog,
    ClientSecurityAudit,
    ClientZombieReport,
    PackageSimulationReport,
)
from client.services.events import process_next_event
from client.services.heartbeat import process_heartbeat
from client.tests.test_integration import GatewayTestCase


class DeliveryValidationTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="pardus",
            pmys_device_id=uuid4(),
            status="Online",
            system_info={"cpu_usage": 25, "agent_actions": ["security_audit"]},
        )

    def post(self, path, data):
        return self.client.post(path, data, content_type="application/json")

    def result(self, task, **values):
        return self.post(
            "/internal/agent/result",
            {
                "device_id": str(self.device.pmys_device_id),
                "task_id": task,
                "action": "security_audit",
                "success": True,
                "result": {"output": "ok"},
                **values,
            },
        )

    @patch("client.services.messaging.send_package_check")
    def test_offline_package_check_leaves_no_pending_report(self, dispatch):
        info = {"agent_actions": ["package_dependency_check"]}
        Client.objects.filter(pk=self.device.pk).update(is_active=False, system_info=info)
        body = {"client_uuid": "pardus", "package_name": "tree"}
        self.assertEqual(self.post("/client/ai/simulate_package/", body).status_code, 409)
        self.assertFalse(PackageSimulationReport.objects.exists())
        dispatch.assert_not_called()
        process_heartbeat({"uuid": self.device.uuid})
        self.assertEqual(self.post("/client/ai/simulate_package/", body).status_code, 202)
        self.assertEqual(PackageSimulationReport.objects.get().status, "pending")
        dispatch.assert_called_once()

    def test_result_replay_acknowledges_only_matching_delivery(self):
        task_id = str(uuid4())
        Client.objects.filter(pk=self.device.pk).update(status="Offline", is_active=False)
        self.assertEqual(self.result(task_id).status_code, 200)
        self.assertTrue(process_next_event())
        self.assertEqual(self.result(task_id).status_code, 200)
        self.assertEqual(self.result(task_id, success=False).status_code, 409)
        self.assertEqual(self.result(task_id, action="apply_policy").status_code, 409)
        self.assertFalse(process_next_event())
        self.assertEqual(AgentEvent.objects.count(), 1)
        self.device.refresh_from_db()
        self.assertEqual(self.device.status, "Offline")

    def test_invalid_percentage_cannot_displace_a_measurement_or_revoke_zero(self):
        for value in (True, -1, 101, [], "bad"):
            process_heartbeat(
                {"uuid": "pardus", "stats": {"cpu_usage": value, "agent_actions": []}}
            )
            self.device.refresh_from_db()
            self.assertEqual(self.device.system_info, {"cpu_usage": 25, "agent_actions": []})
        self.assertFalse(ClientLog.objects.exists())
        process_heartbeat({"uuid": "pardus", "stats": {"cpu": 0, "ram_usage": 101}})
        self.device.refresh_from_db()
        self.assertEqual(self.device.system_info["cpu_usage"], 0)
        self.assertNotIn("ram_usage", self.device.system_info)

    def test_conflicting_aliases_are_excluded_from_current_and_historical_load(self):
        stats = {"cpu": 10, "cpu_usage": 95, "disk_usage": 41}
        process_heartbeat({"uuid": "pardus", "stats": stats})
        self.device.refresh_from_db()
        self.assertNotIn("cpu_usage", self.device.system_info)
        self.assertEqual(self.device.system_info["disk_usage"], 41)
        ClientLog.objects.create(client=self.device, action="system_stats_raw", details=stats)
        self.assertFalse(any(row["samples"] for row in analyze_load_trends(self.device.pk)))

    def test_inconsistent_patch_count_cannot_erase_pending_updates(self):
        audit = ClientSecurityAudit.objects.create(
            client=self.device,
            pending_patches=["sudo"],
            total_missing_patches=1,
        )
        self.result(
            str(uuid4()),
            action="security_audit",
            result={
                "configs": {"sshd_config": "new"},
                "patches": {"bekleyen_yamalar": [], "toplam_eksik": 4},
            },
        )
        self.assertTrue(process_next_event())
        audit.refresh_from_db()
        self.assertEqual(audit.pending_patches, ["sudo"])
        self.assertEqual(audit.sshd_config, "new")
        self.assertTrue(ClientLog.objects.filter(action="SYSTEM_WARNING").exists())

    def test_malformed_process_summary_does_not_break_the_worker(self):
        for count in (3, -1, True, None, "invalid"):
            event = AgentEvent.objects.create(
                client=self.device,
                event_id=uuid4(),
                payload={
                    "action": "zombie_report",
                    "uuid": "pardus",
                    "total": 2,
                    "zombie_count": count,
                },
            )
            self.assertTrue(process_next_event())
            event.refresh_from_db()
            self.assertIsNotNone(event.processed_at)
            self.assertFalse(ClientZombieReport.objects.exists())
        AgentEvent.objects.create(
            client=self.device,
            event_id=uuid4(),
            payload={
                "action": "zombie_report",
                "uuid": "pardus",
                "total": 2,
                "zombie_count": 1,
                "top_risky": [{"name": "test"}],
            },
        )
        self.assertTrue(process_next_event())
        report = ClientZombieReport.objects.get()
        self.assertEqual((report.total_processes, report.zombie_count), (2, 1))
