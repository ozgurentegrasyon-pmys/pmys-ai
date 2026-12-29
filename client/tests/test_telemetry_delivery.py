from unittest.mock import patch
from uuid import uuid4

from client.models import (
    AgentEvent,
    Client,
    ClientLog,
    ClientSecurityAudit,
    PackageSimulationReport,
)
from client.services.events import process_next_event
from client.services.package_simulation import (
    build_local_package_analysis,
    complete_package_simulation,
)
from client.tests.test_integration import GatewayTestCase


class TelemetryDeliveryTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.client.raise_request_exception = False
        self.device = Client.objects.create(
            uuid="cihaz", pmys_device_id=uuid4(), hostname="Pardus", status="Online"
        )
        self.output = "--- DEPENDS ---\nbash\n  Depends: libc6\n--- RDEPENDS ---\nbash\nReverse Depends:\n  systemd\n"

    def post(self, route, payload):
        return self.client.post(route, payload, content_type="application/json")

    def report(self, package="bash"):
        return PackageSimulationReport.objects.create(client=self.device, package_name=package)

    def result(self, action, payload, state="succeeded", **fields):
        return self.post(
            "/internal/agent/result",
            {
                "device_id": str(self.device.pmys_device_id),
                "task_id": str(uuid4()),
                "action": action,
                "status": state,
                "success": state == "succeeded",
                "result": payload,
                **fields,
            },
        )

    def audit(self):
        return ClientSecurityAudit.objects.create(
            client=self.device,
            sshd_config="old",
            password_policy="policy",
            pending_patches=["old-patch"],
            total_missing_patches=1,
        )

    def test_invalid_log_time_does_not_crash_or_remove_filter(self):
        ClientLog.objects.create(client=self.device, action="SYSTEM_WARNING")
        for value in ["not-a-date", "2026-02-30T15:04:05Z"]:
            with self.subTest(value=value):
                response = self.client.get("/client/client_logs/", {"since": value})
                self.assertEqual(response.status_code, 400)

    def test_raw_metric_action_and_monitor_have_same_scope(self):
        for action in ("system_stats_raw", "SYSTEM_WARNING", "SECURITY_ALERT"):
            ClientLog.objects.create(client=self.device, action=action)
        for query, count in (
            ({"action": "system_stats_raw"}, 1),
            ({"type": "monitor"}, 1),
            ({"type": "alerts"}, 2),
            ({}, 2),
        ):
            with self.subTest(query=query):
                self.assertEqual(
                    self.client.get("/client/client_logs/", query).json()["count"], count
                )

    def test_invalid_status_or_result_is_not_accepted(self):
        for changes in (
            {"success": "false"},
            {"success": False},
            {"result": []},
            {"result": {"success": "false"}},
        ):
            with self.subTest(changes=changes):
                payload = {
                    "device_id": str(self.device.pmys_device_id),
                    "task_id": str(uuid4()),
                    "action": "security_audit",
                    "status": "succeeded",
                    "success": True,
                    "result": {},
                    **changes,
                }
                self.assertEqual(self.post("/internal/agent/result", payload).status_code, 400)
        self.assertFalse(AgentEvent.objects.exists())

    def test_failed_audit_does_not_replace_last_valid_result(self):
        previous = self.audit()
        response = self.result("security_audit", {}, "failed", error="agent unavailable")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(process_next_event())
        self.assertIsNotNone(AgentEvent.objects.get().processed_at)
        previous.refresh_from_db()
        self.assertEqual(previous.sshd_config, "old")
        self.assertEqual(previous.pending_patches, ["old-patch"])
        self.assertTrue(ClientLog.objects.filter(action="SYSTEM_WARNING").exists())

    def test_invalid_update_check_preserves_patch_list(self):
        previous = self.audit()
        response = self.result(
            "security_audit",
            {
                "configs": {"sshd_config": "new"},
                "patches": {"hata": "apt error"},
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(process_next_event())
        previous.refresh_from_db()
        self.assertEqual(previous.pending_patches, ["old-patch"])
        self.assertEqual(previous.total_missing_patches, 1)
        self.assertEqual(previous.sshd_config, "new")

    def test_empty_patch_list_is_valid_but_missing_configs_are_not_a_reset(self):
        previous = self.audit()
        self.result("security_audit", {"patches": {"bekleyen_yamalar": [], "toplam_eksik": 0}})
        self.assertTrue(process_next_event())
        previous.refresh_from_db()
        self.assertEqual(previous.pending_patches, [])
        self.assertEqual(previous.sshd_config, "old")
        self.assertEqual(previous.password_policy, "policy")

    def test_wrong_patch_shape_finishes_without_poisoning_the_worker(self):
        previous = self.audit()
        self.result("security_audit", {"patches": [], "configs": None})
        self.assertTrue(process_next_event())
        event = AgentEvent.objects.get()
        self.assertEqual(event.attempts, 0)
        self.assertIsNotNone(event.processed_at)
        previous.refresh_from_db()
        self.assertEqual(previous.total_missing_patches, 1)

    @patch("client.services.messaging.send_package_check")
    def test_invalid_package_inputs_do_not_reach_queue(self, send):
        for body in (
            [],
            {"package_name": "x" * 201},
            {"package_name": True},
            {"client_uuid": ["cihaz"]},
            {"action": False},
            {"action": ""},
        ):
            with self.subTest(body=body):
                if isinstance(body, dict):
                    body = {"client_uuid": "cihaz", "package_name": "bash", **body}
                self.assertEqual(self.post("/client/ai/simulate_package/", body).status_code, 400)
        send.assert_not_called()
        self.assertFalse(PackageSimulationReport.objects.exists())

    @patch(
        "client.services.messaging.send_package_check", side_effect=RuntimeError("internal detail")
    )
    def test_queue_error_records_completion_without_exposing_internal_details(self, send):
        response = self.post(
            "/client/ai/simulate_package/", {"client_uuid": "cihaz", "package_name": "bash"}
        )
        self.assertEqual(response.status_code, 503)
        report = PackageSimulationReport.objects.get()
        self.assertEqual(report.status, "failed")
        self.assertNotIn("internal detail", report.error_message)
        self.assertIsNotNone(report.completed_at)

    def test_cancelled_package_without_agent_payload_is_closed_on_delivery(self):
        report = self.report()
        task = str(uuid4())
        for _ in range(2):
            response = self.result(
                "package_dependency_check", {}, "cancelled", task_id=task, job_id=str(report.job_id)
            )
            self.assertEqual(response.status_code, 200)
        self.assertTrue(process_next_event())
        report.refresh_from_db()
        self.assertEqual(report.status, "failed")
        self.assertIn("iptal", report.error_message.lower())
        self.assertIsNotNone(report.completed_at)
        self.assertEqual(AgentEvent.objects.count(), 1)
        self.assertIsNotNone(AgentEvent.objects.get().processed_at)

    def test_wrong_job_cannot_complete_a_second_report(self):
        first, second = self.report(), self.report("curl")
        response = self.result(
            "package_dependency_check",
            {
                "job_id": str(second.job_id),
                "package_name": "curl",
                "output": self.output,
            },
            job_id=str(first.job_id),
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(process_next_event())
        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual((first.status, second.status), ("failed", "pending"))

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_missing_or_inconsistent_agent_output_cannot_be_scored(self, model):
        for changes in (
            {"output": " "},
            {"output": []},
            {"package_name": "curl"},
            {"simulation_action": "install"},
        ):
            with self.subTest(changes=changes):
                report = self.report()
                packet = {
                    "job_id": str(report.job_id),
                    "success": True,
                    "output": self.output,
                    **changes,
                }
                self.assertEqual(complete_package_simulation(self.device, packet).status, "failed")
        model.assert_not_called()

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_model_cannot_downgrade_critical_removal(self, model):
        model.return_value = {
            "risk_score": 1,
            "impact_summary": "Etkisi yok.",
            "recommendation": "Kaldırın.",
            "affected_critical_services": [],
        }
        report = self.report()
        packet = {"job_id": str(report.job_id), "success": True, "output": self.output}
        result = complete_package_simulation(self.device, packet)
        self.assertGreaterEqual(result.risk_score, 9)
        self.assertIn("Sistem kabuğu", result.analysis_data["affected_critical_services"])
        self.assertNotIn("Kaldırın.", result.analysis_report)
        self.assertEqual(result.analysis_data["analysis_source"], "local_dependency_rules")

    def test_apt_alternative_reverse_dependencies_are_counted(self):
        report = build_local_package_analysis(
            "libfoo", self.output + " |sudo\n  sudo:amd64\n  |apt\n"
        )
        self.assertEqual(report["reverse_dependency_count"], 3)
        self.assertIn("Paket yönetimi", report["affected_critical_services"])

    def test_audit_filter_does_not_include_similarly_named_devices(self):
        self.audit()
        other = Client.objects.create(uuid="cihaz-2", hostname="Pardus")
        ClientSecurityAudit.objects.create(client=other, pending_patches=["unrelated"])
        for identity, expected in [(self.device.uuid, [self.device.uuid]), ("missing", [])]:
            rows = self.client.get("/client/ai/audits/", {"client_uuid": identity}).json()
            self.assertEqual([item["uuid"] for item in rows], expected)

    def test_a_partial_config_does_not_clear_an_unmeasured_policy(self):
        previous = self.audit()
        self.result(
            "security_audit",
            {
                "configs": {"sshd_config": "new"},
                "patches": {"bekleyen_yamalar": ["sudo", "sudo"]},
            },
        )
        self.assertTrue(process_next_event())
        previous.refresh_from_db()
        self.assertEqual(previous.password_policy, "policy")
        self.assertEqual(previous.sshd_config, "new")
        self.assertEqual(previous.total_missing_patches, 1)

    def test_metrics_keep_zero_samples_and_do_not_fabricate_missing_readings(self):
        from client.services.heartbeat import process_heartbeat

        process_heartbeat({"uuid": self.device.uuid, "stats": {"cpu_usage": 0}})
        row = ClientLog.objects.get(client=self.device, action="system_stats_raw")
        self.assertEqual(row.details["cpu_usage"], 0)
        for metric in ("ram_usage", "disk_usage", "swap_usage", "uptime_hours", "process_count"):
            self.assertIsNone(row.details.get(metric))

    def test_failed_sensor_read_does_not_replace_the_last_measurement(self):
        from client.services.heartbeat import process_heartbeat

        process_heartbeat({"uuid": self.device.uuid, "stats": {"cpu_usage": 16}})
        process_heartbeat({"uuid": self.device.uuid, "stats": {"error": "sensor unavailable"}})
        self.device.refresh_from_db()
        self.assertEqual(self.device.system_info, {"cpu_usage": 16})
        self.assertEqual(ClientLog.objects.filter(action="system_stats_raw").count(), 1)

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_critical_shell_removal_returns_dependency_evidence_without_model_delay(self, model):
        report = self.report()
        result = complete_package_simulation(
            self.device,
            {
                "job_id": str(report.job_id),
                "success": True,
                "output": self.output,
            },
        )
        model.assert_not_called()
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.analysis_data["dependency_count"], 1)
        self.assertIn("Sistem kabuğu", result.analysis_data["affected_critical_services"])
        self.assertGreaterEqual(result.risk_score, 9)

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_critical_reverse_dependency_still_enforces_minimum_risk(self, model):
        model.return_value = {
            "risk_score": 1,
            "impact_summary": "Sorun yok.",
            "recommendation": "Devam edin.",
            "affected_critical_services": [],
        }
        report = self.report("libtest")
        result = complete_package_simulation(
            self.device,
            {
                "job_id": str(report.job_id),
                "success": True,
                "output": self.output.replace("bash", "libtest"),
            },
        )
        model.assert_called_once()
        self.assertGreaterEqual(result.risk_score, 8)
        self.assertNotIn("Devam edin.", result.analysis_report)
