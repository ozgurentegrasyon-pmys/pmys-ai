from datetime import datetime, timedelta
from uuid import uuid4
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import Mock, patch
import numpy as np
from django.test import SimpleTestCase
from django.core.management import call_command
from django.utils.timezone import now
from client.models import Client, ClientLog, PackageSimulationReport
from client import ml_utils
from client.ai_service import AIService, AIServiceUnavailable
from client.tests.test_integration import GatewayTestCase
from client.services.package_simulation import (
    build_local_package_analysis,
    complete_package_simulation,
    validate_request,
)
from client.services.registration import register_agent
from client.services.heartbeat import get_offline_timeout_seconds, process_heartbeat


class PackageValidationTests(SimpleTestCase):
    def test_accepts_debian_package_names(self):
        self.assertEqual(validate_request("libssl3:amd64", "remove"), ("libssl3:amd64", "remove"))

    def test_rejects_shell_metacharacters(self):
        for value in ("bash; reboot", "bash $(id)", "../bash", "bash && id"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_request(value, "remove")

    def test_rejects_unknown_action(self):
        with self.assertRaises(ValueError):
            validate_request("bash", "purge-everything")

    def test_local_analysis_detects_critical_reverse_dependencies(self):
        analysis = build_local_package_analysis(
            "libc6",
            "--- DEPENDS ---\nlibc6\n  Depends: libgcc-s1\n--- RDEPENDS ---\nlibc6\nReverse Depends:\n  systemd\n  bash\n",
            "remove",
        )
        self.assertEqual(analysis["analysis_source"], "local_dependency_rules")
        self.assertGreaterEqual(analysis["risk_score"], 9)
        self.assertTrue(analysis["is_dangerous"])
        self.assertIn("Sistem ve servis yönetimi", analysis["affected_critical_services"])


class ModelFeatureContractTests(SimpleTestCase):
    def test_personal_model_feature_contracts_match_builders(self):
        contracts = (
            (
                ml_utils.PERSONAL_SYSTEM_ANOMALY_FEATURES,
                ml_utils.build_system_anomaly_features({}, datetime(2026, 1, 1)),
            ),
            (ml_utils.PERSONAL_SSH_FEATURES, ml_utils.build_ssh_features({})),
            (ml_utils.DLP_PERSONAL_FEATURES, ml_utils.build_dlp_features({})),
            (ml_utils.PERSONAL_C2_FEATURES, ml_utils.build_c2_features({})),
            (
                ml_utils.PERSONAL_RANSOMWARE_FEATURES,
                ml_utils.build_ransomware_features({}),
            ),
        )
        for expected_features, feature_row in contracts:
            with self.subTest(expected_features=expected_features):
                self.assertEqual(expected_features, list(feature_row))

    def test_static_model_contracts_are_available(self):
        self.assertEqual(
            ml_utils.ROOTKIT_FEATURES,
            [
                "is_apt_running",
                "module_size_kb",
                "is_signed",
                "is_in_tree",
                "is_package_managed",
                "is_tainted",
            ],
        )
        self.assertEqual(ml_utils.SERVICE_MARKOV_STATES, frozenset({"A", "F", "I", "R", "S"}))


class SystemAnomalyDecisionTests(SimpleTestCase):
    def _model_bundle(self, score):
        model = Mock()
        model.score_samples.return_value = [score]
        return {
            "model": model,
            "features": ml_utils.PERSONAL_SYSTEM_ANOMALY_FEATURES,
            "threshold": -0.5,
        }

    def test_low_activity_ml_outlier_is_not_raised_as_security_alert(self):
        result = ml_utils.detect_personal_system_anomaly(
            self._model_bundle(score=-0.8),
            {"cpu_mean": 6, "cpu_p95": 12, "ram_max": 70, "network_max": 0.3},
            datetime(2026, 9, 11, 10, 0),
        )
        self.assertTrue(result["ml_anomaly"])
        self.assertTrue(result["low_activity_suppressed"])
        self.assertFalse(result["is_anomaly"])

    def test_active_resource_ml_outlier_is_preserved(self):
        result = ml_utils.detect_personal_system_anomaly(
            self._model_bundle(score=-0.8),
            {"cpu_mean": 75, "cpu_p95": 85, "ram_max": 80, "network_max": 2},
            datetime(2026, 9, 11, 10, 0),
        )
        self.assertFalse(result["low_activity_suppressed"])
        self.assertTrue(result["is_anomaly"])

    def test_emergency_guardrail_raises_alert_when_model_is_normal(self):
        result = ml_utils.detect_personal_system_anomaly(
            self._model_bundle(score=-0.2),
            {"cpu_mean": 20, "cpu_p95": 99, "ram_max": 98, "network_max": 25},
            datetime(2026, 9, 11, 10, 0),
        )
        self.assertFalse(result["ml_anomaly"])
        self.assertTrue(result["emergency_guardrail"])
        self.assertTrue(result["is_anomaly"])


class RansomwareDecisionTests(SimpleTestCase):
    def _model_bundle(self, decision_score, score_q01=-0.05):
        model = Mock()
        model.predict.return_value = [-1]
        model.decision_function.return_value = [decision_score]
        scaler = Mock()
        scaler.transform.return_value = [[0.0] * len(ml_utils.PERSONAL_RANSOMWARE_FEATURES)]
        return {
            "model": model,
            "scaler": scaler,
            "features": ml_utils.PERSONAL_RANSOMWARE_FEATURES,
            "score_q01": score_q01,
        }

    def test_zero_file_activity_cannot_be_ransomware_evidence(self):
        self.assertFalse(
            ml_utils.has_ransomware_behavioral_evidence(
                {
                    "entropy_available": True,
                    "changed_files_count": 0,
                    "sampled_files_count": 0,
                    "entropy_mean": 0,
                    "high_entropy_ratio": 0,
                }
            )
        )

    def test_changed_high_entropy_files_are_behavioral_evidence(self):
        self.assertTrue(
            ml_utils.has_ransomware_behavioral_evidence(
                {
                    "entropy_available": True,
                    "changed_files_count": 3,
                    "sampled_files_count": 3,
                    "entropy_mean": 6.8,
                    "high_entropy_ratio": 0.34,
                }
            )
        )

    def test_mild_isolation_forest_outlier_is_suppressed(self):
        result = ml_utils.detect_personal_ransomware_anomaly(
            self._model_bundle(decision_score=-0.03), {"entropy_available": True}
        )
        self.assertEqual(result["prediction_value"], -1)
        self.assertFalse(result["is_anomaly"])
        self.assertEqual(result["anomaly_threshold"], -0.05)

    def test_outlier_below_personal_q01_is_anomaly(self):
        result = ml_utils.detect_personal_ransomware_anomaly(
            self._model_bundle(decision_score=-0.08), {"entropy_available": True}
        )
        self.assertTrue(result["is_anomaly"])


class ProcessAnomalyDecisionTests(SimpleTestCase):
    def test_runtime_growth_is_not_a_process_anomaly_feature(self):
        first = ml_utils.build_process_features({"runtime_hours": 24, "status": "sleeping"})
        later = ml_utils.build_process_features({"runtime_hours": 240, "status": "sleeping"})
        self.assertNotIn("log_runtime_hours", ml_utils.PROCESS_ANOMALY_FEATURES)
        self.assertEqual(
            [first[name] for name in ml_utils.PROCESS_ANOMALY_FEATURES],
            [later[name] for name in ml_utils.PROCESS_ANOMALY_FEATURES],
        )

    def _model_bundle(self, decision_score, score_q01=-0.05):
        model = Mock()
        model.predict.return_value = [-1]
        model.decision_function.return_value = [decision_score]
        scaler = Mock()
        scaler.transform.return_value = [[0.0] * len(ml_utils.PROCESS_ANOMALY_FEATURES)]
        return {
            "model": model,
            "scaler": scaler,
            "features": ml_utils.PROCESS_ANOMALY_FEATURES,
            "score_q01": score_q01,
        }

    def test_mild_model_outlier_does_not_become_critical_anomaly(self):
        result = ml_utils.detect_personal_process_anomaly(
            self._model_bundle(decision_score=-0.03), {"status": "sleeping"}
        )
        self.assertEqual(result["prediction_value"], -1)
        self.assertFalse(result["is_anomaly"])
        self.assertEqual(result["anomaly_threshold"], -0.05)

    def test_outlier_below_personal_q01_is_anomaly(self):
        result = ml_utils.detect_personal_process_anomaly(
            self._model_bundle(decision_score=-0.08), {"status": "sleeping"}
        )
        self.assertTrue(result["is_anomaly"])
        self.assertEqual(result["anomaly_threshold"], -0.05)


class AppCleanerSafetyTests(SimpleTestCase):
    @patch("os.path.exists", return_value=True)
    @patch("joblib.load")
    def test_package_without_usage_signal_is_not_recommended(self, load_model, _path_exists):
        pipeline = Mock()
        pipeline.classes_ = np.array([0, 1])
        pipeline.predict_proba.return_value = np.array([[0.01, 0.99], [0.01, 0.99]])
        load_model.return_value = {
            "pipeline": pipeline,
            "features": [
                "total_size_kb",
                "days_since_install",
                "days_since_last_used",
                "binary_exists",
                "has_license_file",
                "dependency_count",
                "reverse_dep_count",
                "is_background_service",
            ],
        }
        common = {
            "total_size_kb": 40000,
            "days_since_install": 365,
            "days_since_last_used": 3650,
            "binary_exists": 0,
            "has_license_file": 1,
            "dependency_count": 0,
            "reverse_dep_count": 0,
            "is_background_service": 0,
        }
        result = ml_utils.analyze_app_cleaner(
            [
                {
                    **common,
                    "package_name": "language-data",
                    "usage_signal_available": False,
                },
                {
                    **common,
                    "package_name": "measurably-unused-app",
                    "binary_exists": 1,
                    "usage_signal_available": True,
                },
            ]
        )
        self.assertEqual(result["report_version"], 2)
        self.assertEqual(
            [item["package_name"] for item in result["silinebilir_uygulamalar"]],
            ["measurably-unused-app"],
        )


class AIAvailabilityTests(GatewayTestCase):
    @patch.dict(os.environ, {"AI_HOST": ""})
    @patch.object(AIService, "_get_rag")
    def test_chat_fails_before_loading_rag_when_ai_is_not_configured(self, get_rag):
        with self.assertRaises(AIServiceUnavailable):
            AIService().chat_with_admin("merhaba", {})
        get_rag.assert_not_called()

    @patch.dict(os.environ, {"AI_HOST": "http://ai.test"})
    @patch.object(
        AIService,
        "_send_request_to_colab",
        side_effect=AIServiceUnavailable("AI servisine şu anda ulaşılamıyor."),
    )
    def test_unhandled_ai_error_is_returned_as_503(self, send_request):
        response = self.client.post(
            "/client/ai/optimize_policy/",
            {"config_content": "PermitRootLogin no"},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"error": "AI servisine şu anda ulaşılamıyor."})
        send_request.assert_called_once()


class RuntimeModelAndApiTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.client_record = Client.objects.create(
            uuid="test-agent", hostname="test", status="Online", pmys_device_id=uuid4()
        )

    def test_offline_status_update_does_not_touch_last_seen(self):
        original = self.client_record.last_seen
        Client.objects.filter(pk=self.client_record.pk).update(status="Offline", is_active=False)
        self.client_record.refresh_from_db()
        self.assertEqual(self.client_record.last_seen, original)

    def test_dedicated_heartbeat_restores_online_status(self):
        Client.objects.filter(pk=self.client_record.pk).update(
            status="Offline", is_active=False, last_seen=now() - timedelta(minutes=10)
        )
        client, created = process_heartbeat(
            {
                "uuid": self.client_record.uuid,
                "hostname": "heartbeat-host",
                "ip_address": "10.0.0.25",
                "action": "system_stats",
                "stats": {
                    "cpu_usage": 12.5,
                    "ram_usage": 44.0,
                    "swap_usage": 0.0,
                    "disk_usage": 51.0,
                },
            }
        )
        self.assertFalse(created)
        self.assertEqual(client.status, "Online")
        self.assertTrue(client.is_active)
        self.assertEqual(client.hostname, "heartbeat-host")
        self.assertEqual(client.system_info["cpu_usage"], 12.5)
        self.assertLess((now() - client.last_seen).total_seconds(), 2)
        self.assertTrue(ClientLog.objects.filter(client=client, action="system_stats_raw").exists())

    def test_dedicated_heartbeat_recovers_unknown_registered_uuid(self):
        client, created = process_heartbeat(
            {
                "uuid": "agent-restored-after-db-reset",
                "hostname": "restored-host",
                "action": "heartbeat",
                "stats": {"cpu_usage": 1.0},
            }
        )
        self.assertTrue(created)
        self.assertEqual(client.uuid, "agent-restored-after-db-reset")
        self.assertEqual(client.status, "Online")

    @patch.dict(os.environ, {"PMYS_CLIENT_OFFLINE_SECONDS": "300"})
    def test_offline_timeout_is_configurable(self):
        self.assertEqual(get_offline_timeout_seconds(), 300)

    @patch.dict(os.environ, {"PMYS_CLIENT_OFFLINE_SECONDS": "10"})
    def test_offline_timeout_has_safe_minimum(self):
        self.assertEqual(get_offline_timeout_seconds(), 60)

    def test_log_endpoint_is_read_only_and_filters_action(self):
        ClientLog.objects.create(client=self.client_record, action="SECURITY_ALERT")
        ClientLog.objects.create(client=self.client_record, action="login")
        response = self.client.get("/client/client_logs/?action=SECURITY_ALERT")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["results"][0]["action"], "SECURITY_ALERT")
        self.assertEqual(self.client.post("/client/client_logs/", {}).status_code, 405)

    def test_alert_log_filter_excludes_ml_training_telemetry(self):
        for action in ("SECURITY_ALERT", "SYSTEM_WARNING", "RESOURCE_WASTE"):
            ClientLog.objects.create(client=self.client_record, action=action)
        for action in (
            "ransomware_window_raw",
            "process_snapshot_raw",
            "process_analysis_summary",
            "c2_window_raw",
            "dlp_transfer_raw",
            "disk_usage_snapshot",
            "disk_smart_snapshot_raw",
            "crash_metric_window",
            "system_metric_window",
            "hardware_utilization_sample",
            "user_activity",
        ):
            ClientLog.objects.create(client=self.client_record, action=action)
        response = self.client.get("/client/client_logs/?type=alerts")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 3)
        self.assertEqual(
            {item["action"] for item in response.json()["results"]},
            {"SECURITY_ALERT", "SYSTEM_WARNING", "RESOURCE_WASTE"},
        )

    def test_security_log_cleanup_archives_before_delete(self):
        for action in ("SECURITY_ALERT", "SYSTEM_WARNING", "RESOURCE_WASTE"):
            ClientLog.objects.create(
                client=self.client_record, action=action, details={"reason": action}
            )
        ClientLog.objects.create(client=self.client_record, action="ransomware_window_raw")
        with tempfile.TemporaryDirectory() as directory:
            archive_path = Path(directory) / "security-logs.json"
            call_command(
                "archive_clear_security_logs",
                "--execute",
                "--output",
                str(archive_path),
            )
            archive = json.loads(archive_path.read_text(encoding="utf-8"))
        self.assertEqual(archive["count"], 3)
        self.assertEqual(
            ClientLog.objects.filter(
                action__in=("SECURITY_ALERT", "SYSTEM_WARNING", "RESOURCE_WASTE")
            ).count(),
            0,
        )
        self.assertTrue(ClientLog.objects.filter(action="ransomware_window_raw").exists())

    def test_ransomware_demo_filter_returns_only_new_matching_alerts(self):
        demo_started_at = now() - timedelta(seconds=10)
        old_ransomware = ClientLog.objects.create(
            client=self.client_record,
            action="SECURITY_ALERT",
            details={"alert_type": "ransomware_behavior_anomaly"},
        )
        ClientLog.objects.filter(pk=old_ransomware.pk).update(
            timestamp=demo_started_at - timedelta(seconds=1)
        )
        new_ransomware = ClientLog.objects.create(
            client=self.client_record,
            action="SECURITY_ALERT",
            details={"alert_type": "ransomware_behavior_anomaly"},
        )
        ClientLog.objects.create(
            client=self.client_record,
            action="SECURITY_ALERT",
            details={"alert_type": "resource_anomaly"},
        )
        response = self.client.get(
            "/client/client_logs/",
            {
                "type": "alerts",
                "alert_type": "ransomware_behavior_anomaly",
                "since": demo_started_at.isoformat(),
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["results"][0]["id"], new_ransomware.id)

    def test_alert_type_filter_includes_matching_system_warning(self):
        matching_warning = ClientLog.objects.create(
            client=self.client_record,
            action="SYSTEM_WARNING",
            details={"alert_type": "kernel_tuning"},
        )
        ClientLog.objects.create(
            client=self.client_record,
            action="SYSTEM_WARNING",
            details={"alert_type": "hardware_bottleneck"},
        )
        response = self.client.get(
            "/client/client_logs/", {"type": "alerts", "alert_type": "kernel_tuning"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["results"][0]["id"], matching_warning.id)

    @patch.dict(os.environ, {"AI_HOST": ""})
    def test_chat_endpoint_fails_fast_without_loading_ai(self):
        response = self.client.post(
            "/client/ai/chat/", {"message": "merhaba"}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 503)
        self.assertIn("AI_HOST", response.json()["error"])

    @patch.dict(os.environ, {"AI_HOST": "http://ai.test"})
    @patch("client.services.messaging.send_package_check")
    def test_package_endpoint_creates_pending_job(self, send_package_check):
        with patch.object(AIService, "ensure_available"):
            response = self.client.post(
                "/client/ai/simulate_package/",
                {
                    "client_uuid": "test-agent",
                    "package_name": "bash",
                    "action": "remove",
                },
                content_type="application/json",
            )
        self.assertEqual(response.status_code, 202)
        report = PackageSimulationReport.objects.get(job_id=response.json()["job_id"])
        self.assertEqual(report.status, "pending")
        send_package_check.assert_called_once()

    @patch("client.services.messaging.send_package_check")
    def test_package_endpoint_starts_without_ai(self, send_package_check):
        response = self.client.post(
            "/client/ai/simulate_package/",
            {"client_uuid": "test-agent", "package_name": "bash", "action": "remove"},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 202)
        self.assertTrue(PackageSimulationReport.objects.exists())
        send_package_check.assert_called_once()

    @patch.dict(os.environ, {"PMYS_PACKAGE_JOB_TIMEOUT_SECONDS": "120"})
    def test_stale_package_job_is_failed_by_status_endpoint(self):
        report = PackageSimulationReport.objects.create(
            client=self.client_record, package_name="python3", action_type="remove"
        )
        PackageSimulationReport.objects.filter(pk=report.pk).update(
            created_at=now() - timedelta(seconds=121)
        )
        response = self.client.get(f"/client/ai/simulate_package/{report.job_id}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "failed")
        self.assertIn("zaman aşımı", response.json()["error_message"])

    def test_registration_retry_reuses_mac_address_uuid(self):
        data = {
            "hostname": "host",
            "ip_address": "10.0.0.2",
            "mac_address": "AA:BB:CC:DD:EE:FF",
        }
        first = register_agent(data)
        second = register_agent({**data, "ip_address": "10.0.0.3"})
        self.assertEqual(first.uuid, second.uuid)
        self.assertEqual(Client.objects.filter(mac_address="aa:bb:cc:dd:ee:ff").count(), 1)

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_package_result_uses_real_agent_output(self, analyze):
        analyze.return_value = {
            "impact_summary": "Gerçek bağımlılık analizi",
            "recommendation": "Devam etme",
            "risk_score": 8,
            "affected_critical_services": ["sshd"],
        }
        report = PackageSimulationReport.objects.create(
            client=self.client_record, package_name="openssl", action_type="remove"
        )
        complete_package_simulation(
            self.client_record,
            {
                "job_id": str(report.job_id),
                "success": True,
                "output": "--- DEPENDS ---\nlibc6",
            },
        )
        report.refresh_from_db()
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.risk_score, 8)
        analyze.assert_called_once_with("openssl", "--- DEPENDS ---\nlibc6", "remove")

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_package_result_falls_back_when_external_ai_is_unavailable(self, analyze):
        analyze.side_effect = AIServiceUnavailable("AI servisine ulaşılamıyor.")
        report = PackageSimulationReport.objects.create(
            client=self.client_record, package_name="systemd", action_type="remove"
        )
        complete_package_simulation(
            self.client_record,
            {
                "job_id": str(report.job_id),
                "success": True,
                "output": "--- DEPENDS ---\nsystemd\n  Depends: libc6\n--- RDEPENDS ---\nsystemd\nReverse Depends:\n  dbus\n",
            },
        )
        report.refresh_from_db()
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.error_message, "")
        self.assertEqual(report.analysis_data["analysis_source"], "local_dependency_rules")
        self.assertGreaterEqual(report.risk_score, 9)
