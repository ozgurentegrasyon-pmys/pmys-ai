from datetime import timedelta
from unittest.mock import Mock, patch
from uuid import uuid4

import numpy as np
from django.apps import apps
from django.utils.timezone import now

from client.ml_utils import APP_CLEANER_REPORT_VERSION, analyze_app_cleaner
from client.models import Client, ClientLog, PackageSimulationReport
from client.services.heartbeat import process_heartbeat
from client.tests.test_integration import GatewayTestCase


class AssistantDataTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="deneme",
            hostname="pardus",
            pmys_device_id=uuid4(),
            status="Online",
            system_info={"cpu_usage": 36},
        )

    def post(self, action, **values):
        return self.client.post(f"/client/ai/{action}/", values, content_type="application/json")

    @patch("client.views.AIService.chat_with_admin", return_value={"response": "Tamam"})
    def test_stale_report_is_not_selected_automatically(self, chat):
        Client.objects.filter(pk=self.device.pk).update(last_seen=now() - timedelta(days=1))
        self.assertEqual(self.post("chat", message="Durum?").status_code, 200)
        self.assertNotIn("cpu_usage", chat.call_args.args[1])
        Client.objects.create(
            uuid="aktif", hostname="aktif", status="Online", system_info={"cpu_usage": 0}
        )
        self.post("chat", message="Durum?")
        self.assertEqual(chat.call_args.args[1], {"Hostname": "aktif", "cpu_usage": 0})

    @patch("client.views.AIService.chat_with_admin", return_value={"response": "Tamam"})
    def test_capability_only_report_is_not_a_second_measurement(self, chat):
        Client.objects.create(
            uuid="bos", status="Online", system_info={"agent_actions": ["apply_policy"]}
        )
        self.post("chat", message="Durum?")
        self.assertEqual(chat.call_args.args[1], {"Hostname": "pardus", "cpu_usage": 36})

    @patch("client.views.AIService.translate_query_to_orm", return_value=None)
    def test_turkish_upper_case_for_show_all_does_not_require_a_model(self, translate):
        result = self.post("query_clients", query="TÜM İSTEMCİLERİ GÖSTER")
        self.assertEqual(result.status_code, 200)
        self.assertEqual([row["uuid"] for row in result.json()["results"]], ["deneme"])
        translate.assert_not_called()

    @patch("client.services.messaging.send_package_check")
    def test_package_job_needs_advertised_support(self, send):
        for actions in [[], ["security_audit"], "package_dependency_check"]:
            Client.objects.filter(pk=self.device.pk).update(system_info={"agent_actions": actions})
            result = self.post("simulate_package", package_name="tree", client_uuid="deneme")
            self.assertEqual(result.status_code, 409)
        send.assert_not_called()
        self.assertFalse(PackageSimulationReport.objects.exists())

    def test_new_measurements_keep_the_last_declared_actions(self):
        process_heartbeat(
            {"uuid": "deneme", "stats": {"agent_actions": ["apply_policy"], "cpu_usage": 3}}
        )
        process_heartbeat({"uuid": "deneme", "stats": {"ram_usage": 40}})
        self.device.refresh_from_db()
        self.assertEqual(
            self.device.system_info, {"agent_actions": ["apply_policy"], "ram_usage": 40}
        )
        process_heartbeat({"uuid": "deneme", "stats": {"agent_actions": [], "ram_usage": 42}})
        self.device.refresh_from_db()
        self.assertEqual(self.device.system_info["agent_actions"], [])

    @patch("client.ml_utils.analyze_app_cleaner", return_value={"message": "Örnek"})
    def test_invalid_software_report_does_not_replace_a_valid_inventory(self, model):
        ClientLog.objects.create(
            client=self.device, action="app_usage_data", details=[{"package_name": "tree"}]
        )
        for malformed in ({}, {"details": None}, {"details": ["bad"]}, {"details": [{}]}):
            apps.get_app_config("client").handle_app_usage_data(self.device.uuid, malformed)
        self.assertEqual(ClientLog.objects.filter(action="app_usage_data").count(), 1)
        self.assertFalse(ClientLog.objects.filter(action="APP_CLEANER_REPORT").exists())
        model.assert_not_called()

    @patch("client.views.analyze_app_cleaner")
    def test_report_does_not_mask_a_more_recent_scan(self, analyze):
        original = ClientLog.objects.create(
            client=self.device, action="app_usage_data", details=[{"package_name": "a"}]
        )
        ClientLog.objects.create(
            client=self.device, action="app_usage_data", details=[{"package_name": "b"}]
        )
        cached = {
            "report_version": APP_CLEANER_REPORT_VERSION,
            "source_log_id": original.pk,
            "toplam_uygulama": 1,
            "bulunan_silinebilir_uygulama": 0,
            "tasarruf_edilecek_alan_kb": 0,
            "silinebilir_uygulamalar": [],
            "message": "Eski.",
        }
        ClientLog.objects.create(client=self.device, action="APP_CLEANER_REPORT", details=cached)
        analyze.return_value = {**cached, "message": "Güncel."}
        for _ in range(2):
            result = self.post("analyze_app_usage", client_uuid=self.device.uuid)
            self.assertEqual(result.json()["message"], "Güncel.")
        analyze.assert_called_once_with([{"package_name": "b"}])

    @patch("os.path.exists", return_value=True)
    @patch("joblib.load")
    def test_critical_multiarch_packages_and_incomplete_rows_cannot_be_recommended(
        self, load, exists
    ):
        pipeline = Mock(classes_=np.array([0, 1]))
        pipeline.predict_proba.side_effect = lambda rows: np.tile([0.01, 0.99], (len(rows), 1))
        load.return_value = {"pipeline": pipeline, "features": ["total_size_kb"]}
        info = {
            "usage_signal_available": True,
            "total_size_kb": 5000,
            "days_since_install": 200,
            "days_since_last_used": 190,
            "is_background_service": 0,
            "dependency_count": 0,
            "reverse_dep_count": 0,
            "binary_exists": 1,
            "has_license_file": 1,
        }
        result = analyze_app_cleaner(
            [
                {**info, "package_name": "sudo:amd64"},
                {**info, "package_name": "openssh-server"},
                {**info, "package_name": "pmys-agent"},
                {**info, "package_name": None},
                {**info, "package_name": "unknown-app", "reverse_dep_count": None},
                {**info, "package_name": "tree:amd64"},
            ]
        )
        self.assertEqual(
            [row["package_name"] for row in result["silinebilir_uygulamalar"]], ["tree:amd64"]
        )
        self.assertEqual(result["tasarruf_edilecek_alan_kb"], 5000)

    @patch("os.path.exists", return_value=True)
    @patch("joblib.load")
    def test_bad_model_scores_are_not_shown_as_percentages(self, load, exists):
        pipeline = Mock(classes_=np.array([0, 1]))
        pipeline.predict_proba.return_value = np.array([[-0.2, 1.2]])
        load.return_value = {"pipeline": pipeline, "features": ["total_size_kb"]}
        self.assertIn(
            "error", analyze_app_cleaner([{"package_name": "tree", "total_size_kb": 1024}])
        )

    @patch("client.ml_utils.analyze_app_cleaner")
    @patch("client.views.analyze_app_cleaner")
    def test_legacy_report_is_refreshed_and_used_by_the_panel(self, recalculate, analyze):
        report = {
            "report_version": APP_CLEANER_REPORT_VERSION,
            "toplam_uygulama": 1,
            "bulunan_silinebilir_uygulama": 0,
            "tasarruf_edilecek_alan_kb": 0,
            "silinebilir_uygulamalar": [],
            "message": "Güncel.",
        }
        analyze.return_value = report
        apps.get_app_config("client").handle_app_usage_data(
            self.device.uuid, {"details": {"app_data": [{"package_name": "tree"}]}}
        )
        analyze.assert_called_once_with([{"package_name": "tree"}])
        result = self.post("analyze_app_usage", client_uuid=self.device.uuid)
        self.assertEqual(result.json(), report)
        recalculate.assert_not_called()
