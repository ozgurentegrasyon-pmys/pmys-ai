from datetime import timedelta
from unittest.mock import patch

from django.utils.timezone import now

from client.models import Client, PackageSimulationReport
from client.services.package_simulation import complete_package_simulation
from client.tests.test_integration import GatewayTestCase


class InventoryTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="first", hostname="first", status="Online", system_info={"cpu_usage": 88}
        )
        Client.objects.create(
            uuid="second", hostname="second", status="Online", system_info={"cpu_usage": 12}
        )

    def search(self, query):
        return self.client.post(
            "/client/ai/query_clients/", {"query": query}, content_type="application/json"
        )

    @patch("client.ai_service.AIService._send_request_to_colab")
    def test_standard_metric_search_uses_latest_values_without_inference(self, model):
        for query in ("CPU kullanımı %80’i aşanlar", "İşlemci kullanımı %80,5'i aşanlar"):
            result = self.search(query)
            self.assertEqual([row["uuid"] for row in result.json()["results"]], ["first"])
        self.assertEqual(self.search("CPU kullanımı %105'i aşanlar").status_code, 400)
        model.assert_not_called()

    @patch("client.ai_service.AIService._send_request_to_colab", return_value="{}")
    def test_connection_filter_does_not_need_an_inference_server(self, model):
        Client.objects.create(uuid="inactive", status="Online", is_active=False)
        cases = (
            ("ÇEVRİM İÇİ İSTEMCİLERİ GÖSTER", ["first", "second"]),
            ("çevrimdışı cihazlar", ["inactive"]),
            ("Çevrim dışı olanları listele", ["inactive"]),
            ("online", ["first", "second"]),
        )
        for query, expected in cases:
            with self.subTest(query=query):
                response = self.search(query)
                self.assertEqual(response.status_code, 200)
                self.assertEqual([item["uuid"] for item in response.json()["results"]], expected)
        model.assert_not_called()

    @patch("client.ai_service.AIService._send_request_to_colab", return_value="{}")
    def test_metric_boundaries_and_turkish_decimals(self, model):
        cases = (
            ("CPU >= %88", ["first"]),
            ("İşlemci kullanımı %88'in üzerinde olanlar", []),
            ("CPU kullanımı %12 ve altı", ["second"]),
            ("İşlemci kullanımı %12,5'in altında olan cihazlar", ["second"]),
            ("CPU kullanımı %88 ve üzeri", ["first"]),
            ("CPU < %12", []),
            ("cpu kullanımı yüzde 15'i aşanlar", ["first"]),
        )
        for query, expected in cases:
            with self.subTest(query=query):
                response = self.search(query)
                self.assertEqual(response.status_code, 200)
                self.assertEqual([item["uuid"] for item in response.json()["results"]], expected)
        self.assertEqual(self.search("CPU >= %110").status_code, 400)
        model.assert_not_called()

    @patch("client.views.AIService.translate_query_to_orm")
    def test_invalid_queries_do_not_expand_to_all_clients(self, translate):
        for invalid in (None, [], {}, {"filters": []}, {"filters": {}}):
            with self.subTest(invalid=invalid):
                translate.return_value = invalid
                self.assertEqual(self.search("bilinmeyen ölçüm").status_code, 400)
        for filters in (
            {"logs__details__private": "test"},
            {"last_seen_days_ago": "x"},
            {"system_info__cpu_usage__gt": True},
            {"hostname__icontains": " "},
        ):
            with self.subTest(filters=filters):
                translate.return_value = {"filters": filters}
                self.assertEqual(self.search("bilinmeyen ölçüm").status_code, 400)
        self.assertEqual(self.search("   ").status_code, 400)
        self.assertEqual(len(self.search("Tüm istemciler").json()["results"]), 2)

    @patch("client.views.AIService.translate_query_to_orm")
    def test_valid_device_filter(self, translate):
        translate.return_value = {"filters": {"status": "online", "system_info__cpu_usage__gt": 80}}
        rows = self.search("İşlemci kullanımı yüksek cihazlar").json()["results"]
        self.assertEqual([row["uuid"] for row in rows], ["first"])

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_invalid_model_result_uses_agent_dependency_data(self, model):
        for response in ({}, {"risk_score": 5}, {"affected_critical_services": "systemd"}):
            model.return_value = response
            report = PackageSimulationReport.objects.create(
                client=self.device, package_name="bash", action_type="remove"
            )
            complete_package_simulation(
                self.device,
                {
                    "job_id": str(report.job_id),
                    "success": True,
                    "output": "--- DEPENDS ---\nbash\n  Depends: libc6\n--- RDEPENDS ---\nbash\nReverse Depends:\n  test\n",
                },
            )
            report.refresh_from_db()
            self.assertEqual(report.analysis_data["analysis_source"], "local_dependency_rules")
            self.assertGreaterEqual(report.risk_score, 9)

    @patch("client.ai_service.AIService.analyze_package_impact")
    def test_expired_package_result_cannot_reverse_failure(self, model):
        report = PackageSimulationReport.objects.create(
            client=self.device, package_name="bash", action_type="remove"
        )
        PackageSimulationReport.objects.filter(pk=report.pk).update(
            created_at=now() - timedelta(hours=1)
        )
        packet = {"job_id": str(report.job_id), "success": True, "output": "bash"}
        result = complete_package_simulation(self.device, packet)
        self.assertEqual(result.status, "failed")
        self.assertEqual(complete_package_simulation(self.device, packet).status, "failed")
        model.assert_not_called()

    @patch("client.ai_service.AIService.analyze_package_impact", autospec=True)
    def test_expiration_during_analysis_wins_over_late_response(self, model):
        report = PackageSimulationReport.objects.create(
            client=self.device, package_name="tree", action_type="remove"
        )
        observed = []

        def respond(service, *args):
            observed.append(service.max_read_timeout)
            PackageSimulationReport.objects.filter(pk=report.pk).update(
                status="failed", completed_at=now(), error_message="Süre doldu"
            )
            return {"risk_score": 3, "impact_summary": "Sonuç", "recommendation": "Öneri"}

        model.side_effect = respond
        result = complete_package_simulation(
            self.device, {"job_id": str(report.job_id), "success": True, "output": "tree"}
        )
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.error_message, "Süre doldu")
        self.assertLessEqual(observed[0], 120)

    def test_missing_temperature_is_null_in_crash_alert(self):
        import json
        from unittest.mock import Mock

        from django.apps import apps

        from client.ml_utils import CRASH_FEATURES, predict_system_crash
        from client.models import ClientLog

        model = Mock(classes_=[0, 1])
        model.predict.return_value = [1]
        model.predict_proba.return_value = [[0.01, 0.99]]
        bundle = {"model": model, "features": CRASH_FEATURES}
        previous = {"cpu_mean": 16, "ram_mean": 46, "swap_mean": 40}
        current = {"cpu_max": 98, "cpu_mean": 28, "ram_mean": 54, "swap_mean": 37}
        result = predict_system_crash(bundle, current, previous)
        self.assertIsNone(result["features"]["temp_delta"])
        self.assertEqual(result["features"]["ram_delta"], 8)
        json.dumps(result, allow_nan=False)
        ClientLog.objects.create(client=self.device, action="crash_metric_window", details=previous)
        service = apps.get_app_config("client")
        with patch.object(service, "crash_model", bundle):
            service.process_telemetry(
                {"action": "crash_prediction_check", "details": current, "uuid": self.device.uuid}
            )
        alert = ClientLog.objects.get(action="SECURITY_ALERT")
        self.assertIsNone(alert.details["temp_delta"])
        self.assertEqual(alert.details["cpu_delta"], 12)
        json.dumps(alert.details, allow_nan=False)
