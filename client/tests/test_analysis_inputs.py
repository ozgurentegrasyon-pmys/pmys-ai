from unittest.mock import Mock, patch
from uuid import uuid4

import numpy as np
from django.apps import apps

from client.ml_utils import APP_CLEANER_REPORT_VERSION, analyze_app_cleaner
from client.models import Client, ClientLog
from client.tests.test_integration import GatewayTestCase
from policy.models import Policy, PolicyDelivery, PolicyType
from user.models import User


class AnalysisInputTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(uuid="deneme", pmys_device_id=uuid4(), status="Online")
        self.row = {"package_name": "tree", "total_size_kb": 220}
        self.report = {
            "report_version": APP_CLEANER_REPORT_VERSION,
            "toplam_uygulama": 1,
            "bulunan_silinebilir_uygulama": 0,
            "tasarruf_edilecek_alan_kb": 0,
            "silinebilir_uygulamalar": [],
            "message": "Yeni rapor.",
        }

    def analyze(self):
        return self.client.post(
            "/client/ai/analyze_app_usage/",
            {"client_uuid": self.device.uuid},
            content_type="application/json",
        )

    def record(self, action, details):
        return ClientLog.objects.create(client=self.device, action=action, details=details)

    @patch("client.ml_utils.analyze_app_cleaner")
    def test_duplicate_package_does_not_overwrite_inventory(self, analyze):
        original = self.record("app_usage_data", [self.row])
        apps.get_app_config("client").handle_app_usage_data(
            self.device.uuid, {"details": [self.row, self.row]}
        )
        self.assertEqual(ClientLog.objects.get(action="app_usage_data"), original)
        analyze.assert_not_called()

    @patch("client.views.analyze_app_cleaner")
    def test_cache_requires_consistent_package_names_and_totals(self, analyze):
        raw = self.record("app_usage_data", [self.row])
        analyze.return_value = self.report
        for package, size in [("tree", 440), ("another", 220)]:
            self.record(
                "APP_CLEANER_REPORT",
                {
                    **self.report,
                    "message": "Hatalı.",
                    "source_log_id": raw.pk,
                    "bulunan_silinebilir_uygulama": 1,
                    "tasarruf_edilecek_alan_kb": size,
                    "silinebilir_uygulamalar": [
                        {
                            "package_name": package,
                            "total_size_kb": 220,
                            "risk_seviyesi": "Düşük",
                            "silinebilir_olasiligi": 99,
                        }
                    ],
                },
            )
            self.assertEqual(self.analyze().json(), self.report)
        self.assertEqual(analyze.call_count, 2)

    @patch("client.views.analyze_app_cleaner")
    def test_late_response_cannot_overwrite_a_new_inventory_report(self, analyze):
        self.record("app_usage_data", [self.row])

        def update(rows):
            latest = self.record("app_usage_data", [{"package_name": "curl"}])
            self.record("APP_CLEANER_REPORT", {**self.report, "source_log_id": latest.pk})
            return {**self.report, "message": "Eski rapor."}

        analyze.side_effect = update
        self.assertEqual(self.analyze().json(), self.report)
        self.assertEqual(ClientLog.objects.filter(action="APP_CLEANER_REPORT").count(), 1)

    @patch("client.views.analyze_app_cleaner")
    def test_concurrent_requests_only_store_one_report(self, analyze):
        source = self.record("app_usage_data", [self.row])

        def duplicate(rows):
            self.record("APP_CLEANER_REPORT", {**self.report, "source_log_id": source.pk})
            return self.report

        analyze.side_effect = duplicate
        self.assertEqual(self.analyze().json(), self.report)
        self.assertEqual(ClientLog.objects.filter(action="APP_CLEANER_REPORT").count(), 1)

    @patch("client.views.analyze_app_cleaner")
    def test_invalid_generated_report_is_not_returned_as_success(self, analyze):
        self.record("app_usage_data", [self.row])
        analyze.return_value = {**self.report, "toplam_uygulama": 900}
        self.assertEqual(self.analyze().status_code, 503)
        self.assertFalse(ClientLog.objects.filter(action="APP_CLEANER_REPORT").exists())

    @patch("os.path.exists", return_value=True)
    @patch("joblib.load")
    def test_inconsistent_model_probabilities_are_rejected(self, load, exists):
        pipeline = Mock(classes_=np.array([0, 1]))
        load.return_value = {"pipeline": pipeline, "features": ["total_size_kb"]}
        for scores in [[0.99, 0.99], [np.nan, 0.9], [0.1, 0.9, 0.1]]:
            with self.subTest(scores=scores):
                pipeline.predict_proba.return_value = np.array([scores])
                self.assertIn("error", analyze_app_cleaner([self.row]))

    def test_resaving_rules_retries_only_explicit_failures_once(self):
        user = User.objects.create(username="deneme", email="deneme@example.invalid")
        self.device.users_logged_in.add(user)
        rule = PolicyType.objects.get(name="auto_lock_screen")
        locks = [
            Policy.objects.create(name=str(n), policy_type=rule, parameters={"time": n})
            for n in (5, 20)
        ]
        url = "/user/users/session-rules/"
        data = {"user_ids": [user.pk], "policy_ids": [p.pk for p in locks]}
        self.assertEqual(
            self.client.post(url, data, content_type="application/json").json(), {"updated": 1}
        )
        initial = PolicyDelivery.objects.get(policy=locks[0]).event_id
        PolicyDelivery.objects.update(status="failed", attempts=5, error="Süre doldu")
        data.update(policy_ids=[locks[0].pk], preserve_policy_ids=[locks[1].pk])
        self.assertEqual(
            self.client.post(url, data, content_type="application/json").json(), {"updated": 1}
        )
        current = PolicyDelivery.objects.get(policy=locks[0])
        self.assertNotEqual(initial, current.event_id)
        self.assertEqual((current.status, current.attempts, current.error), ("queued", 0, ""))
        self.assertEqual(PolicyDelivery.objects.get(policy=locks[1]).status, "failed")
        self.assertEqual(
            self.client.post(url, data, content_type="application/json").json(), {"updated": 0}
        )
        self.assertEqual(PolicyDelivery.objects.get(policy=locks[0]).event_id, current.event_id)
