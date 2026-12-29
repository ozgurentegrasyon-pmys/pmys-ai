from datetime import timedelta
from unittest.mock import patch

from django.utils.timezone import localtime, now

from client.adaptive_behavior import _get_training_rows
from client.ml_utils import analyze_load_trends, APP_CLEANER_REPORT_VERSION
from client.models import Client, ClientLog
from client.tests.test_integration import GatewayTestCase


class ProfileDataTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(uuid="ai-data", hostname="istasyon")

    def submit(self, action, data):
        return self.client.post(f"/client/ai/{action}/", data, content_type="application/json")

    def record(self, action, details, at=None):
        entry = ClientLog.objects.create(client=self.device, action=action, details=details)
        if at is not None:
            ClientLog.objects.filter(pk=entry.pk).update(timestamp=at)

    def activity(self, username, score, at=None, **extra):
        self.record("user_activity", {"username": username, "activity_score": score, **extra}, at)

    def profile(self, **extra):
        return self.submit("analyze_behavior", {"client_uuid": self.device.uuid, **extra}).json()

    def test_invalid_request_types_do_not_trigger_analysis(self):
        for action in ("analyze_behavior", "analyze_app_usage", "query_clients"):
            for value in (["client_uuid"], None, {"client_uuid": ["a"]}, {"client_uuid": True}):
                with self.subTest(action=action, value=value):
                    response = self.submit(action, value if value is not None else "null")
                    self.assertEqual(response.status_code, 400)
        for user in (False, ["a"], " "):
            response = self.submit(
                "analyze_behavior", {"client_uuid": self.device.uuid, "username": user}
            )
            self.assertEqual(response.status_code, 400)

    def test_measurement_window_and_account_do_not_mix(self):
        start = (now() - timedelta(days=4)).replace(microsecond=0)
        self.activity("a", 20, start)
        self.activity("b", 100, start + timedelta(hours=2))
        self.activity("a", 80, start + timedelta(days=1))
        self.activity("b", 90, now() + timedelta(hours=5))
        data = self.profile()
        self.assertEqual(data["available_users"], ["a", "b"])
        self.assertEqual(data["username"], "a")
        self.assertEqual(data["valid_sample_count"], 2)
        self.assertEqual(data["ortalama_aktivite"], 50)
        self.assertEqual(data["sample_days"], 2)
        self.assertEqual(data["last_sample_at"], localtime(start + timedelta(days=1)).isoformat())
        other = self.profile(username="b")
        self.assertEqual(other["valid_sample_count"], 1)
        self.assertEqual(other["sample_days"], 1)

    def test_no_invalid_or_unavailable_readings_in_profile_or_training(self):
        self.activity("a", 0, hour="n/a", weekday=40)
        for score in (True, False, "NaN", "Infinity", -1, 101, None):
            self.activity("a", score)
        self.activity("a", 80, sensor_available=False)
        self.activity("a", 90, test_data=True)
        self.activity("a", 95, now() + timedelta(minutes=60))
        self.activity(["not-an-account"], 90)
        self.activity("x", True)
        data = self.profile()
        self.assertEqual(data["username"], "a")
        self.assertEqual(data["valid_sample_count"], 1)
        self.assertEqual(data["genel_verimlilik"], 0)
        rows = _get_training_rows(self.device, "a")["rows"]
        self.assertEqual(len(rows), 1)
        self.assertTrue(0 <= rows[0]["hour"] < 24)
        self.assertTrue(0 <= rows[0]["weekday"] < 7)

    def test_missing_user_does_not_return_another_users_stats(self):
        self.activity("a", 20)
        data = self.profile(username="b")
        self.assertEqual(data["valid_sample_count"], 0)
        self.assertEqual(data["available_users"], ["a"])
        self.assertNotIn("genel_verimlilik", data)

    def test_maintenance_ignores_future_boolean_and_test_samples(self):
        for details in ({"cpu_usage": False}, {"cpu": True}, {"test_data": True, "cpu": 0}):
            self.record("system_stats_raw", details)
        self.record("system_stats_raw", {"cpu": 20}, now() + timedelta(hours=1))
        self.assertTrue(all(row["load"] is None for row in analyze_load_trends(self.device.pk)))

    def test_incomplete_application_cache_is_not_reused(self):
        self.record("app_usage_data", {"app_data": []})
        self.record("APP_CLEANER_REPORT", {"report_version": APP_CLEANER_REPORT_VERSION})
        fresh = {
            "report_version": APP_CLEANER_REPORT_VERSION,
            "toplam_uygulama": 0,
            "bulunan_silinebilir_uygulama": 0,
            "tasarruf_edilecek_alan_kb": 0,
            "silinebilir_uygulamalar": [],
            "message": "Uygulama verisi yok.",
        }
        with patch("client.views.analyze_app_cleaner", return_value=fresh) as analyze:
            response = self.submit("analyze_app_usage", {"client_uuid": self.device.uuid})
            self.assertEqual(response.json(), fresh)
            analyze.assert_called_once_with([])

    @patch("client.adaptive_behavior.get_user_behavior_model")
    def test_missing_sensor_or_invalid_value_does_not_start_training(self, train):
        from django.apps import apps

        train.return_value = {"ready": False}
        for details in (
            {"username": "a", "activity_score": True},
            {"username": "a", "activity_score": 100, "sensor_available": False},
            {"username": ["a"], "activity_score": 50},
            {"username": "a", "activity_score": 80, "test_data": True},
        ):
            apps.get_app_config("client").process_telemetry(
                {
                    "uuid": self.device.uuid,
                    "action": "user_activity",
                    "details": details,
                }
            )
        train.assert_not_called()
        logs = ClientLog.objects.filter(client=self.device, action="user_activity")
        self.assertEqual(logs.count(), 4)
        self.assertTrue(all(log.details["activity_score"] is None for log in logs))
        self.assertEqual(self.profile()["valid_sample_count"], 0)

    def test_tied_windows_prefer_more_samples_and_warn_about_high_load(self):
        from client.ai_service import AIService

        hours = [{"load": None, "samples": 0} for _ in range(24)]
        for hour, count in ((2, 1), (3, 2), (14, 8), (15, 9)):
            hours[hour] = {"load": 64.5, "samples": count}
        result = AIService.suggest_maintenance_window(hours)
        self.assertEqual(result["best_window"], "14:00 - 16:00")
        self.assertEqual(result["risk_level"], "Yüksek")
        self.assertEqual(result["sample_count"], 17)
        self.assertIn("%64,5", result["reasoning"])
        self.assertIn("yüksek", result["reasoning"])
