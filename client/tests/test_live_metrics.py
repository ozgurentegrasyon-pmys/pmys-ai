from datetime import timedelta
from unittest.mock import patch

from django.utils.timezone import now

from client.models import Client, ClientLog
from client.services.heartbeat import process_heartbeat
from client.tests.test_integration import GatewayTestCase


class LiveMeasurementTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.send(cpu_usage=83, agent_actions=["security_audit"])

    def send(self, **stats):
        process_heartbeat({"uuid": "sensor", "hostname": "gecit", "stats": stats})

    def post(self, route, **data):
        return self.client.post(f"/client/ai/{route}/", data, content_type="application/json")

    def ask(self, message):
        return self.post("chat", client_uuid="sensor", message=message).json()["response"]

    def search(self, **filters):
        with patch(
            "client.views.AIService.translate_query_to_orm", return_value={"filters": filters}
        ):
            return self.post("query_clients", query="ölçüm").json()["results"]

    def test_sensor_failure_changes_neither_connection_nor_last_real_sample(self):
        self.send(error="sensor unavailable", agent_actions=["apply_policy"])
        self.assertIn("çevrimiçi", self.ask("Cihaz bağlı mı?"))
        self.assertIn("ölçüm bulunamadı", self.ask("İşlemci kullanımı nedir?"))
        client = Client.objects.get(uuid="sensor")
        self.assertEqual(client.system_info["cpu_usage"], 83)
        self.assertEqual(ClientLog.objects.filter(action="system_stats_raw").count(), 1)
        info = self.client.get("/client/clients/sensor/").json()["system_info"]
        self.assertNotIn("cpu_usage", info)
        self.assertEqual(info["agent_actions"], ["apply_policy"])

    def test_new_measurement_restores_search_and_accepts_zero(self):
        for invalid in (
            {"test_data": True, "cpu_usage": 4},
            {},
            {"agent_actions": []},
            {"cpu_usage": -1},
        ):
            with self.subTest(invalid=invalid):
                self.send(cpu_usage=83)
                self.send(**invalid)
                self.assertEqual(self.search(system_info__cpu_usage__gt=50), [])
                self.send(cpu_usage=0)
                self.assertEqual(len(self.search(system_info__cpu_usage__lte=0)), 1)
                self.assertIn("%0", self.ask("İşlemci kullanımı nedir?"))

    def test_automatic_chat_selection_skips_old_measurements(self):
        self.send(error="unavailable")
        with patch(
            "client.views.AIService.chat_with_admin", return_value={"response": "Tamam"}
        ) as chat:
            self.post("chat", message="Durum?")
            self.assertNotIn("cpu_usage", chat.call_args.args[1])

    def test_model_threshold_does_not_implicitly_include_disconnected_devices(self):
        Client.objects.update(last_seen=now() - timedelta(hours=1))
        self.assertEqual(self.search(system_info__cpu_usage__gt=80), [])
        self.assertEqual(len(self.search(status="offline")), 1)
        self.assertEqual(len(self.search(status="offline", system_info__cpu_usage__gt=80)), 1)

    @patch("client.views.AIService.generate_self_report", return_value={"ok": True})
    def test_failed_sample_cannot_be_used_in_a_new_report(self, generate):
        self.send(error="geçici kesinti")
        self.assertEqual(self.post("generate_self_report", client_uuid="sensor").status_code, 400)
        generate.assert_not_called()
        self.send(ram_usage=14)
        self.assertEqual(self.post("generate_self_report", client_uuid="sensor").status_code, 200)
        self.assertEqual(generate.call_args.args[0], {"ram_usage": 14})
