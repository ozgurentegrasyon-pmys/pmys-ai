import json
from datetime import timedelta
from unittest.mock import patch

from django.utils.timezone import now

from client.ai_service import AIService
from client.models import Client
from client.tests.test_integration import GatewayTestCase


class ChatDeviceStatusTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="ilk", hostname="deneme", status="Online", system_info={"cpu_usage": 82}
        )

    def ask(self, message, selected="ilk", stream=False):
        data = {"message": message}
        if selected is not None:
            data["client_uuid"] = selected
        response = self.client.post(
            "/client/ai/chat/",
            data,
            content_type="application/json",
            HTTP_ACCEPT="application/x-ndjson" if stream else "application/json",
        )
        self.assertEqual(response.status_code, 200)
        if stream:
            lines = [json.loads(line) for line in response.streaming_content if line.strip()]
            self.assertEqual(lines[-1], {"type": "done", "partial": False, "reason": "complete"})
            return lines[0]["text"]
        return response.json()["response"]

    @patch.object(AIService, "ensure_available", side_effect=AssertionError)
    def test_old_measurement_is_never_presented_as_an_instant_reading(self, _):
        Client.objects.filter(pk=self.device.pk).update(last_seen=now() - timedelta(days=1))
        for question in ("İşlemci kullanımı nedir?", "Anlık CPU kullanımı kaç?"):
            answer = self.ask(question)
            self.assertIn("çevrimdışı", answer)
            self.assertNotIn("82", answer)
        self.assertEqual(self.ask("Cihazın adı nedir?"), "deneme")

    @patch.object(AIService, "ensure_available", side_effect=AssertionError)
    def test_status_uses_the_heartbeat_even_when_measurements_are_empty(self, _):
        Client.objects.filter(pk=self.device.pk).update(system_info={})
        self.assertIn("çevrimiçi", self.ask("İstemci çevrimiçi mi?", selected=None, stream=True))
        self.assertIn("deneme", self.ask("Cihazın adı nedir?", selected=None))
        Client.objects.filter(pk=self.device.pk).update(is_active=False)
        self.assertIn("çevrimdışı", self.ask("Seçili cihazın bağlantı durumu nedir?"))

    @patch.object(AIService, "ensure_available", side_effect=AssertionError)
    def test_device_status_is_not_guessed_when_two_devices_are_online(self, _):
        Client.objects.create(uuid="iki", hostname="diğer", status="Online", system_info={})
        self.assertIn("seçin", self.ask("İstemci bağlı mı?", selected=None))
        self.assertIn("diğer", self.ask("İstemci bağlı mı?", selected="iki"))

    @patch.object(AIService, "chat_with_admin", return_value={"response": "Tamam"})
    def test_offline_context_separates_last_report_from_live_measurements(self, chat):
        Client.objects.filter(pk=self.device.pk).update(status="Offline")
        self.ask("İşlemci neden yavaş?")
        stats = chat.call_args.args[1]
        self.assertNotIn("cpu_usage", stats)
        self.assertEqual(stats["last_measurements"], {"cpu_usage": 82})
        self.assertEqual(stats["last_seen"], self.device.last_seen.isoformat(timespec="seconds"))
        self.assertIn("çevrimdışı", stats["Durum"].lower())

    @patch.object(AIService, "ensure_available", side_effect=AssertionError)
    def test_status_definition_does_not_claim_a_specific_device_is_online(self, _):
        answer = self.ask("İstemcinin çevrimiçi olması ne anlama gelir?", selected=None)
        self.assertNotIn("deneme", answer)
        self.assertIn("bildirim", answer)

    @patch.object(AIService, "ensure_available")
    @patch.object(AIService, "_send_request_to_colab", return_value="Önceki bildirim")
    def test_offline_report_has_a_date_and_an_explicit_warning(self, send, _):
        Client.objects.filter(pk=self.device.pk).update(status="Offline")
        self.ask("Durumu değerlendir.")
        prompt = send.call_args.args[0]
        self.assertIn("çevrimdışı", prompt)
        self.assertIn("CPU %82", prompt)
        self.assertIn(self.device.last_seen.isoformat(timespec="seconds"), prompt)

    @patch.object(AIService, "ensure_available")
    @patch.object(AIService, "_send_request_to_colab", return_value="Öneri")
    def test_general_connection_questions_remain_open(self, send, _):
        self.assertEqual(self.ask("Cihaz neden çevrimdışı oldu?"), "Öneri")
        send.assert_called_once()
