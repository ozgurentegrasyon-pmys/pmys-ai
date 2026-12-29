import json
from unittest.mock import patch

from django.test import SimpleTestCase

from client.ai_service import AIService
from client.services.device_facts import device_fact


class DeviceFactsTests(SimpleTestCase):
    def test_direct_names_do_not_need_model_access(self):
        with patch.object(AIService, "ensure_available", side_effect=AssertionError):
            service = AIService()
            for question in ("İstemcinin adı nedir?", "Seçili cihazın ismini söyle.", "Hostname"):
                for name in ("pardus-01", "ofis-02"):
                    self.assertEqual(
                        service.chat_with_admin(question, {"Hostname": name}), {"response": name}
                    )

    def test_streamed_name_is_a_complete_response(self):
        with patch.object(AIService, "ensure_available", side_effect=AssertionError):
            result = AIService().chat_with_admin(
                "Seçtiğim bilgisayarın adını yaz. Yalnızca bilgisayarın adıyla cevap ver.",
                {"Hostname": "lab-03", "private": "hidden"},
                live=True,
            )
            self.assertEqual(
                [json.loads(line) for line in result],
                [
                    {"type": "text", "text": "lab-03"},
                    {"type": "done", "partial": False, "reason": "complete"},
                ],
            )

    def test_readings_have_their_own_labels_and_units(self):
        stats = {
            "Hostname": "pc",
            "cpu_usage": 0,
            "ram_usage": 41.8,
            "disk_usage": 100,
            "swap_usage": 1,
        }
        for query, expected in (
            ("İŞLEMCİ KULLANIMI KAÇ?", "İşlemci kullanımı son bildirimde %0."),
            ("Bu bilgisayarın RAM kullanımı ne kadar?", "Bellek kullanımı son bildirimde %41,8."),
            ("Disk doluluk oranı nedir?", "Disk kullanımı son bildirimde %100."),
            ("Swap kullanımı yüzde kaç?", "Takas alanı kullanımı son bildirimde %1."),
        ):
            self.assertEqual(device_fact(query, stats), expected)

    def test_missing_or_invalid_data_never_looks_like_zero(self):
        self.assertIn("seçin", device_fact("Cihaz adı nedir?", {}))
        for value in (None, -1, 101, True, float("nan"), "73"):
            result = device_fact(
                "Bellek kullanımı ne kadar?", {"Hostname": "pc", "ram_usage": value}
            )
            self.assertIn("ölçüm bulunamadı", result)

    def test_open_questions_still_reach_model(self):
        with (
            patch.object(AIService, "ensure_available"),
            patch.object(AIService, "_send_request_to_colab", return_value="Yanıt") as send,
        ):
            for question in (
                "İstemcinin adını nasıl değiştiririm?",
                "Disk kullanımı neden yüksek?",
                "CPU kullanımı yüzde 95 olsaydı ne olurdu?",
                "Hostname. Sonra bellek durumunu yorumla.",
                "Seçili cihazın adı ve işletim sistemi nedir?",
            ):
                result = AIService().chat_with_admin(question, {"Hostname": "pc", "disk_usage": 12})
                self.assertEqual(result["response"], "Yanıt")
                self.assertIn(question, send.call_args.args[0])
