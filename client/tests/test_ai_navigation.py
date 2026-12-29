from unittest.mock import patch

from client.ai_service import AIService
from client.models import Client, ClientLog
from client.tests.test_integration import GatewayTestCase


class NavigationTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="a", hostname="cihaz-a", status="Online", system_info={"cpu_usage": 42}
        )

    def post(self, action, **data):
        return self.client.post(f"/client/ai/{action}/", data, content_type="application/json")

    @patch.object(AIService, "chat_with_admin", return_value={"response": "Tamam"})
    def test_chat_does_not_guess_the_selected_device(self, chat):
        self.assertEqual(self.post("chat", message=" ").status_code, 400)
        self.assertEqual(
            self.post("chat", message="Durum?", client_uuid="missing").status_code, 404
        )
        chat.assert_not_called()
        self.post("chat", message="Durum?")
        self.assertEqual(chat.call_args.args[1]["Hostname"], "cihaz-a")
        Client.objects.create(uuid="b", status="Online", system_info={"cpu_usage": 3})
        self.post("chat", message="Durum?")
        self.assertNotIn("Hostname", chat.call_args.args[1])
        self.assertNotIn("cpu_usage", chat.call_args.args[1])
        self.post("chat", message="Durum?", client_uuid="a")
        self.assertEqual(chat.call_args.args[1]["cpu_usage"], 42)

    @patch.object(AIService, "_send_request_to_colab")
    def test_log_analysis_only_uses_the_selected_record(self, send):
        record = ClientLog.objects.create(
            client=self.device, action="SECURITY_ALERT", details={"reason": "Disk dolu"}
        )
        self.assertEqual(self.post("analyze_logs", log_id=-1).status_code, 400)
        self.assertEqual(
            self.post("analyze_logs", log_id=record.pk + 1, logs="eski").status_code, 404
        )
        send.assert_not_called()
        for value in ("{", "[]", "{}", '{"ozet":[],"kok_neden":"x"}'):
            send.return_value = value
            self.assertEqual(self.post("analyze_logs", log_id=record.pk).status_code, 503)
        send.return_value = '{"ozet":"Disk dolu","kok_neden":"Belirlenemedi."}'
        response = self.post("analyze_logs", log_id=record.pk, logs="eski")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Disk dolu", send.call_args.args[0])
        self.assertNotIn("eski", send.call_args.args[0])

    def test_disk_count_and_last_page_exclude_unrelated_alerts(self):
        for kind in ("disk_failure", "kernel_tuning"):
            ClientLog.objects.bulk_create(
                [
                    ClientLog(
                        client=self.device, action="SECURITY_ALERT", details={"alert_type": kind}
                    )
                    for _ in range(53)
                ]
            )
        path = "/client/client_logs/?action=SECURITY_ALERT&alert_type=disk_failure"
        first = self.client.get(path).json()
        last = self.client.get(path + "&type=alerts&page=2").json()
        self.assertEqual(first["count"], 53)
        self.assertEqual(len(last["results"]), 3)
        self.assertEqual(len({row["id"] for row in first["results"] + last["results"]}), 53)

    def test_current_panel_guide_does_not_need_the_embedding_service(self):
        from client.rag_service import RAGService

        guide = RAGService()
        with patch.object(guide, "_open_index") as load:
            text = guide.get_context("PMYS panelinde yama öncelikleri nerede?")
        self.assertIn("Yapay zekâ > Sistem analizi", text)
        self.assertIn("Yama öncelikleri", text)
        load.assert_not_called()

    @patch.object(AIService, "_send_request_to_colab")
    def test_explicit_panel_paths_work_without_model_in_both_modes(self, send):
        from client.rag_service import menu_path
        import json

        question = "PMYS panelinde yama önceliklerine hangi sekmeden ulaşabilirim?"
        path = "Yapay zekâ > Sistem analizi > Yama öncelikleri"
        self.assertEqual(self.post("chat", message=question).json(), {"response": path})
        frames = [json.loads(line) for line in AIService().chat_with_admin(question, live=True)]
        self.assertEqual(frames[0]["text"], path)
        self.assertEqual(frames[-1]["type"], "done")
        self.assertIsNone(menu_path("Yama öncelikleri nasıl hesaplanıyor?"))
        self.assertIsNone(menu_path("Bakım planı ve yama öncelikleri nerede?"))
        send.assert_not_called()
