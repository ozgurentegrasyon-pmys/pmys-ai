import json
from unittest.mock import Mock, patch

import httpx
from django.test import SimpleTestCase

from client.ai_service import AIService, AIServiceUnavailable
from client.chat_stream import ChatOutput, read_chat
from client.models import Client, ClientLog
from client.rag_service import menu_path
from client.tests.test_integration import GatewayTestCase


class ModelTransportTests(SimpleTestCase):
    def setUp(self):
        self.service = AIService()
        self.session = Mock()
        self.enterContext(patch.object(self.service, "_get_session", return_value=self.session))
        self.reply = self.session.post.return_value
        self.reply.status_code = 200

    def test_incomplete_and_invalid_responses_do_not_turn_into_results(self):
        for data in (
            [],
            None,
            {"message": None},
            {"message": {"content": []}},
            {"message": {"content": " "}},
            {"message": {"content": "ok"}, "done": False},
            {"message": {"content": "ok"}, "done_reason": "length"},
            {"error": "private message", "message": {"content": "ok"}},
        ):
            with self.subTest(data=data):
                self.reply.json.return_value = data
                with self.assertRaises(AIServiceUnavailable) as caught:
                    self.service._send_request_to_colab("örnek")
                self.assertNotIn("private", str(caught.exception))

    def test_busy_and_timeout_statuses_have_distinct_messages_without_retries(self):
        for code, clue in ((429, "yoğun"), (503, "kullanılamıyor"), (504, "süre")):
            self.session.reset_mock()
            self.reply.status_code = code
            with self.assertRaisesMessage(AIServiceUnavailable, clue):
                self.service._send_request_to_colab("örnek")
            self.session.post.assert_called_once()
            self.reply.json.assert_not_called()

    async def test_stream_statuses_do_not_wait_for_missing_frames(self):
        for code, expected in ((429, "busy"), (503, "unavailable"), (504, "deadline")):
            transport = httpx.MockTransport(lambda req: httpx.Response(code, text="private"))
            result = await read_chat(
                "http://mock/stream",
                {},
                {},
                connect=1,
                first=1,
                idle=1,
                total=2,
                transport=transport,
            )
            self.assertEqual(result, ChatOutput("", expected))

    def test_analysis_contract_matches_each_prompt(self):
        cases = (
            (self.service.analyze_logs, ("örnek",), {"ozet": "Özet", "kok_neden": "Neden"}),
            (
                self.service.optimize_policy,
                ("örnek",),
                {"guvenlik_skoru": 8, "zayifliklar": [], "oneriler": []},
            ),
            (
                self.service.prioritize_patches,
                ("Pardus", ["örnek"]),
                {"acil": [], "neden_acil": "Yok", "neden_bekleyebilir": "Güncel"},
            ),
            (
                self.service.analyze_package_impact,
                ("tree", "tree"),
                {
                    "risk_score": 1,
                    "impact_summary": "Sınırlı etki.",
                    "recommendation": "Kontrol edin.",
                    "affected_critical_services": [],
                },
            ),
        )
        for method, args, payload in cases:
            with self.subTest(method=method.__name__):
                self.reply.json.return_value = {"message": {"content": json.dumps(payload)}}
                method(*args)
                schema = self.session.post.call_args.kwargs["json"]["format"]
                self.assertIsInstance(schema, dict)
                self.assertTrue(set(payload).issubset(schema["properties"]))
                self.assertFalse(schema["additionalProperties"])

    def test_incomplete_measurements_and_unusable_reports_are_rejected(self):
        for data in (
            {"guvenlik_skoru": 8, "oneriler": [" "], "zayifliklar": []},
            {"guvenlik_skoru": 8, "oneriler": ["A", "B", "C"], "zayifliklar": []},
            {"guvenlik_skoru": 8, "oneriler": [], "zayifliklar": [], "ek": float("nan")},
        ):
            self.reply.json.return_value = {"message": {"content": json.dumps(data)}}
            with self.assertRaises(AIServiceUnavailable):
                self.service.optimize_policy("örnek")

    def test_telemetry_is_optional(self):
        self.reply.json.return_value = {
            "message": {"content": "yanıt"},
            "load_duration": None,
            "eval_count": None,
            "eval_duration": None,
            "done": True,
        }
        self.assertEqual(self.service._send_request_to_colab("örnek"), "yanıt")

    def test_json_inside_a_value_keeps_its_format(self):
        value = {"metin": "Bir ```json kod bloğu ve </think> örneği."}
        self.reply.json.return_value = {"message": {"content": json.dumps(value)}}
        self.assertEqual(self.service._analysis_response("örnek", 5), value)
        fenced = "<think>not</think>\n```json\n" + json.dumps(value) + "\n```"
        self.reply.json.return_value = {"message": {"content": fenced}}
        self.assertEqual(self.service._analysis_response("örnek", 5), value)

    async def test_incomplete_stream_is_never_reported_as_complete(self):
        for final in (
            {"done": "false"},
            {"done": True, "done_reason": "error"},
            {"done": True, "message": {"content": [1]}},
        ):
            items = [{"message": {"content": "ilk"}}, final]
            raw = "\n".join(map(json.dumps, items))
            transport = httpx.MockTransport(lambda req: httpx.Response(200, content=raw))
            result = await read_chat(
                "http://mock/stream",
                {},
                {},
                connect=1,
                first=1,
                idle=1,
                total=2,
                transport=transport,
            )
            self.assertEqual(result, ChatOutput("ilk", "upstream_error"))

    def test_invalid_profile_cannot_break_a_request(self):
        for profile in (
            [1],
            {"parameters": None},
            {"model": " "},
            {"parameters": {"keep_alive": "bozuk"}},
            {"parameters": {"num_predict": "çok"}},
            {"parameters": {"num_ctx": -1}},
        ):
            with (
                self.subTest(profile=profile),
                patch("client.ai_service.read_model_profile", return_value=profile),
            ):
                with self.assertRaises(AIServiceUnavailable):
                    AIService()

    def test_menu_groups_and_turkish_spelling(self):
        for question, expected in (
            ("Günlükler nerede?", "Günlükler"),
            ("İstemciler sekmesine nasıl ulaşabilirim?", "İstemciler"),
            ("YAMA ÖNCELİKLERİ hangi menüde?", "Sistem analizi > Yama öncelikleri"),
            (
                "Sistem analizi içinde bakım planına nereden ulaşırım?",
                "Sistem analizi > Bakım planı",
            ),
        ):
            self.assertEqual(menu_path(question), "Yapay zekâ > " + expected)
        self.assertIsNone(menu_path("Bakım planı ve paket etkisi nerede?"))

    def test_out_of_range_or_invalid_measurements_are_not_used_in_prompts(self):
        with (
            patch.object(self.service, "ensure_available"),
            patch.object(self.service, "_send_request_to_colab", return_value="Bilgi yok.") as send,
        ):
            self.service.chat_with_admin(
                "Ölçümleri açıkla",
                {
                    "Hostname": "test",
                    "cpu_usage": 108,
                    "disk_usage": -1,
                    "network_io_mb": -55,
                    "ram_usage": 0,
                },
            )
        prompt = send.call_args.args[0]
        self.assertIn("RAM %0", prompt)
        for value in ("108", "-1", "-55"):
            self.assertNotIn(value, prompt)


class ModelApiTests(GatewayTestCase):
    def post(self, action, data):
        return self.client.post("/client/ai/" + action + "/", data, content_type="application/json")

    def test_non_object_bodies_and_malformed_patch_lists_are_rejected(self):
        self.client.raise_request_exception = False
        with patch.object(AIService, "_send_request_to_colab", return_value="{}") as send:
            for route in (
                "chat",
                "analyze_logs",
                "optimize_policy",
                "prioritize_patches",
                "generate_self_report",
                "maintenance_planner",
            ):
                with self.subTest(route=route):
                    self.assertEqual(self.post(route, []).status_code, 400)
            for rows in ([" "], [None], ["ok", {}], " , ; "):
                with self.subTest(rows=rows):
                    self.assertEqual(
                        self.post("prioritize_patches", {"cve_list": rows}).status_code, 400
                    )
            send.assert_not_called()

    def test_invalid_measurements_do_not_trigger_a_system_report(self):
        device = Client.objects.create(uuid="invalid-device")
        with patch.object(AIService, "generate_self_report", return_value={}) as generate:
            for measurements in ({"cpu_usage": -1}, {"ram_usage": True}, {"disk_usage": "invalid"}):
                device.system_info = measurements
                device.save()
                response = self.post("generate_self_report", {"client_uuid": device.uuid})
                self.assertEqual(response.status_code, 400)
            generate.assert_not_called()
            self.assertFalse(ClientLog.objects.filter(action="AI_SELF_REPORT").exists())

    def test_invalid_system_report_is_not_persisted(self):
        device = Client.objects.create(uuid="fixture", system_info={"cpu_usage": 0})
        base = {
            "overall_health_score": 80,
            "visual_report_markdown": "Özet",
            "summary": "Kararlı",
            "decisions": [],
        }
        issue = {"issue": "Örnek", "decision": "Bakım", "priority": "Orta"}
        for changes in (
            {"overall_health_score": "²"},
            {"decisions": [issue, issue]},
            {"decisions": [{**issue, "priority": "bilinmiyor"}]},
        ):
            with (
                self.subTest(changes=changes),
                patch.object(
                    AIService,
                    "_send_request_to_colab",
                    return_value=json.dumps({**base, **changes}),
                ),
            ):
                self.assertEqual(
                    self.post("generate_self_report", {"client_uuid": device.uuid}).status_code, 503
                )
        self.assertFalse(ClientLog.objects.filter(action="AI_SELF_REPORT").exists())

    def test_broken_profile_status_does_not_expose_internal_errors(self):
        with patch("client.ai_service.read_model_profile", side_effect=ValueError("private")):
            self.assertEqual(
                self.client.get("/client/ai/model_status/").json()["status"], "unavailable"
            )
            response = self.post("chat", {"message": "Bir ölçümü açıkla"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private", response.json()["error"])
