import asyncio
import json
from unittest.mock import patch

import httpx
from django.test import SimpleTestCase

from client.ai_service import AIService, AIServiceUnavailable
from client.chat_stream import ChatOutput, read_chat
from client.tests.test_integration import GatewayTestCase


class Frames(httpx.AsyncByteStream):
    def __init__(self, frames):
        self.frames = frames
        self.closed = False

    async def __aiter__(self):
        for delay, item in self.frames:
            await asyncio.sleep(delay)
            yield (json.dumps(item) + "\n").encode()

    async def aclose(self):
        self.closed = True


class OllamaStreamTests(SimpleTestCase):
    async def consume(self, frames, *, delay_headers=0, first=0.4, idle=0.4, total=1.0):
        stream = Frames(frames)

        async def handler(request):
            self.assertTrue(json.loads(request.content)["stream"])
            await asyncio.sleep(delay_headers)
            return httpx.Response(200, stream=stream)

        transport = httpx.MockTransport(handler)
        output = await read_chat(
            "http://fixture/api/chat",
            {"model": "fixture"},
            {},
            connect=1,
            first=first,
            idle=idle,
            total=total,
            transport=transport,
        )
        return output, stream.closed

    async def test_slow_complete_response_keeps_all_content_and_closes_connection(self):
        output, closed = await self.consume(
            [
                (0.01, {"message": {"content": "İlk "}}),
                (0.03, {"message": {"content": "ölçüm."}}),
                (0, {"done": True, "done_reason": "stop"}),
            ]
        )
        self.assertEqual(output, ChatOutput("İlk ölçüm.", "complete"))
        self.assertTrue(closed)

    async def test_stalled_generation_preserves_received_text(self):
        output, closed = await self.consume(
            [
                (0, {"message": {"content": "Ölçüm yüksek."}}),
                (0.25, {"done": True}),
            ],
            idle=0.03,
        )
        self.assertEqual(output, ChatOutput("Ölçüm yüksek.", "idle"))
        self.assertTrue(closed)

    async def test_wall_deadline_applies_while_tokens_continue(self):
        frames = [(0.01, {"message": {"content": "ölçüm "}})] * 40
        output, closed = await self.consume(frames, idle=1, total=0.08)
        self.assertEqual(output.reason, "deadline")
        self.assertIn("ölçüm", output.text)
        self.assertTrue(closed)

    async def test_first_token_deadline_includes_headers_and_empty_progress(self):
        output, _ = await self.consume([], delay_headers=0.2, first=0.03)
        self.assertEqual(output, ChatOutput("", "startup"))
        frames = [(0.01, {"message": {"thinking": "örnek"}})] * 20
        output, closed = await self.consume(frames, first=0.04)
        self.assertEqual(output, ChatOutput("", "startup"))
        self.assertTrue(closed)

    async def test_token_limit_and_unexpected_end_are_explicit(self):
        base = [(0, {"message": {"content": "Gözlem."}})]
        for extra, reason in (
            ([], "early_end"),
            ([(0, {"done": True, "done_reason": "length"})], "length"),
        ):
            output, closed = await self.consume(base + extra)
            self.assertEqual(output, ChatOutput("Gözlem.", reason))
            self.assertTrue(closed)

    @patch.object(AIService, "ensure_available")
    @patch.object(AIService, "_send_request_to_colab")
    def test_presentations_separate_partial_model_text_from_device_only_feedback(
        self, send, available
    ):
        service = AIService()
        send.return_value = ChatOutput("Ölçüm yüksek.", "idle")
        result = service.chat_with_admin("Sentetik örnek", {"cpu_usage": 73})
        self.assertTrue(result["partial"])
        self.assertIn("Kısmi model yanıtı", result["response"])
        self.assertIn("Ölçüm yüksek.", result["response"])
        send.return_value = ChatOutput("", "startup")
        with self.assertRaisesMessage(AIServiceUnavailable, "model yorumu değildir"):
            service.chat_with_admin("Sentetik örnek", {"cpu_usage": 73})
        with self.assertRaisesMessage(AIServiceUnavailable, "CPU %73"):
            service.chat_with_admin("Sentetik örnek", {"cpu_usage": 73})


class ChatStreamApiTests(GatewayTestCase):
    @patch.object(AIService, "ensure_available")
    @patch.object(AIService, "_send_request_to_colab")
    def test_panel_distinguishes_partial_model_answer_from_unavailable_model(
        self, send, available
    ):
        from client.models import Client

        device = Client.objects.create(
            uuid="fixture-chat", hostname="örnek", system_info={"cpu_usage": 73}
        )
        payload = {"message": "Durum nedir?", "client_uuid": device.uuid}
        send.return_value = ChatOutput("İşlemci etkin.", "idle")
        result = self.client.post(
            "/client/ai/chat/", payload, content_type="application/json"
        )
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["partial"], True)
        self.assertIn("İşlemci etkin.", result.json()["response"])
        send.return_value = ChatOutput("", "startup")
        result = self.client.post(
            "/client/ai/chat/", payload, content_type="application/json"
        )
        self.assertEqual(result.status_code, 503)
        self.assertIn("CPU %73", result.json()["error"])
        self.assertIn("model yorumu değildir", result.json()["error"])

    @patch("client.ai_service.read_chat")
    def test_cpu_chat_uses_its_configured_budget_and_keeps_original_payload(
        self, stream
    ):
        service = AIService()
        service.timeout_multiplier = 3
        service.max_read_timeout = 360
        with patch.object(service, "ensure_configured"):
            service._send_request_to_colab(
                "Tam soru", timeout=120, system_message="Rehber"
            )
        self.assertEqual(stream.await_args.kwargs["total"], 360)
        self.assertEqual(stream.await_args.kwargs["first"], 360)
        self.assertEqual(stream.await_args.kwargs["idle"], 360)
        self.assertEqual(
            stream.await_args.args[1]["messages"][-1]["content"], "Tam soru"
        )

    @patch("client.ai_service.read_chat")
    def test_cpu_chat_respects_a_shorter_administrator_timeout(self, stream):
        service = AIService()
        service.timeout_multiplier = 3
        service.max_read_timeout = 42
        with patch.object(service, "ensure_configured"):
            service._send_request_to_colab("Soru", timeout=120, system_message="Rehber")
        limits = stream.await_args.kwargs
        self.assertEqual((limits["first"], limits["idle"], limits["total"]), (42, 42, 42))

    @patch.object(AIService, "ensure_available")
    @patch.object(AIService, "_send_request_to_colab", return_value="Tamam.")
    def test_chat_keeps_hypothetical_values_separate_from_reported_metrics(self, send, available):
        question = "Bir cihazda disk yüzde 95 olsaydı, bu ne gösterirdi?"
        AIService().chat_with_admin(question, {"disk_usage": 37, "uptime_hours": 12})
        prompt = send.call_args.args[0]
        self.assertIn(question, prompt)
        measurement = prompt.splitlines()[0]
        self.assertIn("disk %37", measurement)
        self.assertIn("12 saat", measurement)
        self.assertNotIn("95", measurement)
