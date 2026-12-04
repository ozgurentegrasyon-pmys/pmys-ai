import json
from unittest.mock import patch

import httpx

from client.ai_service import AIService
from client.chat_stream import chat_events, response_lines
from client.tests.test_chat_stream import Frames
from client.tests.test_integration import GatewayTestCase


class BrowserChatTests(GatewayTestCase):
    def ask(self, message="Merhaba"):
        return self.client.post(
            "/client/ai/chat/",
            {"message": message},
            content_type="application/json",
            HTTP_ACCEPT="application/x-ndjson",
        )

    def events(self, frames):
        transport = httpx.MockTransport(
            lambda request: httpx.Response(200, stream=frames)
        )
        return chat_events(
            "http://fixture/api/chat",
            {},
            {},
            first=2,
            idle=1,
            total=3,
            connect=1,
            transport=transport,
        )

    def test_stream_sends_visible_tokens_before_generation_finishes(self):
        frames = Frames(
            [
                (0, {"message": {"thinking": "private", "content": "<Th"}}),
                (0, {"message": {"content": 'InK mode="session">gizli</t'}}),
                (0, {"message": {"content": "hink>Merhaba"}}),
                (0, {"message": {"content": " dünya."}}),
                (0, {"done": True}),
            ]
        )
        with (
            patch.object(AIService, "ensure_available"),
            patch(
                "client.ai_service.chat_events", return_value=self.events(frames)
            ) as call,
        ):
            response = self.ask()
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Content-Type"], "application/x-ndjson")
            output = iter(response.streaming_content)
            self.assertEqual(next(output), b"\n")
            self.assertEqual(
                json.loads(next(output)), {"type": "text", "text": "Merhaba"}
            )
            self.assertFalse(frames.closed)
            self.assertEqual(
                [json.loads(line) for line in output],
                [
                    {"type": "text", "text": " dünya."},
                    {"type": "done", "partial": False, "reason": "complete"},
                ],
            )
            self.assertTrue(frames.closed)
            self.assertEqual(call.call_count, 1)

    def test_partial_and_empty_streams_have_terminal_events_without_private_text(self):
        for items, expected in [
            (
                [
                    {"message": {"content": "Görünen <think>sır"}},
                    {"error": "private host"},
                ],
                {"type": "done", "partial": True, "reason": "upstream_error"},
            ),
            (
                [{"message": {"content": "<think>sır"}}, {"done": True}],
                {"type": "error", "error": "Model kullanılabilir bir yanıt üretmedi."},
            ),
        ]:
            frames = Frames([(0, row) for row in items])
            lines = list(response_lines(self.events(frames), RuntimeError))
            self.assertEqual(json.loads(lines[-1]), expected)
            self.assertNotIn("sır", b"".join(lines).decode())
            self.assertNotIn(b"private host", b"".join(lines))
            self.assertTrue(frames.closed)

    def test_client_disconnect_closes_upstream_and_does_not_read_second_text(self):
        frames = Frames(
            [
                (0, {"message": {"content": "İlk"}}),
                (4, {"message": {"content": "İkinci"}}),
            ]
        )
        response = response_lines(self.events(frames), RuntimeError)
        self.assertEqual(next(response), b"\n")
        self.assertEqual(json.loads(next(response))["text"], "İlk")
        response.close()
        self.assertTrue(frames.closed)

    def test_negotiated_errors_stay_json(self):
        response = self.ask("")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response["Content-Type"], "application/json")
        self.assertEqual(response.json()["error"], "Mesaj gerekli")
