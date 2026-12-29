import json
from unittest.mock import patch

from client.ai_service import AIService
from client.tests.test_integration import GatewayTestCase


class SecurityAnalysisTests(GatewayTestCase):
    def post(self, values, action="analyze_security"):
        return self.client.post(f"/client/ai/{action}/", values, content_type="application/json")

    @patch.object(AIService, "_send_request_to_colab")
    def test_invalid_request_does_not_call_the_model(self, model):
        for payload in (
            [],
            {},
            {"content": " "},
            {"content": {"key": 1}},
            {"content": "test", "type": "unknown"},
            {"content": "test", "type": []},
        ):
            with self.subTest(payload=payload):
                self.assertEqual(self.post(payload).status_code, 400)
        model.assert_not_called()

    @patch.object(AIService, "_send_request_to_colab")
    def test_policy_remains_the_default_analysis(self, model):
        expected = {"guvenlik_skoru": 8, "zayifliklar": [], "oneriler": []}
        model.return_value = json.dumps(expected)
        for data in ({"content": "Test"}, {"type": "policy", "content": "Test"}):
            self.assertEqual(self.post(data).json(), expected)

    @patch.object(AIService, "_send_request_to_colab")
    def test_unsupported_analysis_is_rejected(self, model):
        self.assertEqual(self.post({"type": "password", "content": "Test"}).status_code, 400)
        model.assert_not_called()
