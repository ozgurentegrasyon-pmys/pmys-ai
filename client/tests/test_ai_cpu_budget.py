import json
import os
from unittest.mock import Mock, patch

import requests
from django.test import SimpleTestCase
from urllib3.exceptions import MaxRetryError, ReadTimeoutError

from client.ai_service import AIService, AIServiceUnavailable
from client.tests.test_integration import GatewayTestCase


class CpuBudgetTests(SimpleTestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"AI_HOST": "http://ai.test"})
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("AI_TIMEOUT_MULTIPLIER", None)
        os.environ.pop("AI_MAX_READ_TIMEOUT", None)
        self.session = Mock()
        self.session.post.return_value.status_code = 200
        self.session.post.return_value.json.return_value = {
            "message": {"content": "model response"}
        }

    def send(self, timeout):
        service = AIService()
        with patch.object(service, "_get_session", return_value=self.session):
            service._send_request_to_colab("test prompt", timeout=timeout)
        return self.session.post.call_args.kwargs["timeout"][1]

    def test_default_preserves_per_operation_timeout(self):
        self.assertEqual(self.send(90), 90)
        self.assertEqual(self.send(120), 120)
        self.assertEqual(self.send(300), 300)

    @patch.dict(
        os.environ, {"AI_TIMEOUT_MULTIPLIER": "3", "AI_MAX_READ_TIMEOUT": "360"}
    )
    def test_cpu_multiplier_applies_to_every_operation_with_upper_limit(self):
        for requested, expected in (
            (60, 180),
            (90, 270),
            (120, 360),
            (240, 360),
            (300, 360),
        ):
            with self.subTest(requested=requested):
                self.assertEqual(self.send(requested), expected)

    def test_administrator_can_choose_lower_limit_but_not_unbounded_timeout(self):
        with patch.dict(
            os.environ, {"AI_TIMEOUT_MULTIPLIER": "3", "AI_MAX_READ_TIMEOUT": "75"}
        ):
            self.assertEqual(self.send(120), 75)
        with patch.dict(
            os.environ, {"AI_TIMEOUT_MULTIPLIER": "20", "AI_MAX_READ_TIMEOUT": "900"}
        ):
            self.assertEqual(self.send(120), 360)

    def test_invalid_multiplier_and_limit_use_finite_positive_defaults(self):
        for value in ("0", "-1", "nan", "inf", "invalid"):
            with (
                self.subTest(value=value),
                patch.dict(
                    os.environ,
                    {"AI_TIMEOUT_MULTIPLIER": value, "AI_MAX_READ_TIMEOUT": value},
                ),
            ):
                self.assertEqual(self.send(120), 120)

    def test_direct_and_adapter_wrapped_read_timeouts_explain_model_deadline(self):
        errors = (
            requests.ReadTimeout("read deadline"),
            requests.ConnectionError(
                MaxRetryError(
                    None,
                    "/api/chat",
                    ReadTimeoutError(None, "/api/chat", "read deadline"),
                )
            ),
        )
        for error in errors:
            with self.subTest(error=type(error).__name__):
                self.session.post.side_effect = error
                with self.assertRaisesMessage(
                    AIServiceUnavailable, "Model süre sınırı içinde yanıt veremedi"
                ):
                    self.send(120)

    def test_connection_failure_keeps_existing_unavailable_message(self):
        self.session.post.side_effect = requests.ConnectionError("connection refused")
        with self.assertRaisesMessage(
            AIServiceUnavailable, "AI servisine şu anda ulaşılamıyor"
        ):
            self.send(120)


class ChatContextTests(SimpleTestCase):
    @patch.object(AIService, "ensure_available")
    @patch.object(AIService, "_get_rag")
    @patch.object(
        AIService,
        "_send_request_to_colab",
        return_value="printf metni standart çıktıya yazar.",
    )
    def test_general_linux_questions_do_not_load_document_embeddings(
        self, send, get_rag, available
    ):
        for message in (
            "Linux printf komutu ne yapar?",
            "Linux dosya yolunu nasıl görüntülerim?",
        ):
            response = AIService().chat_with_admin(message)
            self.assertIn("printf", response["response"])
            get_rag.assert_not_called()
            self.assertIn(message, send.call_args.args[0])
            self.assertEqual(send.call_args.kwargs["timeout"], 90)

    @patch.object(AIService, "ensure_available")
    @patch.object(AIService, "_get_rag")
    @patch.object(
        AIService,
        "_send_request_to_colab",
        return_value="Sistem raporları Yapay Zeka bölümündedir.",
    )
    def test_ui_questions_retain_retrieved_module_guidance(
        self, send, get_rag, available
    ):
        get_rag.return_value.get_context.return_value = (
            "Test guide: Yapay Zeka, sistem raporları."
        )
        message = "PMYS arayüzünde sistem raporları nerede?"
        result = AIService().chat_with_admin(message)
        get_rag.assert_called_once()
        get_rag.return_value.get_context.assert_called_once_with(message.lower(), k=3)
        self.assertIn("Test guide", send.call_args.args[0])
        self.assertIn("Yapay Zeka", result["response"])


class DeadlineApiTests(GatewayTestCase):
    @patch.dict(os.environ, {"AI_HOST": "http://ai.test"})
    @patch.object(AIService, "_get_session")
    def test_policy_timeout_is_503_with_actionable_message(self, get_session):
        get_session.return_value.post.side_effect = requests.ReadTimeout("test timeout")
        response = self.client.post(
            "/client/ai/optimize_policy/",
            json.dumps({"config_content": "Ekran kilidi"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {
                "error": "Model süre sınırı içinde yanıt veremedi. Daha kısa bir istekle yeniden deneyin."
            },
        )
