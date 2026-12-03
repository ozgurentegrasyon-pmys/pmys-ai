from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from client.ai_service import AIService
from client.services import model_profile


class ModelProfileTest(TestCase):
    def test_shared_profile_controls_each_new_request(self):
        with (
            TemporaryDirectory() as directory,
            patch.object(model_profile, "PROFILE", Path(directory) / "model.json"),
        ):
            parameters = {
                "num_ctx": 1536,
                "num_predict": 57,
                "temperature": 0,
                "top_p": 0.67,
                "top_k": 7,
                "repeat_penalty": 1.8,
                "keep_alive": "8m",
            }
            model_profile.write_model_profile(
                {"model": "lab:trial", "parameters": parameters}
            )
            ai = AIService()
            client = Mock()
            client.post.return_value.status_code = 200
            client.post.return_value.json.return_value = {"message": {"content": "4"}}
            with patch.object(ai, "_get_session", return_value=client):
                self.assertEqual(ai._send_request_to_colab("2+2", num_predict=100), "4")
            body = client.post.call_args.kwargs["json"]
            self.assertEqual(body["model"], "lab:trial")
            self.assertEqual(body["keep_alive"], parameters["keep_alive"])
            self.assertEqual(
                body["options"],
                {k: v for k, v in parameters.items() if k != "keep_alive"},
            )
            model_profile.write_model_profile(None)
            with patch.dict("os.environ", {"AI_MODEL": "existing:compatible"}):
                self.assertEqual(AIService().model, "existing:compatible")
