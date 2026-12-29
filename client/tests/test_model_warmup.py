import fcntl
import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

import requests
from django.test import RequestFactory

from client.ai_service import AIService
from client.services import model_profile, model_warmup


class ModelWarmupTest(TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(model_profile, "PROFILE", root / "profile"))
        self.enterContext(patch.object(model_warmup, "STATE", root / "state"))
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "AI_HOST": "http://ollama:11434",
                    "AI_MODEL": "example",
                    "AI_KEEP_ALIVE": "-1",
                    "AI_NUM_CTX": "2048",
                },
            )
        )
        self.stream = self.enterContext(model_warmup.STATE.open("a+"))
        fcntl.flock(self.stream, fcntl.LOCK_EX)
        self.worker = model_warmup.Warmup(self.stream)
        self.models = []
        self.names = ["example:latest", "second:v2"]
        self.session = Mock()
        self.enterContext(patch.object(AIService, "_get_session", return_value=self.session))
        self.session.get.side_effect = self.read
        self.session.post.side_effect = self.load
        self.request = RequestFactory().get("/client/ai/model_status/")

    def read(self, url, **options):
        rows = self.models if url.endswith("/api/ps") else [{"name": n} for n in self.names]
        return Mock(json=lambda: {"models": rows})

    def load(self, url, json, **options):
        self.assertTrue(url.endswith("/api/generate"))
        self.assertNotIn("prompt", json)
        name = model_warmup.model_tag(json["model"])
        self.models = [{"name": name, "context_length": json["options"]["num_ctx"]}]
        return Mock(json=lambda: {"done": True})

    def status(self):
        response = model_warmup.model_status(self.request)
        self.assertEqual(response.status_code, 200)
        return json.loads(response.content)["status"]

    def profile(self, model, keep, ctx=2048):
        model_profile.write_model_profile(
            {
                "model": model,
                "parameters": {"keep_alive": keep, "num_ctx": ctx},
            }
        )

    def test_preload_once_then_check_residency_without_generating(self):
        self.assertEqual(self.status(), "idle")
        self.session.post.assert_not_called()
        self.worker.check()
        self.assertEqual(self.status(), "ready")
        self.worker.check()
        self.session.post.assert_called_once()
        body = self.session.post.call_args.kwargs["json"]
        self.assertEqual(
            body,
            {"model": "example", "keep_alive": -1, "stream": False, "options": {"num_ctx": 2048}},
        )
        self.models = []
        self.worker.check()
        self.assertEqual(self.status(), "idle")
        self.session.post.assert_called_once()
        self.worker.loaded_at -= 65
        self.worker.check()
        self.assertEqual(self.session.post.call_count, 2)

    def test_zero_remote_and_finite_profiles(self):
        self.profile("example", "0")
        self.worker.check()
        with patch.dict(os.environ, {"AI_HOST": "https://other.example"}):
            self.profile("example", "-1")
            self.worker.check()
        self.session.get.assert_not_called()
        self.session.post.assert_not_called()
        self.profile("example", "2m")
        self.worker.check()
        self.models = []
        self.worker.check()
        self.session.post.assert_called_once()
        self.assertEqual(self.status(), "idle")
        self.profile("second:v2", "-1", 1536)
        self.worker.check()
        self.assertEqual(self.session.post.call_args.kwargs["json"]["options"], {"num_ctx": 1536})
        self.assertEqual(self.status(), "ready")

    def test_failures_are_visible_and_recover(self):
        self.session.post.side_effect = requests.ConnectionError()
        with self.assertRaises(requests.ConnectionError):
            self.worker.check()
        self.assertEqual(self.status(), "unavailable")
        self.session.post.side_effect = self.load
        self.worker.check()
        self.assertEqual(self.status(), "ready")
        self.session.get.side_effect = requests.Timeout()
        self.assertEqual(self.status(), "unavailable")

    def test_only_an_active_loader_reports_loading(self):
        self.worker.mark(model_warmup.profile_key(AIService()), "loading")
        self.assertEqual(self.status(), "loading")
        self.session.get.assert_not_called()
        fcntl.flock(self.stream, fcntl.LOCK_UN)
        self.assertEqual(self.status(), "idle")
        self.names.clear()
        self.assertEqual(self.status(), "unavailable")
        self.session.post.assert_not_called()

    def test_different_running_model_is_not_evicted(self):
        self.models = [{"name": "another:latest"}]
        self.worker.check()
        self.session.post.assert_not_called()
        self.assertEqual(self.status(), "idle")

    def test_incomplete_load_is_not_marked_ready(self):
        self.session.post.side_effect = lambda *args, **kwargs: Mock(json=lambda: {"done": True})
        with self.assertRaises(ValueError):
            self.worker.check()
        self.assertEqual(self.status(), "unavailable")

    def test_new_profile_can_replace_the_model_prepared_by_this_worker(self):
        self.worker.check()
        self.profile("second:v2", "-1", 1536)
        self.worker.check()
        self.assertEqual(self.session.post.call_count, 2)
        self.assertEqual(self.models, [{"name": "second:v2", "context_length": 1536}])
        self.assertEqual(self.status(), "ready")
