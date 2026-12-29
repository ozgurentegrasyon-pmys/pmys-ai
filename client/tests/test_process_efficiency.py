from types import SimpleNamespace
from unittest.mock import patch

import numpy as np
import pandas as pd
from django.test import SimpleTestCase, TestCase
from sklearn.ensemble import IsolationForest

from client import adaptive_process as process, ml_utils
from client.models import Client, ClientLog


class ProcessTrainingTests(SimpleTestCase):
    def test_single_score_pass_matches_original_forest(self):
        rows = [
            {
                "cpu_percent": i % 9,
                "memory_percent": i / 100,
                "num_threads": i % 5,
                "status": "running" if i % 5 else "sleeping",
            }
            for i in range(110)
        ]
        bundle = ml_utils.train_personal_process_model(rows, contamination=0.03)
        features = pd.DataFrame([ml_utils.build_process_features(row) for row in rows])[
            bundle["features"]
        ]
        samples = bundle["scaler"].transform(features)
        original = IsolationForest(n_estimators=200, contamination=0.03, random_state=42, n_jobs=1)
        original.fit(samples)
        scores = original.decision_function(samples)
        self.assertEqual(original.offset_, bundle["model"].offset_)
        np.testing.assert_array_equal(bundle["model"].decision_function(samples), scores)
        for key, quantile in (("score_q01", 0.01), ("score_q05", 0.05), ("score_median", 0.5)):
            self.assertEqual(bundle[key], round(float(np.quantile(scores, quantile)), 6))
        with patch.object(bundle["model"], "predict", side_effect=AssertionError):
            for i in (0, 19, 109):
                result = ml_utils.detect_personal_process_anomaly(bundle, rows[i])
                self.assertEqual(
                    result["prediction_value"], original.predict(samples[i : i + 1])[0]
                )
                self.assertEqual(result["is_anomaly"], scores[i] < bundle["score_q01"])


class ProcessLearningTests(TestCase):
    def setUp(self):
        self.enterContext(patch.dict(process._learning_cache, clear=True))
        self.enterContext(patch.dict(process._model_cache, clear=True))
        self.enterContext(patch.dict(process._cleanup_cache, clear=True))

    def test_waiting_samples_expire_and_stay_separate_by_device(self):
        a = Client.objects.create(uuid="test-a")
        b = Client.objects.create(uuid="test-b")
        with patch.object(process, "monotonic", return_value=5) as clock:
            with self.assertNumQueries(2):
                first = process.get_client_process_model_states(a, ["browser", "browser"])
            first["browser"]["reason"] = "changed"
            with self.assertNumQueries(0):
                again = process.get_client_process_model_states(a, ["browser"])
            self.assertEqual(again["browser"]["reason"], "no_history")
            ClientLog.objects.create(
                client=b,
                action="process_snapshot_raw",
                details={
                    "processes": [
                        {"name": "browser"},
                        {"name": "browser", "is_zombie": True},
                        None,
                    ],
                },
            )
            second = process.get_client_process_model_states(b, ["browser"])["browser"]
            self.assertEqual(second["process_sample_count"], 1)
            self.assertEqual(second["observation_count"], 2)
            ClientLog.objects.create(
                client=a,
                action="process_snapshot_raw",
                details={"processes": [{"name": "browser"}]},
            )
            clock.return_value += process.LEARNING_CACHE_SECONDS
            with self.assertNumQueries(1):
                after = process.get_client_process_model_states(a, ["browser"])
            self.assertEqual(after["browser"]["process_sample_count"], 1)

    @patch.object(process, "LEARNING_CACHE_LIMIT", 2)
    @patch.object(process, "_cleanup_history_if_needed")
    @patch.object(process, "_train_process_states")
    def test_short_cache_is_bounded_and_excludes_failed_training(self, train, cleanup):
        device = SimpleNamespace(uuid="example")
        train.side_effect = lambda _, names: {
            name: {
                "ready": False,
                "reason": "training_failed" if name == "error" else "not_enough_days",
            }
            for name in names
        }
        process.get_client_process_model_states(device, ["one", "two", "three", "error"])
        self.assertEqual(len(process._learning_cache), 2)
        process.get_client_process_model_states(device, ["one", "two", "three", "error"])
        self.assertEqual(train.call_args.args[1], ["one", "error"])
