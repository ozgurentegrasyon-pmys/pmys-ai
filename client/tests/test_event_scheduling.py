from unittest.mock import patch
from uuid import uuid4

from django.apps import apps
from django.utils.timezone import now

from client.models import AgentEvent, Client
from client.services.events import MODEL_EVENTS, process_next_event
from client.tests.test_integration import GatewayTestCase


class EventSchedulingTests(GatewayTestCase):
    def test_telemetry_can_pass_a_waiting_analysis(self):
        device = Client.objects.create(uuid="event-test", hostname="test")

        def create(action):
            return AgentEvent.objects.create(
                client=device, payload={"action": action}, event_id=uuid4(), retry_at=now()
            )

        analysis = create("package_simulation_result")
        telemetry = create("hardware_utilization_check")
        with patch.object(apps.get_app_config("client"), "process_telemetry") as process:
            self.assertTrue(process_next_event(model_only=False))
            process.assert_called_once_with(telemetry.payload)
            self.assertFalse(process_next_event(model_only=False))
            self.assertTrue(process_next_event(model_only=True))
            process.assert_called_with(analysis.payload)
            self.assertFalse(process_next_event())
        self.assertEqual(AgentEvent.objects.filter(processed_at__isnull=False).count(), 2)

    def test_background_events_do_not_block_or_consume_regular_events(self):
        device = Client.objects.create(uuid="event-test", hostname="test")
        for action in MODEL_EVENTS:
            AgentEvent.objects.create(client=device, payload={"action": action}, event_id=uuid4())
        self.assertFalse(process_next_event(model_only=False))
        self.assertEqual(
            AgentEvent.objects.filter(processed_at=None, attempts=0).count(), len(MODEL_EVENTS)
        )

    def test_process_training_is_independent_of_task_results_and_model_requests(self):
        device = Client.objects.create(uuid="process-queue", hostname="test")
        for action in ("process_telemetry", "package_simulation_result", "policy_result"):
            AgentEvent.objects.create(client=device, payload={"action": action}, event_id=uuid4())
        with patch.object(apps.get_app_config("client"), "process_telemetry") as process:
            self.assertTrue(process_next_event(model_only=False, process_only=False))
            process.assert_called_once_with({"action": "policy_result"})
            self.assertFalse(process_next_event(model_only=False, process_only=False))
            self.assertTrue(process_next_event(process_only=True))
            process.assert_called_with({"action": "process_telemetry"})
            self.assertTrue(process_next_event(model_only=True))
            process.assert_called_with({"action": "package_simulation_result"})
            self.assertFalse(process_next_event())
