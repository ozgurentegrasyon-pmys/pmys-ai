import uuid
from unittest.mock import Mock, patch

import requests
from django.utils.timezone import now

from client.models import Client
from client.services.events import process_next_event
from client.tests.test_integration import GatewayTestCase
from policy.delivery import process_next_policy_delivery
from policy.models import (
    Policy,
    PolicyAssignment,
    PolicyDelivery,
    PolicyLog,
    PolicyType,
)
from user.models import User


class PolicyDeliveryTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.owner = User.objects.create(username="alice", email="alice@example.test")
        self.other = User.objects.create(username="bob", email="bob@example.test")
        self.device_id = uuid.uuid4()
        self.device = Client.objects.create(uuid=str(self.device_id), pmys_device_id=self.device_id)
        self.device.users_logged_in.add(self.owner)
        self.other_device = Client.objects.create(
            uuid=str(uuid.uuid4()), pmys_device_id=uuid.uuid4()
        )
        self.other_device.users_logged_in.add(self.other)
        self.policy = Policy.objects.create(
            name="Screen lock",
            policy_type=PolicyType.objects.get(name="auto_lock_screen"),
            parameters={"time": 5},
        )

    def assign(self):
        return self.client.post(
            "/policy/policy_assignments/",
            {"policy_id": self.policy.pk, "assigned_to_id": self.owner.pk},
            content_type="application/json",
        )

    def update_user(self, policies):
        return self.client.patch(
            f"/user/users/{self.owner.pk}/",
            {"policies": policies},
            content_type="application/json",
        )

    def test_assignment_is_persistent_idempotent_and_recipient_scoped(self):
        self.assertEqual(self.assign().status_code, 201)
        identifier = PolicyDelivery.objects.get().event_id
        self.assertEqual(self.assign().status_code, 201)
        self.assertEqual(PolicyAssignment.objects.count(), 1)
        delivery = PolicyDelivery.objects.get()
        self.assertEqual(delivery.event_id, identifier)
        self.assertEqual(delivery.client, self.device)
        self.assertEqual(delivery.payload["username"], "alice")
        self.assertEqual(delivery.status, "queued")

    @patch("client.services.messaging.requests.post")
    def test_dispatch_retry_uses_same_key_and_central_device(self, post):
        self.assign()
        task_id = str(uuid.uuid4())
        response = Mock()
        response.json.return_value = {"id": task_id, "status": "queued"}
        post.side_effect = [requests.Timeout("temporary outage"), response]
        self.assertTrue(process_next_policy_delivery())
        delivery = PolicyDelivery.objects.get()
        self.assertEqual(delivery.status, "queued")
        self.assertEqual(delivery.attempts, 1)
        delivery.retry_at = now()
        delivery.save()
        self.assertTrue(process_next_policy_delivery())
        delivery.refresh_from_db()
        self.assertEqual(str(delivery.task_id), task_id)
        self.assertEqual(delivery.status, "submitted")
        first, second = [call.kwargs for call in post.call_args_list]
        self.assertEqual(first["headers"]["Idempotency-Key"], second["headers"]["Idempotency-Key"])
        self.assertEqual(second["json"]["device_id"], str(self.device_id))
        self.assertEqual(second["json"]["module"], "ai")
        self.assertEqual(second["json"]["action"], "apply_policy")
        self.assertEqual(second["json"]["payload"]["parameters"], {"time": 5})

    def test_policy_change_requeues_with_new_id_including_reverting_value(self):
        self.assign()
        identifiers = [PolicyDelivery.objects.get().event_id]
        for minutes in (10, 5):
            response = self.client.patch(
                f"/policy/policies/{self.policy.pk}/",
                {"parameters": {"time": minutes}},
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)
            delivery = PolicyDelivery.objects.get()
            identifiers.append(delivery.event_id)
            self.assertEqual(delivery.payload["parameters"], {"time": minutes})
        self.assertEqual(len(set(identifiers)), 3)

    def test_user_update_synchronizes_assignments_and_cancels_removed_pending_work(
        self,
    ):
        self.assertEqual(self.update_user([self.policy.pk]).status_code, 200)
        self.assertEqual(PolicyDelivery.objects.count(), 1)
        self.assertEqual(PolicyAssignment.objects.count(), 1)
        self.assertEqual(self.update_user([]).status_code, 200)
        self.assertEqual(PolicyDelivery.objects.count(), 0)
        self.assertEqual(PolicyAssignment.objects.count(), 0)

    def test_login_heartbeat_delivers_previously_assigned_policy_to_correct_device(
        self,
    ):
        self.device.users_logged_in.clear()
        self.assign()
        self.assertFalse(PolicyDelivery.objects.exists())
        payload = {
            "device_id": str(self.device_id),
            "inventory": {"users": ["alice", "new-user"]},
            "telemetry": {},
        }
        for _ in range(2):
            response = self.client.post(
                "/internal/agent/heartbeat", payload, content_type="application/json"
            )
            self.assertEqual(response.status_code, 200)
        self.assertEqual(PolicyDelivery.objects.count(), 1)
        self.assertEqual(
            set(self.device.users_logged_in.values_list("username", flat=True)),
            {"alice", "new-user"},
        )

    @patch("policy.delivery.publish_agent_command")
    def test_logged_out_recipient_is_not_dispatched(self, publish):
        self.assign()
        self.device.users_logged_in.clear()
        process_next_policy_delivery()
        publish.assert_not_called()
        self.assertEqual(PolicyDelivery.objects.get().status, "queued")

    def test_result_failure_is_visible_and_replayed_only_once(self):
        self.assign()
        delivery = PolicyDelivery.objects.get()
        delivery.task_id = uuid.uuid4()
        delivery.status = "submitted"
        delivery.save()
        payload = {
            "device_id": str(self.device_id),
            "task_id": str(delivery.task_id),
            "action": "apply_policy",
            "success": True,
            "result": {"success": False, "message": "Session unavailable"},
        }
        for _ in range(2):
            response = self.client.post(
                "/internal/agent/result", payload, content_type="application/json"
            )
            self.assertEqual(response.status_code, 200)
        self.assertTrue(process_next_event())
        self.assertFalse(process_next_event())
        delivery.refresh_from_db()
        self.assertEqual(delivery.status, "failed")
        self.assertEqual(delivery.error, "Session unavailable")
        log = PolicyLog.objects.get(action="policy_failed")
        self.assertEqual(log.action, "policy_failed")
        self.assertEqual(log.details["username"], "alice")

    def test_invalid_policy_parameters_do_not_change_saved_policy(self):
        response = self.client.patch(
            f"/policy/policies/{self.policy.pk}/",
            {"parameters": {"time": 0}},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.policy.refresh_from_db()
        self.assertEqual(self.policy.parameters, {"time": 5})
