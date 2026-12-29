from unittest.mock import patch
from uuid import uuid4

from django.utils.timezone import now

from client.models import Client, ClientLog
from client.services.events import process_next_event
from client.services.heartbeat import process_heartbeat
from client.services.package_simulation import build_local_package_analysis
from client.tests.test_integration import GatewayTestCase
from policy.delivery import (
    complete_policy_delivery,
    process_next_policy_delivery,
    queue_user_policies,
)
from policy.models import Policy, PolicyDelivery, PolicyLog, PolicyType
from user.models import User


class DeliveryConsistencyTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="lab",
            pmys_device_id=uuid4(),
            status="Online",
            system_info={"agent_actions": ["apply_policy"]},
        )
        self.user = User.objects.create(username="testuser", email="user@example.invalid")
        self.device.users_logged_in.add(self.user)
        self.policy = Policy.objects.create(
            name="Kilit",
            policy_type=PolicyType.objects.get(name="auto_lock_screen"),
            parameters={"time": 5},
        )
        self.user.policies.add(self.policy)
        queue_user_policies(self.user)
        self.delivery = PolicyDelivery.objects.get()

    def submit(self):
        self.delivery.task_id = uuid4()
        self.delivery.status = "submitted"
        self.delivery.save()
        return {"task_id": str(self.delivery.task_id), "success": True}

    def test_no_identifier_cannot_complete_queued_work(self):
        complete_policy_delivery(self.device, {"success": True})
        self.delivery.refresh_from_db()
        self.assertEqual(self.delivery.status, "queued")
        self.assertFalse(PolicyLog.objects.filter(action="policy_applied").exists())

    def test_invalid_identifier_does_not_poison_the_worker(self):
        complete_policy_delivery(self.device, {"task_id": "invalid", "success": True})
        self.delivery.refresh_from_db()
        self.assertEqual(self.delivery.status, "queued")

    def test_obsolete_or_mismatched_result_cannot_mark_policy_applied(self):
        result = self.submit()
        for key, other in (
            ("policy_event_id", str(uuid4())),
            ("username", "other"),
            ("policy_type", "other"),
            ("policy_id", self.policy.pk + 1),
        ):
            with self.subTest(key=key):
                complete_policy_delivery(self.device, {**result, key: other})
                self.delivery.refresh_from_db()
                self.assertEqual(self.delivery.status, "submitted")
        complete_policy_delivery(
            self.device, {**result, "policy_event_id": str(self.delivery.event_id)}
        )
        self.delivery.refresh_from_db()
        self.assertEqual(self.delivery.status, "applied")

    def test_final_delivery_does_not_change_on_replay(self):
        result = self.submit()
        complete_policy_delivery(self.device, result)
        complete_policy_delivery(self.device, result)
        complete_policy_delivery(self.device, {**result, "success": False})
        self.delivery.refresh_from_db()
        self.assertEqual(self.delivery.status, "applied")
        self.assertEqual(PolicyLog.objects.filter(action="policy_applied").count(), 1)
        self.assertFalse(PolicyLog.objects.filter(action="policy_failed").exists())

    @patch("policy.delivery.publish_agent_command")
    def test_agent_must_support_policy_before_dispatch(self, publish):
        publish.return_value = {"id": str(uuid4())}
        for actions in ([], ["security_audit"], "apply_policy"):
            Client.objects.filter(pk=self.device.pk).update(system_info={"agent_actions": actions})
            PolicyDelivery.objects.update(retry_at=now())
            self.assertTrue(process_next_policy_delivery())
            publish.assert_not_called()
            self.delivery.refresh_from_db()
            self.assertEqual(self.delivery.status, "queued")
            self.assertEqual(self.delivery.attempts, 0)
        Client.objects.filter(pk=self.device.pk).update(
            system_info={"agent_actions": ["apply_policy"]}
        )
        PolicyDelivery.objects.update(retry_at=now())
        self.assertTrue(process_next_policy_delivery())
        publish.assert_called_once()

    def test_cancellation_message_distinguishes_operator_action_from_agent_failure(self):
        result = self.submit()
        reply = self.client.post(
            "/internal/agent/result",
            {
                "action": "apply_policy",
                "device_id": str(self.device.pmys_device_id),
                "task_id": result["task_id"],
                "success": False,
                "result": {},
                "status": "cancelled",
                "error": "Task cancelled",
            },
            content_type="application/json",
        )
        self.assertEqual(reply.status_code, 200)
        self.assertTrue(process_next_event())
        self.delivery.refresh_from_db()
        self.assertEqual(self.delivery.status, "failed")
        self.assertIn("iptal", self.delivery.error)

    def test_permissions_only_heartbeat_is_not_a_measurement(self):
        process_heartbeat(
            {"uuid": self.device.uuid, "stats": {"agent_actions": ["security_audit"]}}
        )
        self.device.refresh_from_db()
        self.assertEqual(self.device.system_info, {"agent_actions": ["security_audit"]})
        self.assertFalse(ClientLog.objects.filter(action="system_stats_raw").exists())

    @patch("client.views.AIService.translate_query_to_orm", return_value=None)
    def test_uppercase_turkish_inventory_shortcuts(self, translate):
        for query in ("TÜM KAYITLAR", "TÜM CİHAZLARI GÖSTER", "TÜM İSTEMCİLERİ GÖSTER"):
            with self.subTest(query=query):
                response = self.client.post(
                    "/client/ai/query_clients/", {"query": query}, content_type="application/json"
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual([row["uuid"] for row in response.json()["results"]], ["lab"])
        translate.assert_not_called()

    def test_removing_the_management_agent_is_critical(self):
        data = build_local_package_analysis("pmys-agent:amd64", "--- DEPENDS ---\npmys-agent")
        self.assertTrue(data["is_dangerous"])
        self.assertGreaterEqual(data["risk_score"], 9)

    def test_update_cannot_duplicate_an_existing_assignment(self):
        from policy.models import PolicyAssignment

        first = PolicyAssignment.objects.create(policy=self.policy, assigned_to=self.user)
        other = User.objects.create(username="other", email="other@example.invalid")
        other.policies.add(self.policy)
        second = PolicyAssignment.objects.create(policy=self.policy, assigned_to=other)
        response = self.client.patch(
            f"/policy/policy_assignments/{second.pk}/",
            {"assigned_to_id": self.user.pk},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        second.refresh_from_db()
        self.assertEqual(second.assigned_to, other)
        self.assertTrue(other.policies.filter(pk=self.policy.pk).exists())
        self.assertEqual(PolicyAssignment.objects.get(assigned_to=self.user), first)
