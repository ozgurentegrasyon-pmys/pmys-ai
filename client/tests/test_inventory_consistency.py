from datetime import timedelta
from unittest.mock import patch
from uuid import uuid4

from django.utils.timezone import now
from rest_framework.exceptions import ValidationError

from client.models import Client, PackageSimulationReport
from client.tests.test_integration import GatewayTestCase
from policy.delivery import validate_policy
from policy.models import Policy, PolicyType
from user.models import User


class InventoryConsistencyTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(
            uuid="deneme",
            hostname="Deneme",
            pmys_device_id=uuid4(),
            status="Online",
            is_active=True,
            system_info={"cpu_usage": 87},
        )

    def search(self, **filters):
        with patch(
            "client.views.AIService.translate_query_to_orm", return_value={"filters": filters}
        ):
            return self.client.post(
                "/client/ai/query_clients/", {"query": "Deneme"}, content_type="application/json"
            )

    def test_numeric_query_requires_a_real_sample(self):
        for i, value in enumerate([None, True, False, "yok", "91", -1, 120, [], {}]):
            Client.objects.create(
                uuid=f"row-{i}", status="Online", system_info={"cpu_usage": value}
            )
        result = self.search(system_info__cpu_usage__gt=80)
        self.assertEqual([item["uuid"] for item in result.json()["results"]], ["deneme"])
        self.assertEqual(self.search(system_info__cpu_usage__lt=50).json()["results"], [])
        self.assertEqual(self.search(system_info__cpu_usage__gt=130).status_code, 400)
        self.assertEqual(self.search(status="online", status__iexact="offline").status_code, 400)

    def test_unavailable_device_has_no_current_sessions_or_active_status(self):
        owner = User.objects.create(username="kullanici", email="kullanici@example.test")
        self.device.users_logged_in.add(owner)
        Client.objects.filter(pk=self.device.pk).update(last_seen=now() - timedelta(hours=2))
        row = self.client.get("/client/clients/deneme/").json()
        self.assertEqual(row["status"], "Offline")
        self.assertFalse(row["is_active"])
        self.assertEqual(row["users_logged_in"], [])
        self.assertEqual(self.search(status="Online").json()["results"], [])
        self.assertEqual(self.search(status="Offline").json()["results"][0]["uuid"], "deneme")
        self.assertTrue(self.device.users_logged_in.filter(pk=owner.pk).exists())

    @patch("client.services.messaging.send_package_check")
    def test_unavailable_or_unregistered_device_never_creates_a_job(self, send):
        for changes in [
            {"status": "Offline"},
            {"is_active": False},
            {"last_seen": now() - timedelta(hours=2)},
            {"pmys_device_id": None},
        ]:
            with self.subTest(changes=changes):
                Client.objects.filter(pk=self.device.pk).update(
                    **{
                        "status": "Online",
                        "is_active": True,
                        "last_seen": now(),
                        "pmys_device_id": self.device.pmys_device_id,
                        **changes,
                    }
                )
                response = self.client.post(
                    "/client/ai/simulate_package/",
                    {"client_uuid": "deneme", "package_name": "tree"},
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, 409)
        send.assert_not_called()
        self.assertFalse(PackageSimulationReport.objects.exists())

    def test_session_policy_time_limits_do_not_truncate_numbers(self):
        for kind, field in (
            ("auto_lock_screen", "time"),
            ("password_expiration_interval", "max_days"),
            ("password_expiration_interval", "warning_before"),
        ):
            policy_type = PolicyType.objects.get(name=kind)
            for value in (True, 8.5, "1_2"):
                with self.subTest(kind=kind, value=value), self.assertRaises(ValidationError):
                    validate_policy(Policy(policy_type=policy_type, parameters={field: value}))
            validate_policy(Policy(policy_type=policy_type, parameters={field: "12"}))

    @patch("policy.delivery.publish_agent_command")
    def test_expired_session_waits_for_new_heartbeat_before_delivery(self, publish):
        from policy.delivery import process_next_policy_delivery, queue_user_policies
        from policy.models import PolicyDelivery

        owner = User.objects.create(username="personel", email="personel@example.test")
        self.device.users_logged_in.add(owner)
        rule = Policy.objects.create(
            name="Kilit",
            policy_type=PolicyType.objects.get(name="auto_lock_screen"),
            parameters={"time": 10},
        )
        owner.policies.add(rule)
        Client.objects.filter(pk=self.device.pk).update(last_seen=now() - timedelta(hours=2))
        queue_user_policies(owner)
        self.assertTrue(process_next_policy_delivery())
        publish.assert_not_called()
        self.assertEqual(PolicyDelivery.objects.get().status, "queued")
        publish.return_value = {"id": str(uuid4())}
        Client.objects.filter(pk=self.device.pk).update(last_seen=now())
        PolicyDelivery.objects.update(retry_at=now())
        self.assertTrue(process_next_policy_delivery())
        publish.assert_called_once()
        self.assertEqual(PolicyDelivery.objects.get().status, "submitted")

    def test_expiration_only_updates_stale_clients_in_one_query(self):
        from client.services.heartbeat import expire_inactive_clients

        last = now() - timedelta(hours=1)
        old = Client.objects.create(uuid="eski", status="Online", last_seen=last)
        with self.assertNumQueries(1):
            self.assertEqual(expire_inactive_clients(), 1)
        old.refresh_from_db()
        self.device.refresh_from_db()
        self.assertEqual((old.status, old.is_active, old.last_seen), ("Offline", False, last))
        self.assertEqual((self.device.status, self.device.is_active), ("Online", True))
        self.assertEqual(expire_inactive_clients(), 0)
