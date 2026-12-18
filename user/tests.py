from client.tests.test_integration import GatewayTestCase
from policy.models import Policy, PolicyAssignment, PolicyDelivery, PolicyType
from user.models import User


class SessionRuleTests(GatewayTestCase):
    target_url = "/user/users/session-target/"
    rules_url = "/user/users/session-rules/"

    def post(self, url, data):
        return self.client.post(url, data, content_type="application/json")

    def setUp(self):
        super().setUp()
        self.alice = User.objects.create(username="alice", email="alice@example.test")
        self.bob = User.objects.create(username="bob.test", email="bob@example.test")
        self.lock = Policy.objects.create(
            name="Oturum kilidi",
            policy_type=PolicyType.objects.get(name="auto_lock_screen"),
            parameters={"time": 15},
        )
        self.expiry = Policy.objects.create(
            name="Parola süresi",
            policy_type=PolicyType.objects.get(name="password_expiration_interval"),
            parameters={"max_days": 90, "warning_before": 7},
        )

    def test_target_creation_is_explicit_idempotent_and_does_not_assign(self):
        self.assertEqual(
            self.client.post(
                self.target_url, {}, HTTP_X_PMYS_INTERNAL="wrong"
            ).status_code,
            403,
        )
        self.assertEqual(
            self.post(self.target_url, {"username": "bad name"}).status_code, 400
        )
        self.assertEqual(
            self.post(
                self.target_url, {"username": "new.target", "policies": [self.lock.pk]}
            ).status_code,
            400,
        )
        response = self.post(self.target_url, {"username": "new.target"})
        self.assertEqual(response.status_code, 201)
        target = User.objects.get(username="new.target")
        self.assertEqual(
            response.json(),
            {
                "id": target.pk,
                "username": "new.target",
                "is_active": True,
                "created": True,
            },
        )
        self.assertEqual(target.email, User.session_email("new.target"))
        self.assertFalse(target.policies.exists())
        self.assertFalse(target.groups.exists())
        response = self.post(self.target_url, {"username": "new.target"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["id"], target.pk)
        self.assertFalse(response.json()["created"])
        self.alice.is_active = False
        self.alice.save()
        response = self.post(self.target_url, {"username": "alice"})
        self.assertEqual(
            response.json(),
            {
                "id": self.alice.pk,
                "username": "alice",
                "is_active": False,
                "created": False,
            },
        )
        self.alice.refresh_from_db()
        self.assertEqual(self.alice.email, "alice@example.test")
        self.assertFalse(PolicyAssignment.objects.exists())
        self.assertFalse(PolicyDelivery.objects.exists())

    def test_old_email_collision_never_relabels_a_different_user(self):
        self.bob.email = User.session_email("another")
        self.bob.save()
        response = self.post(self.target_url, {"username": "another"})
        self.assertEqual(response.status_code, 409)
        self.assertIn("detail", response.json())
        self.assertFalse(User.objects.filter(username="another").exists())
        self.bob.refresh_from_db()
        self.assertEqual(self.bob.username, "bob.test")

    def test_preserve_mixed_rules(self):
        self.post(self.rules_url, {"user_ids": [self.alice.pk], "policy_ids": [self.expiry.pk]})
        payload = {
            "user_ids": [self.alice.pk, self.bob.pk],
            "policy_ids": [self.lock.pk],
            "preserve_policy_ids": [self.expiry.pk],
        }
        self.assertEqual(self.post(self.rules_url, payload).json(), {"updated": 2})
        self.assertEqual(set(self.alice.policies.all()), {self.lock, self.expiry})
        self.assertEqual(set(self.bob.policies.all()), {self.lock})
        self.assertEqual(self.post(self.rules_url, payload).json(), {"updated": 0})
        payload["preserve_policy_ids"] = [self.lock.pk]
        self.assertEqual(self.post(self.rules_url, payload).status_code, 400)

    def test_replacing_rules_on_multiple_users_is_atomic_and_repeatable(self):
        group = [self.alice.pk, self.bob.pk]
        body = {"user_ids": group, "policy_ids": [self.lock.pk]}
        self.assertEqual(self.post(self.rules_url, body).json(), {"updated": 2})
        self.assertEqual(self.post(self.rules_url, body).json(), {"updated": 0})
        response = self.post(self.rules_url, {**body, "policy_ids": [self.expiry.pk]})
        self.assertEqual(response.status_code, 400)
        self.assertIn("bob.test", response.json()["detail"])
        self.assertEqual(
            set(PolicyAssignment.objects.values_list("policy_id", flat=True)),
            {self.lock.pk},
        )
        self.assertEqual(
            self.post(self.rules_url, {**body, "user_ids": [99999]}).status_code, 400
        )
        self.assertEqual(
            self.post(self.rules_url, {**body, "policy_ids": [99999]}).status_code, 400
        )
        self.assertEqual(
            self.post(
                self.rules_url,
                {
                    "user_ids": [self.alice.pk],
                    "policy_ids": [self.lock.pk, self.expiry.pk],
                },
            ).json(),
            {"updated": 1},
        )
        self.assertEqual(
            self.post(
                self.rules_url, {"user_ids": [self.bob.pk], "policy_ids": []}
            ).json(),
            {"updated": 1},
        )
        self.assertEqual(set(self.alice.policies.all()), {self.lock, self.expiry})
        self.assertFalse(self.bob.policies.exists())
        self.assertFalse(PolicyDelivery.objects.exists())

    def test_single_record_writes_validate_the_same_rule(self):
        response = self.post(
            "/policy/policy_assignments/",
            {"policy_id": self.expiry.pk, "assigned_to_id": self.bob.pk},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("bob.test", response.json()["detail"])
        response = self.client.patch(
            f"/user/users/{self.bob.pk}/",
            {"policies": [self.expiry.pk]},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(self.bob.policies.exists())
        self.assertEqual(
            self.post(
                self.rules_url,
                {"user_ids": [self.bob.pk], "policy_ids": [self.lock.pk]},
            ).status_code,
            200,
        )
        response = self.client.patch(
            f"/policy/policies/{self.lock.pk}/",
            {"policy_type": self.expiry.policy_type_id},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.lock.refresh_from_db()
        self.assertEqual(self.lock.policy_type.name, "auto_lock_screen")
        response = self.client.patch(
            f"/policy/policies/{self.lock.pk}/",
            {"parameters": {"time": 0}},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("1440", response.json()["detail"])

    def test_old_assignment_rows_survive_profile_edits_and_can_be_replaced(self):
        PolicyAssignment.objects.create(policy=self.lock, assigned_to=self.alice)
        response = self.client.patch(
            f"/user/users/{self.alice.pk}/",
            {"last_name": "Örnek"},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.alice.policy_assignments.get().policy, self.lock)
        PolicyAssignment.objects.create(policy=self.lock, assigned_to=self.alice)
        body = {"user_ids": [self.alice.pk], "policy_ids": [self.lock.pk, self.expiry.pk]}
        self.assertEqual(self.post(self.rules_url, body).json(), {"updated": 1})
        self.assertEqual(set(self.alice.policies.all()), {self.lock, self.expiry})
