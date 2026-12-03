from client.tests.test_integration import GatewayTestCase
from policy.models import PolicyLog


class PolicyLogApiTests(GatewayTestCase):
    def test_list_uses_current_policy_log_schema(self):
        PolicyLog.objects.create(action="policy_applied", details={"username": "test"})
        response = self.client.get("/policy/policy_logs/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["results"][0]["action"], "policy_applied")
        self.assertEqual(response.json()["results"][0]["details"]["username"], "test")
