import json
from datetime import timedelta
from unittest.mock import patch

from django.utils.timezone import localtime, now

from client.ai_service import AIService
from client.models import Client, ClientLog, ClientSecurityAudit
from client.services.heartbeat import process_heartbeat
from client.tests.test_integration import GatewayTestCase


class AnalysisCenterTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.device = Client.objects.create(uuid="fixture-ai", hostname="pardus")
        sender = patch.object(AIService, "_send_request_to_colab")
        self.model = sender.start()
        self.addCleanup(sender.stop)

    def post(self, action, **values):
        return self.client.post(
            f"/client/ai/{action}/",
            {"client_uuid": self.device.uuid, **values},
            content_type="application/json",
        )

    def test_empty_audit_is_not_analyzable_text(self):
        result = self.client.get("/client/ai/audits/").json()[0]
        self.assertFalse(result["audit_available"])
        self.assertEqual(result["config_content"], "")
        self.assertEqual(result["pending_patches"], "")
        ClientSecurityAudit.objects.create(client=self.device, pending_patches=[])
        self.assertTrue(self.client.get("/client/ai/audits/").json()[0]["audit_available"])
        self.assertEqual(self.post("optimize_policy", config_content="  ").status_code, 400)
        self.assertEqual(self.post("prioritize_patches", cve_list="").status_code, 400)
        self.assertEqual(self.post("generate_self_report").status_code, 400)
        self.model.assert_not_called()

    def test_automatic_profile_skips_unusable_newer_samples(self):
        empty = self.post("analyze_behavior")
        self.assertEqual(empty.json()["valid_sample_count"], 0)
        self.assertNotIn("genel_verimlilik", empty.json())
        ClientLog.objects.create(
            client=self.device,
            action="user_activity",
            details={"username": "valid", "activity_score": 0},
        )
        ClientLog.objects.create(
            client=self.device,
            action="user_activity",
            details={"username": "inactive", "sensor_available": False, "activity_score": 90},
        )
        result = self.post("analyze_behavior").json()
        self.assertEqual(result["username"], "valid")
        self.assertEqual(result["genel_verimlilik"], 0)
        self.assertEqual(result["valid_sample_count"], 1)
        self.assertEqual(
            self.post("analyze_behavior", username="inactive").json()["valid_sample_count"], 0
        )

    def test_missing_cpu_in_partial_heartbeat_is_not_zero_load(self):
        process_heartbeat({"uuid": self.device.uuid, "stats": {"ram_usage": 37}})
        response = self.post("maintenance_planner")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(all(row["load"] is None for row in response.json()["trends"]))
        self.model.assert_not_called()

    def test_only_measured_hours_form_maintenance_window(self):
        result = self.post("maintenance_planner").json()
        self.assertIsNone(result["suggestion"])
        self.model.assert_not_called()
        anchor = localtime(now()).replace(hour=23, minute=0) - timedelta(days=4)
        for offset, data in enumerate([{"cpu": 0}, {"cpu_usage": 14}, {"cpu": -10}, {}]):
            log = ClientLog.objects.create(
                client=self.device, action="system_stats_raw", details=data
            )
            ClientLog.objects.filter(pk=log.pk).update(timestamp=anchor + timedelta(hours=offset))
        result = self.post("maintenance_planner").json()
        self.assertEqual(result["suggestion"]["best_window"], "23:00 - 01:00")
        self.model.assert_not_called()
        self.assertEqual(result["suggestion"]["average_cpu"], 7)
        self.assertEqual(result["suggestion"]["sample_count"], 2)
        self.assertIn("%7.", result["suggestion"]["reasoning"])
        self.assertEqual(result["trends"][23]["load"], 0)
        self.assertIsNone(result["trends"][1]["load"])
        self.assertIsNone(result["trends"][2]["load"])

    def test_short_patch_names_and_large_patch_lists(self):
        self.model.return_value = (
            '{"acil":[1],"neden_acil":"Temel bileşen","neden_bekleyebilir":"Diğer"}'
        )
        result = self.post("prioritize_patches", cve_list="sudo").json()
        self.assertEqual(result["acil_yamalar"][0]["paket_adi"], "sudo")
        patches = [f"desktop-{i}" for i in range(300)] + ["openssl"]
        result = self.post("prioritize_patches", cve_list=patches).json()
        self.assertEqual(result["acil_yamalar"][0]["paket_adi"], "openssl")
        self.assertEqual(len(result["bekleyebilir_yamalar"]), 19)
        self.assertIn("301", result["message"])

    def test_malformed_model_responses_do_not_create_reports(self):
        self.device.system_info = {"ram_usage": 24}
        self.device.save()
        for model_output in ("{", "[]", '{"overall_health_score":0}', '{"decisions":"invalid"}'):
            with self.subTest(model_output=model_output):
                self.model.return_value = model_output
                for action, values in [
                    ("generate_self_report", {}),
                    ("optimize_policy", {"config_content": "PermitRootLogin no"}),
                    ("prioritize_patches", {"cve_list": "sudo"}),
                ]:
                    self.assertEqual(self.post(action, **values).status_code, 503)
        self.assertFalse(ClientLog.objects.filter(action="AI_SELF_REPORT").exists())

    def test_reports_preserve_counts_and_save_valid_results_only(self):
        self.device.system_info = {"ram_usage": 24, "cpu_usage": 10}
        self.device.save()
        ClientSecurityAudit.objects.create(
            client=self.device,
            pending_patches=["obsolete-payload"] * 500,
            total_missing_patches=500,
        )
        self.model.return_value = json.dumps(
            {
                "overall_health_score": 91,
                "visual_report_markdown": "Bellek kullanımı düşük.",
                "summary": "Bekleyen yamalar var.",
                "decisions": [],
            }
        )
        result = self.post("generate_self_report")
        self.assertEqual(result.status_code, 200)
        prompt = self.model.call_args.args[0]
        self.assertNotIn("obsolete-payload", prompt)
        self.assertIn("500", prompt)
        schema = self.model.call_args.kwargs["response_schema"]
        self.assertEqual(set(schema["required"]), set(schema["properties"]))
        decisions = schema["properties"]["decisions"]
        self.assertEqual(decisions["maxItems"], 1)
        self.assertEqual(decisions["items"]["required"], ["issue", "decision", "priority"])
        self.assertEqual(ClientLog.objects.get(action="AI_SELF_REPORT").details, result.json())

    def test_measurement_report_requires_data_and_a_complete_response(self):
        for value in (None, "  ", [], {}, 0):
            self.assertEqual(self.post("generate_report", ml_stats=value).status_code, 400)
        self.model.assert_not_called()
        for value in ("{", "{}", "[]", '{"yonetici_ozeti": "Örnek"}'):
            self.model.return_value = value
            self.assertEqual(self.post("generate_report", ml_stats={"cpu": 5}).status_code, 503)
        report = {
            "rapor_basligi": "Ölçümler",
            "yonetici_ozeti": "Yük düşük.",
            "detayli_analiz": "İşlemci kullanımı yüzde beş.",
            "alinmasi_gereken_aksiyonlar": [],
        }
        self.model.return_value = json.dumps(report)
        self.assertEqual(self.post("generate_report", ml_stats={"cpu": 5}).json(), report)
