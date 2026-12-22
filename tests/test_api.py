import io
import json
import unittest
from pathlib import Path
from wsgiref.util import setup_testing_defaults

from analyzer.api import create_app
from analyzer.config import AppConfig
from analyzer.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_AUTH = (ROOT / "sample_logs" / "auth.log").read_text(encoding="utf-8")


class WsgiClient:
    """Minimal in-process WSGI client: no sockets, no server needed."""

    def __init__(self, app):
        self.app = app

    def request(self, method, path, body=None, content_type="application/json"):
        if "?" in path:
            path_info, query = path.split("?", 1)
        else:
            path_info, query = path, ""
        raw = b""
        if body is not None:
            raw = (body if isinstance(body, bytes)
                   else json.dumps(body).encode("utf-8")
                   if content_type == "application/json"
                   else str(body).encode("utf-8"))
        environ = {}
        setup_testing_defaults(environ)
        environ.update({
            "REQUEST_METHOD": method, "PATH_INFO": path_info,
            "QUERY_STRING": query, "CONTENT_TYPE": content_type,
            "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw),
        })
        captured = {}

        def start_response(status, headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = dict(headers)

        payload = b"".join(self.app(environ, start_response))
        return captured["status"], captured["headers"], json.loads(payload)

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body, content_type="application/json"):
        return self.request("POST", path, body=body,
                            content_type=content_type)


class TestApi(unittest.TestCase):
    def setUp(self):
        self.storage = Storage(":memory:")
        self.client = WsgiClient(create_app(
            config=AppConfig(), storage=self.storage))

    def tearDown(self):
        self.storage.close()

    def analyse_sample(self):
        status, _, payload = self.client.post("/analyze", {
            "log_text": SAMPLE_AUTH, "format": "auth", "year": 2026,
            "source": "synthetic sample"})
        self.assertEqual(status, 201)
        return payload

    def test_health(self):
        status, headers, payload = self.client.get("/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["version"], "2.0.0")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_index_lists_endpoints_and_rules(self):
        status, _, payload = self.client.get("/")
        self.assertEqual(status, 200)
        self.assertIn("POST /analyze", payload["endpoints"])
        self.assertIn("dns_tunnelling", payload["rules"])

    def test_openapi_description(self):
        status, _, payload = self.client.get("/openapi.json")
        self.assertEqual(status, 200)
        self.assertIn("/findings", payload["paths"])

    def test_analyze_json_stores_findings(self):
        payload = self.analyse_sample()
        self.assertGreater(payload["run_id"], 0)
        self.assertGreater(payload["summary"]["total_events"], 0)
        rules = {f["rule_id"] for f in payload["findings"]}
        self.assertIn("brute_force", rules)
        self.assertTrue(all("id" in f for f in payload["findings"]))
        # And they are now queryable.
        status, _, listing = self.client.get("/findings?rule=brute_force")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(listing["total"], 1)

    def test_analyze_text_plain_with_query_params(self):
        status, _, payload = self.client.post(
            "/analyze?format=auth&year=2026", SAMPLE_AUTH,
            content_type="text/plain")
        self.assertEqual(status, 201)
        self.assertGreater(payload["summary"]["total_findings"], 0)

    def test_analyze_auto_detects_format(self):
        status, _, payload = self.client.post(
            "/analyze", {"log_text": SAMPLE_AUTH, "year": 2026})
        self.assertEqual(status, 201)
        self.assertIn("auth", payload["summary"]["events_by_format"])

    def test_findings_filters(self):
        self.analyse_sample()
        _, _, by_severity = self.client.get("/findings?severity=critical")
        self.assertTrue(all(f["severity"] == "critical"
                            for f in by_severity["findings"]))
        _, _, by_ip = self.client.get("/findings?ip=203.0.113.45")
        self.assertGreater(by_ip["total"], 0)
        self.assertTrue(all(f["ip"] == "203.0.113.45"
                            for f in by_ip["findings"]))
        _, _, by_score = self.client.get("/findings?min_score=95")
        self.assertTrue(all(f["score"] >= 95 for f in by_score["findings"]))
        _, _, paged = self.client.get("/findings?limit=1&offset=1")
        self.assertEqual(len(paged["findings"]), 1)
        self.assertGreater(paged["total"], 1)

    def test_get_finding_by_id(self):
        payload = self.analyse_sample()
        finding_id = payload["findings"][0]["id"]
        status, _, finding = self.client.get(f"/findings/{finding_id}")
        self.assertEqual(status, 200)
        self.assertEqual(finding["id"], finding_id)
        self.assertTrue(finding["evidence"])

    def test_get_missing_finding_is_404(self):
        status, _, payload = self.client.get("/findings/424242")
        self.assertEqual(status, 404)
        self.assertIn("not found", payload["detail"])

    def test_stats(self):
        self.analyse_sample()
        status, _, payload = self.client.get("/stats")
        self.assertEqual(status, 200)
        self.assertEqual(payload["total_runs"], 1)
        self.assertGreater(payload["total_events"], 0)
        self.assertIn("brute_force", payload["findings_by_rule"])

    def test_unknown_endpoint_is_404(self):
        status, _, _ = self.client.get("/nope")
        self.assertEqual(status, 404)

    def test_wrong_method_is_405(self):
        status, _, payload = self.client.request("DELETE", "/findings")
        self.assertEqual(status, 405)
        self.assertIn("GET", payload["detail"])

    def test_invalid_json_is_400(self):
        status, _, _ = self.client.post("/analyze", b"{not json")
        self.assertEqual(status, 400)

    def test_validation_errors_are_422(self):
        for body in ({}, {"log_text": ""}, {"log_text": "x", "format": "yaml"},
                     {"log_text": "x", "year": "last year"},
                     {"log_text": "x", "surprise": True}):
            status, _, payload = self.client.post("/analyze", body)
            self.assertEqual(status, 422, msg=str(body))
            self.assertIn("detail", payload)

    def test_undetectable_log_is_422(self):
        status, _, _ = self.client.post(
            "/analyze", {"log_text": "hello world\nnothing recognisable\n"})
        self.assertEqual(status, 422)

    def test_unsupported_media_type_is_415(self):
        status, _, _ = self.client.post(
            "/analyze", "<xml/>", content_type="application/xml")
        self.assertEqual(status, 415)

    def test_oversized_upload_is_413(self):
        config = AppConfig(max_upload_bytes=1024)
        client = WsgiClient(create_app(config=config,
                                       storage=Storage(":memory:")))
        status, _, payload = client.post(
            "/analyze", {"log_text": "x" * 5000})
        self.assertEqual(status, 413)
        self.assertIn("limit", payload["detail"])

    def test_bad_query_params_are_422(self):
        for path in ("/findings?severity=severe", "/findings?limit=0",
                     "/findings?limit=many", "/findings?min_score=101"):
            status, _, _ = self.client.get(path)
            self.assertEqual(status, 422, msg=path)

    def test_allowlist_from_config_applies(self):
        config = AppConfig(allowlisted_ips=("203.0.113.0/24",))
        client = WsgiClient(create_app(config=config,
                                       storage=Storage(":memory:")))
        status, _, payload = client.post("/analyze", {
            "log_text": SAMPLE_AUTH, "format": "auth", "year": 2026})
        self.assertEqual(status, 201)
        ips = {f["ip"] for f in payload["findings"]}
        self.assertNotIn("203.0.113.45", ips)


if __name__ == "__main__":
    unittest.main()
