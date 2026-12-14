import contextlib
import io
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from unittest.mock import patch

from gotrooted_cli.cli import LOGO, main
from gotrooted_cli.client import APIError, GotRootedClient, GotRootedError, ip_lookup


class MockHandler(BaseHTTPRequestHandler):
    requests = []
    status = 200
    response = {"cves": [], "total": 0}
    response_headers = {}

    def do_GET(self):
        type(self).requests.append((self.path, dict(self.headers)))
        body = json.dumps(type(self).response).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        for key, value in type(self).response_headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class MockServerMixin:

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), MockHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)
        cls.server.server_close()

    def setUp(self):
        MockHandler.requests.clear()
        MockHandler.status = 200
        MockHandler.response = {"cves": [], "total": 0}
        MockHandler.response_headers = {}

    def test_cve_detail_calls_documented_path(self):
        MockHandler.response = {"cve": {"id": "CVE-2024-3094"}}
        result = GotRootedClient(self.base).cve("CVE-2024-3094")
        self.assertEqual(result["cve"]["id"], "CVE-2024-3094")
        self.assertEqual(urlsplit(MockHandler.requests[0][0]).path, "/api/cve/CVE-2024-3094")
        self.assertIn("GotRootedCLI/", MockHandler.requests[0][1]["User-Agent"])

    def test_search_filters_are_encoded_and_single_request(self):
        GotRootedClient(self.base).cves("php shell", limit=8, severity="critical", kev=True, sort="epss")
        path, _ = MockHandler.requests[0]
        self.assertEqual(urlsplit(path).path, "/api/cves")
        params = parse_qs(urlsplit(path).query)
        self.assertEqual(params["q"], ["php shell"])
        self.assertEqual(params["severity"], ["critical"])
        self.assertEqual(params["kev"], ["true"])
        self.assertEqual(params["sort"], ["epss"])
        self.assertEqual(len(MockHandler.requests), 1)

    def test_exploit_search_parameters(self):
        GotRootedClient(self.base).exploits("linux", limit=6, platform="linux", year=2026, month=11)
        params = parse_qs(urlsplit(MockHandler.requests[0][0]).query)
        self.assertEqual(params["os"], ["linux"])
        self.assertEqual(params["year"], ["2026"])
        self.assertEqual(params["month"], ["11"])

    def test_429_is_reported_without_automatic_retry(self):
        MockHandler.status = 429
        MockHandler.response = {"error": "Too many requests"}
        MockHandler.response_headers = {"Retry-After": "60"}
        with self.assertRaises(APIError) as caught:
            GotRootedClient(self.base).cve("CVE-2024-3094")
        self.assertEqual(caught.exception.status, 429)
        self.assertEqual(caught.exception.retry_after, "60")
        self.assertEqual(len(MockHandler.requests), 1)

    def test_http_non_tls_is_only_allowed_for_localhost(self):
        with self.assertRaises(GotRootedError):
            GotRootedClient("http://example.com")
        self.assertEqual(GotRootedClient(self.base).base_url, self.base)

    def test_ip_lookup_accepts_ipv4_and_ipv6_and_sends_literal(self):
        def fake_get(url, **_kwargs):
            self.assertIn("2606:4700:4700::1111", url)
            return {"success": True, "ip": "2606:4700:4700::1111", "type": "IPv6"}
        with patch("gotrooted_cli.client._http_get", side_effect=fake_get):
            result = ip_lookup("2606:4700:4700::1111")
        self.assertEqual(result["type"], "IPv6")

    def test_ip_lookup_rejects_hostnames_and_private_addresses_before_network(self):
        with patch("gotrooted_cli.client._http_get") as request:
            for address in ("example.com", "192.168.1.10", "fd00::1"):
                with self.subTest(address=address), self.assertRaises(GotRootedError):
                    ip_lookup(address)
            request.assert_not_called()


class CLITests(MockServerMixin, unittest.TestCase):
    def test_help_banner_is_the_gotrooted_wordmark(self):
        lines = LOGO.splitlines()
        self.assertEqual(len(lines), 5)
        self.assertEqual(lines[0], "   __________  __________  ____  ____  ________________")
        self.assertEqual(lines[-1], r"\____/\____/ /_/ /_/ |_|\____/\____/ /_/ /_____/_____/")

    def test_search_json_output_and_empty_result_exit_zero(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(["--base-url", self.base, "search", "no-match", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue()), {"cves": [], "total": 0})

    def test_invalid_limit_exits_two_without_request(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main(["--base-url", self.base, "search", "x", "--limit", "101"])
        self.assertEqual(code, 2)
        self.assertIn("between 1 and 100", stderr.getvalue())
        self.assertEqual(MockHandler.requests, [])

    def test_invalid_identifiers_fail_before_network(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main(["--base-url", self.base, "cve", "../../etc/passwd"])
        self.assertEqual(code, 2)
        self.assertEqual(MockHandler.requests, [])

    def test_search_allows_only_filters_supported_by_selected_kind(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main(["--base-url", self.base, "search", "linux", "--kind", "exploits", "--severity", "high"])
        self.assertEqual(code, 2)
        self.assertIn("CVE-only filters", stderr.getvalue())
        self.assertEqual(MockHandler.requests, [])

    def test_kev_limit_matches_server_maximum(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main(["--base-url", self.base, "kev", "--limit", "51"])
        self.assertEqual(code, 2)
        self.assertIn("between 1 and 50", stderr.getvalue())
        self.assertEqual(MockHandler.requests, [])

    def test_both_search_makes_exactly_two_sequential_requests(self):
        MockHandler.response = {"cves": [], "exploits": [], "total": 0}
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(["--base-url", self.base, "search", "test", "--kind", "both", "--json"])
        self.assertEqual(code, 0)
        result = json.loads(stdout.getvalue())
        self.assertIn("cves", result)
        self.assertIn("exploits", result)
        self.assertEqual(len(MockHandler.requests), 2)
        self.assertEqual(urlsplit(MockHandler.requests[0][0]).path, "/api/cves")
        self.assertEqual(urlsplit(MockHandler.requests[1][0]).path, "/api/exploits")


if __name__ == "__main__":
    unittest.main()
