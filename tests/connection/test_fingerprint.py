"""Scan traffic exposes the configured browser fingerprint on every backend."""

from __future__ import annotations

import asyncio
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import TestCase
from unittest.mock import patch

from lib.connection.native import NativeHTTPBackend
from lib.connection.requester import AsyncRequester, Requester
from lib.core.api import DirsearchFuzzer, FuzzerConfig
from lib.core.filter_config import FilterConfig
from lib.core.fingerprint import (
    DEFAULT_USER_AGENT,
    headers_for_random_user_agent,
    is_client_hint_header,
    profile_for_user_agent,
)
from lib.core.request_config import RequestConfig
from lib.core.settings import DEFAULT_HEADERS, SCRIPT_PATH
from lib.utils.file import FileUtils
from tests.connection.test_native_backend import FakeNativeModule


class FingerprintHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        names = [name.lower() for name in self.headers.keys()]
        values = {name.lower(): value for name, value in self.headers.items()}
        self.server.seen.append((names, values))
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def log_message(self, format, *args):
        pass


class LocalFingerprintServer:
    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FingerprintHandler)
        self.server.seen = []
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True
        self.thread.start()
        host, port = self.server.server_address
        self.url = f"http://{host}:{port}/"
        return self

    def __exit__(self, exc_type, exc, tb):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def browser_request_config(**overrides) -> RequestConfig:
    values = {
        "headers": tuple(DEFAULT_HEADERS.items()),
        "timeout": 3,
        "max_retries": 0,
    }
    values.update(overrides)
    return RequestConfig(**values)


def no_proxy_patch():
    return patch.dict(
        os.environ, {"NO_PROXY": "*", "no_proxy": "*"}, clear=False
    )


class TestBrowserFingerprintProfiles(TestCase):
    def test_default_headers_have_no_legacy_scanner_signature(self):
        self.assertIn("Chrome/136", DEFAULT_HEADERS["user-agent"])
        self.assertTrue(DEFAULT_HEADERS["accept"].startswith("text/html,"))
        self.assertEqual(DEFAULT_HEADERS["accept-encoding"], "gzip, deflate")
        self.assertEqual(DEFAULT_HEADERS["accept-language"], "en-US,en;q=0.9")
        self.assertIn("sec-ch-ua", DEFAULT_HEADERS)
        self.assertEqual(DEFAULT_HEADERS["sec-ch-ua-platform"], '"Windows"')
        self.assertNotIn("keep-alive", DEFAULT_HEADERS)
        self.assertNotIn("cache-control", DEFAULT_HEADERS)
        self.assertNotIn("connection", DEFAULT_HEADERS)

    def test_profile_matching_handles_browser_families(self):
        firefox = profile_for_user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:139.0) "
            "Gecko/20100101 Firefox/139.0"
        )
        self.assertIsNotNone(firefox)
        self.assertNotIn("sec-ch-ua", firefox)
        self.assertIn("text/html", firefox["accept"])

        edge_ua = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36 Edg/137.0.3296.68"
        )
        edge = profile_for_user_agent(edge_ua)
        self.assertIn('"Microsoft Edge";v="137"', edge["sec-ch-ua"])

        self.assertIsNone(profile_for_user_agent("curl/8.10.1"))
        self.assertIsNone(profile_for_user_agent("custom-agent"))

    def test_random_agent_headers_preserve_custom_and_drop_mismatched_hints(self):
        base = {
            **DEFAULT_HEADERS,
            "cookie": "session=abc",
            "accept-language": "zh-CN,zh;q=0.9",
        }
        firefox_ua = (
            "Mozilla/5.0 (X11; Linux x86_64; rv:139.0) "
            "Gecko/20100101 Firefox/139.0"
        )
        merged = headers_for_random_user_agent(base, firefox_ua)
        self.assertEqual(merged["user-agent"], firefox_ua)
        self.assertEqual(merged["cookie"], "session=abc")
        self.assertEqual(merged["accept-language"], "zh-CN,zh;q=0.9")
        self.assertFalse(any(name.startswith("sec-ch-ua") for name in merged))
        # Base mapping was not mutated by per-request selection.
        self.assertIn("sec-ch-ua", base)

        custom_ua = headers_for_random_user_agent(base, "token-agent")
        self.assertEqual(custom_ua["user-agent"], "token-agent")

    def test_user_agent_file_is_modern_and_profile_matched(self):
        lines = FileUtils.get_lines(
            FileUtils.build_path(SCRIPT_PATH, "db", "user-agents.txt")
        )
        self.assertGreaterEqual(len(lines), 25)
        for user_agent in lines:
            with self.subTest(user_agent=user_agent):
                self.assertIsNotNone(profile_for_user_agent(user_agent))


class TestBackendWireFingerprints(TestCase):
    def assert_browser_wire_headers(self, names, values):
        self.assertNotIn("keep-alive", names)
        self.assertNotIn("connection", names)
        self.assertEqual(values.get("user-agent"), DEFAULT_USER_AGENT)
        self.assertNotEqual(values.get("accept-encoding"), "*")
        self.assertTrue(values.get("accept", "").startswith("text/html,"))

    def test_sync_requester_sends_clean_browser_headers(self):
        with LocalFingerprintServer() as server, no_proxy_patch():
            requester = Requester(browser_request_config())
            try:
                requester.set_url(server.url)
                self.assertEqual(requester.request("admin").status, 200)
            finally:
                requester.close()
            names, values = server.server.seen[0]
            self.assert_browser_wire_headers(names, values)

    def test_async_requester_sends_clean_browser_headers(self):
        async def run():
            with LocalFingerprintServer() as server, no_proxy_patch():
                requester = AsyncRequester(browser_request_config())
                try:
                    requester.set_url(server.url)
                    response = await requester.request("admin")
                    self.assertEqual(response.status, 200)
                finally:
                    await requester.close()
                names, values = server.server.seen[0]
                self.assert_browser_wire_headers(names, values)

        asyncio.run(run())

    def test_sync_random_agent_sends_matching_hints_on_wire(self):
        firefox_ua = (
            "Mozilla/5.0 (X11; Linux x86_64; rv:139.0) "
            "Gecko/20100101 Firefox/139.0"
        )
        with LocalFingerprintServer() as server, no_proxy_patch():
            requester = Requester(
                browser_request_config(random_agents=True)
            )
            try:
                requester.agents = [firefox_ua]
                requester.set_url(server.url)
                self.assertEqual(requester.request("admin").status, 200)
            finally:
                requester.close()
            _, values = server.server.seen[0]
            self.assertEqual(values["user-agent"], firefox_ua)
            self.assertFalse(
                any(name.startswith("sec-ch-ua") for name in values)
            )

    def test_public_api_sends_clean_browser_headers(self):
        with LocalFingerprintServer() as server, no_proxy_patch():
            results = DirsearchFuzzer(
                FuzzerConfig(url=server.url, wordlist=["admin"])
            ).run()
            self.assertEqual(len(results), 1)
            names, values = server.server.seen[0]
            self.assert_browser_wire_headers(names, values)

    def test_native_backend_omits_static_chromium_hints_in_random_mode(self):
        fake_native = FakeNativeModule()
        config = browser_request_config(random_agents=True)
        with patch.dict("sys.modules", {"dirsearch_native": fake_native}):
            backend = NativeHTTPBackend(config, filter_config=FilterConfig())
            try:
                list(backend.scan("http://example.test/", ["admin"]))
            finally:
                backend.close()

        engine_config = fake_native.engines[0].config
        sent_names = {name.lower() for name, _ in engine_config["headers"]}
        self.assertNotIn("user-agent", sent_names)
        self.assertFalse(any(is_client_hint_header(n) for n in sent_names))
        self.assertGreater(len(engine_config["random_user_agents"]), 0)
        self.assertNotIn("keep-alive", sent_names)
