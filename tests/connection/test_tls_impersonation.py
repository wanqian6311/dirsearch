"""TLS/HTTP2 browser fingerprint impersonation via the optional curl_cffi path."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import os
import socket
import sys
import threading
import time
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import patch

from lib.connection import response as response_module
from lib.connection.requester import AsyncRequester, Requester
from lib.core.api import DirsearchFuzzer, FuzzerConfig
from lib.core.exceptions import RequestException
from lib.core.fingerprint import (
    CHROME_TLS_TARGET,
    DEFAULT_USER_AGENT,
    FIREFOX_TLS_TARGET,
    SAFARI_TLS_TARGET,
    TLS_IMPERSONATE_AUTO,
    get_tls_impersonate_error,
    headers_for_random_user_agent,
    normalize_tls_impersonate,
    profile_for_user_agent,
    tls_target_for_user_agent,
)
from lib.core.options import merge_config, parse_options
from lib.core.request_config import RequestConfig
from lib.core.settings import DEFAULT_HEADERS
from lib.parse.cmdline import parse_arguments
from tests.connection.proxy_server import ProxyTestStack
from tests.connection.test_requester import (
    REQUEST_TARGET_CASES,
    RequestTargetServer,
    normalize_percent_hex,
    valid_digest_authorization,
)


NO_PROXY_ENV = {"NO_PROXY": "*", "no_proxy": "*"}


def tls_config(**overrides) -> RequestConfig:
    values = {
        "headers": tuple(DEFAULT_HEADERS.items()),
        "timeout": 3,
        "max_retries": 0,
        "tls_impersonate": TLS_IMPERSONATE_AUTO,
    }
    values.update(overrides)
    return RequestConfig(**values)


def read_tls_record(connection: socket.socket) -> bytes:
    header = b""
    while len(header) < 5:
        chunk = connection.recv(5 - len(header))
        if not chunk:
            return header
        header += chunk
    length = int.from_bytes(header[3:5], "big")
    payload = b""
    while len(payload) < length:
        chunk = connection.recv(length - len(payload))
        if not chunk:
            break
        payload += chunk
    return header + payload


class ClientHelloServer:
    """Capture one TLS ClientHello and close the connection."""

    def __init__(self):
        self._listener = socket.socket()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.port = self._listener.getsockname()[1]
        self.data = b""
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        try:
            connection, _ = self._listener.accept()
            connection.settimeout(2)
            try:
                self.data = read_tls_record(connection)
            finally:
                connection.close()
        except OSError:
            pass
        finally:
            self._listener.close()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._thread.join(timeout=3)


def parse_client_hello(record: bytes) -> dict:
    payload = record[5:]
    if not payload or payload[0] != 1:
        raise AssertionError("Not a TLS ClientHello")
    offset = 4  # type + 3-byte handshake length
    version = payload[offset:offset + 2]
    offset += 2 + 32
    session_id_length = payload[offset]
    offset += 1 + session_id_length
    cipher_length = int.from_bytes(payload[offset:offset + 2], "big")
    offset += 2
    ciphers = [
        int.from_bytes(payload[index:index + 2], "big")
        for index in range(offset, offset + cipher_length, 2)
    ]
    offset += cipher_length
    compression_length = payload[offset]
    offset += 1 + compression_length
    extensions = []
    extension_data = {}
    if offset + 2 <= len(payload):
        extension_length = int.from_bytes(payload[offset:offset + 2], "big")
        offset += 2
        end = offset + extension_length
        while offset + 4 <= end:
            ext_type = int.from_bytes(payload[offset:offset + 2], "big")
            ext_len = int.from_bytes(payload[offset + 2:offset + 4], "big")
            offset += 4
            extensions.append(ext_type)
            extension_data[ext_type] = payload[offset:offset + ext_len]
            offset += ext_len

    groups = []
    if 10 in extension_data:
        data = extension_data[10]
        length = int.from_bytes(data[:2], "big")
        groups = [
            int.from_bytes(data[index:index + 2], "big")
            for index in range(2, 2 + length, 2)
        ]
    point_formats = []
    if 11 in extension_data:
        data = extension_data[11]
        length = data[0]
        point_formats = list(data[1:1 + length])

    ja3_string = ",".join(
        [
            str(int.from_bytes(version, "big")),
            "-".join(str(cipher) for cipher in ciphers),
            "-".join(str(ext) for ext in extensions),
            "-".join(str(group) for group in groups),
            "-".join(str(fmt) for fmt in point_formats),
        ]
    )
    def without_grease(values):
        return frozenset(
            value
            for value in values
            if (value & 0x0F0F) != 0x0A0A
        )

    return {
        "version": version,
        "ciphers": ciphers,
        "extensions": extensions,
        "extension_data": extension_data,
        "groups": groups,
        "point_formats": point_formats,
        "ja3": ja3_string,
        "ja3_hash": hashlib.md5(ja3_string.encode()).hexdigest(),
        "has_grease": any(
            (cipher & 0x0F0F) == 0x0A0A for cipher in ciphers
        ) and any(
            (ext & 0x0F0F) == 0x0A0A for ext in extensions
        ),
        "alpn": extension_data.get(16, b""),
        "stable_fingerprint": (
            int.from_bytes(version, "big"),
            without_grease(ciphers),
            without_grease(extensions),
            without_grease(groups),
            frozenset(point_formats),
        ),
    }


def capture_client_hello(requester, path="probe") -> dict:
    with ClientHelloServer() as server:
        requester.set_url(f"https://127.0.0.1:{server.port}/")
        try:
            requester.request(path)
        except RequestException:
            pass
        finally:
            requester.close()
    return parse_client_hello(server.data)


class TestTLSImpersonateOptions(TestCase):
    def test_normalize_and_family_mapping(self):
        self.assertIsNone(normalize_tls_impersonate(None))
        self.assertIsNone(normalize_tls_impersonate("off"))
        self.assertEqual(normalize_tls_impersonate("AUTO"), "auto")
        self.assertEqual(normalize_tls_impersonate("chrome"), CHROME_TLS_TARGET)
        self.assertEqual(normalize_tls_impersonate("firefox"), FIREFOX_TLS_TARGET)
        self.assertEqual(normalize_tls_impersonate("safari"), SAFARI_TLS_TARGET)
        self.assertEqual(
            normalize_tls_impersonate("chrome142"), "chrome142"
        )
        self.assertEqual(
            tls_target_for_user_agent(DEFAULT_USER_AGENT), CHROME_TLS_TARGET
        )
        self.assertEqual(
            tls_target_for_user_agent(
                "Mozilla/5.0 (X11; Linux x86_64; rv:139.0) "
                "Gecko/20100101 Firefox/139.0"
            ),
            FIREFOX_TLS_TARGET,
        )
        self.assertEqual(
            tls_target_for_user_agent(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                "AppleWebKit/605.1.15 (KHTML, like Gecko) "
                "Version/18.4 Safari/605.1.15"
            ),
            SAFARI_TLS_TARGET,
        )

    def test_validation_reports_missing_dependency_and_unknown_target(self):
        self.assertIsNone(get_tls_impersonate_error("auto"))
        self.assertIsNone(get_tls_impersonate_error("chrome136"))
        with patch(
            "lib.core.fingerprint.available_tls_impersonate_targets",
            return_value=(),
        ):
            self.assertIn(
                "curl_cffi", get_tls_impersonate_error("auto")
            )
        self.assertIn(
            "Unsupported TLS impersonation target",
            get_tls_impersonate_error("not-a-browser"),
        )

    def test_cli_flag_and_config_merge(self):
        with TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.ini"
            config_path.write_text(
                "[request]\ntls-impersonate = firefox\n", encoding="utf-8"
            )
            with patch.object(
                sys,
                "argv",
                [
                    "dirsearch.py",
                    "--config",
                    str(config_path),
                    "--wordlist-status",
                    "-e",
                    "php",
                ],
            ):
                options = parse_options()
        self.assertEqual(options["tls_impersonate"], FIREFOX_TLS_TARGET)

        with patch.object(
            sys,
            "argv",
            [
                "dirsearch.py",
                "--wordlist-status",
                "-e",
                "php",
                "--tls-impersonate",
                "safari",
            ],
        ):
            parsed = parse_options()
        self.assertEqual(parsed["tls_impersonate"], SAFARI_TLS_TARGET)

        argv = [
            "dirsearch.py",
            "--tls-impersonate",
            "chrome142",
        ]
        with patch.object(sys, "argv", argv):
            merged = merge_config(parse_arguments())
        self.assertEqual(merged.tls_impersonate, "chrome142")

    def test_invalid_target_and_native_backend_fail_cleanly(self):
        output = io.StringIO()
        with (
            patch.object(
                sys,
                "argv",
                [
                    "dirsearch.py",
                    "--wordlist-status",
                    "-e",
                    "php",
                    "--tls-impersonate",
                    "unknown-target",
                ],
            ),
            redirect_stderr(output),
            self.assertRaises(SystemExit) as raised,
        ):
            parse_options()
        self.assertEqual(raised.exception.code, 1)
        self.assertIn("Unsupported TLS impersonation target", output.getvalue())

        output = io.StringIO()
        with (
            patch.object(
                sys,
                "argv",
                [
                    "dirsearch.py",
                    "--wordlist-status",
                    "-e",
                    "php",
                    "--request-backend",
                    "native",
                    "--tls-impersonate",
                    "auto",
                ],
            ),
            redirect_stderr(output),
            self.assertRaises(SystemExit) as raised,
        ):
            parse_options()
        self.assertEqual(raised.exception.code, 1)
        self.assertIn("requires the Python request backend", output.getvalue())

    def test_native_backend_rejects_tls_impersonation(self):
        from lib.connection.native import NativeHTTPBackend
        from lib.core.filter_config import FilterConfig

        with self.assertRaisesRegex(
            RequestException, "requires the Python request backend"
        ):
            NativeHTTPBackend(
                RequestConfig(tls_impersonate="auto"),
                filter_config=FilterConfig(),
            )

    def test_api_rejects_session_factory_with_tls_impersonation(self):
        with self.assertRaisesRegex(ValueError, "session_factory"):
            FuzzerConfig(
                url="http://example.test/",
                wordlist=["admin"],
                tls_impersonate="auto",
                session_factory=lambda: None,
            )

    def test_request_config_from_legacy_mapping_defaults_to_disabled(self):
        from lib.core.option_defaults import default_options

        values = default_options()
        values.pop("tls_impersonate")
        self.assertIsNone(RequestConfig.from_options(values).tls_impersonate)


class TestTLSWireAndHello(TestCase):
    def test_sync_and_async_send_browser_headers_without_h2c_upgrade(self):
        async def run_async(server):
            requester = AsyncRequester(tls_config())
            try:
                requester.set_url(server.url)
                response = await requester.request("admin")
                self.assertEqual(response.status, 200)
            finally:
                await requester.close()

        with patch.dict(os.environ, NO_PROXY_ENV, clear=False):
            from tests.connection.test_fingerprint import LocalFingerprintServer

            with LocalFingerprintServer() as server:
                requester = Requester(tls_config())
                try:
                    requester.set_url(server.url)
                    self.assertEqual(requester.request("admin").status, 200)
                finally:
                    requester.close()
                names, values = server.server.seen[0]
                self.assertEqual(values["user-agent"], DEFAULT_USER_AGENT)
                self.assertTrue(values["accept"].startswith("text/html,"))
                self.assertEqual(values["accept-encoding"], "gzip, deflate")
                for forbidden in (
                    "connection",
                    "keep-alive",
                    "upgrade",
                    "http2-settings",
                ):
                    self.assertNotIn(forbidden, names)

            with LocalFingerprintServer() as server:
                asyncio.run(run_async(server))
                names, values = server.server.seen[0]
                self.assertEqual(values["user-agent"], DEFAULT_USER_AGENT)
                for forbidden in (
                    "connection",
                    "keep-alive",
                    "upgrade",
                    "http2-settings",
                ):
                    self.assertNotIn(forbidden, names)

    def test_chrome_hello_differs_from_openssl_and_has_browser_features(self):
        with patch.dict(os.environ, NO_PROXY_ENV, clear=False):
            chrome = capture_client_hello(
                Requester(tls_config(tls_impersonate=CHROME_TLS_TARGET))
            )
            openssl = capture_client_hello(Requester(tls_config(tls_impersonate=None)))
        self.assertNotEqual(chrome["ja3_hash"], openssl["ja3_hash"])
        self.assertTrue(chrome["has_grease"])
        self.assertIn(b"h2", chrome["alpn"])
        self.assertIn(b"http/1.1", chrome["alpn"])
        self.assertNotIn(b"h2", openssl["alpn"])

    def test_async_hello_matches_sync_and_family_selection_matches_ua(self):
        firefox_ua = (
            "Mozilla/5.0 (X11; Linux x86_64; rv:139.0) "
            "Gecko/20100101 Firefox/139.0"
        )
        firefox_profile = profile_for_user_agent(firefox_ua)
        firefox_headers = headers_for_random_user_agent(
            DEFAULT_HEADERS, firefox_ua
        )

        async def capture_async(config):
            requester = AsyncRequester(config)
            with ClientHelloServer() as server:
                requester.set_url(f"https://127.0.0.1:{server.port}/")
                try:
                    await requester.request("probe")
                except RequestException:
                    pass
                finally:
                    await requester.close()
            return parse_client_hello(server.data)

        with patch.dict(os.environ, NO_PROXY_ENV, clear=False):
            sync_chrome = capture_client_hello(
                Requester(tls_config(tls_impersonate=CHROME_TLS_TARGET))
            )
            async_chrome = asyncio.run(
                capture_async(tls_config(tls_impersonate=CHROME_TLS_TARGET))
            )
            firefox = capture_client_hello(
                Requester(tls_config(tls_impersonate=FIREFOX_TLS_TARGET))
            )
            auto_firefox = capture_client_hello(
                Requester(
                    tls_config(
                        tls_impersonate=TLS_IMPERSONATE_AUTO,
                        headers=tuple(firefox_headers.items()),
                    )
                )
            )
            safari = capture_client_hello(
                Requester(tls_config(tls_impersonate=SAFARI_TLS_TARGET))
            )

        self.assertEqual(
            sync_chrome["stable_fingerprint"],
            async_chrome["stable_fingerprint"],
        )
        self.assertNotEqual(
            sync_chrome["stable_fingerprint"],
            firefox["stable_fingerprint"],
        )
        self.assertNotEqual(
            sync_chrome["stable_fingerprint"],
            safari["stable_fingerprint"],
        )
        self.assertEqual(
            firefox["stable_fingerprint"],
            auto_firefox["stable_fingerprint"],
        )
        self.assertIsNotNone(firefox_profile)

    def test_path_preservation_and_auth_parity(self):
        with patch.dict(os.environ, NO_PROXY_ENV, clear=False):
            with RequestTargetServer() as server:
                requester = Requester(tls_config())
                requester.set_url(server.url)
                try:
                    for _, path, _ in REQUEST_TARGET_CASES:
                        self.assertEqual(requester.request(path).status, 200)
                finally:
                    requester.close()
                self.assertEqual(
                    [normalize_percent_hex(target) for target in server.targets],
                    [expected for _, _, expected in REQUEST_TARGET_CASES],
                )

            with RequestTargetServer() as server:
                for auth_type, credential, expected in (
                    ("basic", "user:password", "Basic dXNlcjpwYXNzd29yZA=="),
                    ("bearer", "opaque-token", "Bearer opaque-token"),
                    ("jwt", "header.payload.signature", "Bearer header.payload.signature"),
                ):
                    requester = Requester(
                        tls_config(auth_type=auth_type, auth=credential)
                    )
                    requester.set_url(server.url)
                    try:
                        self.assertEqual(requester.request(auth_type).status, 200)
                    finally:
                        requester.close()
                    self.assertEqual(server.authorizations[-1], expected)

            with RequestTargetServer() as server:
                requester = Requester(
                    tls_config(
                        auth_type="digest",
                        auth="digest-user:digest-password",
                    )
                )
                requester.set_url(server.url)
                try:
                    response = requester.request("digest-auth")
                finally:
                    requester.close()
                self.assertEqual(response.status, 200)
                self.assertIsNone(server.authorizations[0])
                self.assertTrue(
                    valid_digest_authorization(
                        server.authorizations[1],
                        "GET",
                        "digest-user",
                        "digest-password",
                    )
                )

            with RequestTargetServer() as origin, RequestTargetServer() as destination:
                origin.server.external_redirect_url = destination.url + "final"
                requester = Requester(
                    tls_config(
                        auth_type="bearer",
                        auth="redirect-token",
                        follow_redirects=True,
                    )
                )
                requester.set_url(origin.url)
                try:
                    response = requester.request("external-redirect")
                finally:
                    requester.close()
                self.assertEqual(response.status, 200)
                self.assertEqual(origin.authorizations, ["Bearer redirect-token"])
                self.assertEqual(destination.authorizations, [None])

    def test_cookies_retry_gzip_and_bounded_capture(self):
        with patch.dict(os.environ, NO_PROXY_ENV, clear=False):
            with RequestTargetServer() as server:
                requester = Requester(tls_config())
                requester.set_url(server.url)
                try:
                    requester.request("cookie/set")
                    response = requester.request("cookie/required")
                    self.assertEqual(response.status, 200)
                    response = requester.request("encoded/normal-gzip")
                    self.assertEqual(response.body, b"normal native gzip response")
                finally:
                    requester.close()
                self.assertEqual(server.cookies[:2], [None, "session=native"])

            with RequestTargetServer() as server:
                requester = Requester(tls_config(max_retries=1))
                requester.set_url(server.url)
                try:
                    response = requester.request("retry-body")
                finally:
                    requester.close()
                self.assertEqual(response.status, 200)
                self.assertEqual(server.target_counts[b"/retry-body"], 2)

            with RequestTargetServer() as server:
                with patch.object(response_module, "MAX_RESPONSE_SIZE", 2):
                    requester = Requester(tls_config())
                    requester.set_url(server.url)
                    try:
                        response = requester.request("encoded/normal-gzip")
                    finally:
                        requester.close()
                self.assertTrue(response.body_truncated)
                self.assertEqual(response.body, b"no")

    def test_public_api_uses_tls_impersonation(self):
        from tests.connection.test_fingerprint import LocalFingerprintServer

        with patch.dict(os.environ, NO_PROXY_ENV, clear=False):
            with LocalFingerprintServer() as server:
                results = DirsearchFuzzer(
                    FuzzerConfig(
                        url=server.url,
                        wordlist=["admin"],
                        tls_impersonate=TLS_IMPERSONATE_AUTO,
                    )
                ).run()
                names, values = server.server.seen[0]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, 200)
        self.assertEqual(values["user-agent"], DEFAULT_USER_AGENT)
        self.assertNotIn("connection", names)
        self.assertNotIn("upgrade", names)


class TestTLSProxyIntegration(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack_context = ProxyTestStack()
        cls.stack = cls.stack_context.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.stack_context.__exit__(None, None, None)

    def _config(self, **overrides):
        values = {"timeout": 3, "max_retries": 0, "tls_impersonate": CHROME_TLS_TARGET}
        values.update(overrides)
        return RequestConfig(**values)

    def test_sync_and_async_forward_and_authentication(self):
        credential = "proxy-user:proxy-password"
        authorization = "Basic " + base64.b64encode(credential.encode()).decode()
        for proxy in self.stack.proxies:
            for target in self.stack.targets:
                with self.subTest(proxy=proxy.scheme, target=target.scheme):
                    proxy.configure_proxy()
                    proxy.clear_events()
                    target.clear_events()
                    requester = Requester(
                        self._config(
                            proxies=(proxy.url,), proxy_auth=credential
                        )
                    )
                    requester.set_url(target.url)
                    try:
                        response = requester.request("admin%3d..%1\\*")
                    finally:
                        requester.close()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(
                        proxy.proxy_authorizations, [authorization]
                    )

                    proxy.configure_proxy(
                        required_authorization=authorization
                    )
                    proxy.clear_events()
                    target.clear_events()

                    async def run_async():
                        requester = AsyncRequester(
                            self._config(
                                proxies=(proxy.url,), proxy_auth=credential
                            )
                        )
                        requester.set_url(target.url)
                        try:
                            return await requester.request("admin%3d..%1\\*")
                        finally:
                            await requester.close()

                    response = asyncio.run(run_async())
                    self.assertEqual(response.status, 200)
                    self.assertEqual(
                        proxy.proxy_authorizations, [authorization]
                    )

    def test_proxy_rejections_and_timeout_contracts(self):
        credential = "proxy-user:proxy-password"
        authorization = "Basic " + base64.b64encode(credential.encode()).decode()
        for proxy in self.stack.proxies:
            for target in self.stack.targets:
                with self.subTest(proxy=proxy.scheme, target=target.scheme):
                    proxy.configure_proxy(
                        required_authorization=authorization
                    )
                    proxy.clear_events()
                    target.clear_events()
                    requester = Requester(
                        self._config(
                            proxies=(proxy.url,),
                            proxy_auth="wrong:credentials",
                        )
                    )
                    requester.set_url(target.url)
                    try:
                        with self.assertRaisesRegex(
                            RequestException, "Proxy authentication required"
                        ):
                            requester.request("rejected")
                    finally:
                        requester.close()
                    self.assertEqual(len(proxy.events), 1)

                    proxy.configure_proxy(behavior="timeout")
                    proxy.clear_events()
                    target.clear_events()
                    requester = Requester(
                        self._config(
                            proxies=(proxy.url,),
                            timeout=0.2,
                            max_retries=1,
                        )
                    )
                    requester.set_url(target.url)
                    started = time.monotonic()
                    try:
                        with self.assertRaisesRegex(
                            RequestException, "timeout"
                        ):
                            requester.request("stalled")
                    finally:
                        requester.close()
                    self.assertLess(time.monotonic() - started, 2)
                    self.assertEqual(len(proxy.events), 2)
                    self.assertEqual(target.events, [])

                    proxy.configure_proxy(behavior="rate_limit")
                    proxy.clear_events()
                    target.clear_events()
                    requester = Requester(
                        self._config(proxies=(proxy.url,))
                    )
                    requester.set_url(target.url)
                    try:
                        if target.scheme == "http":
                            response = requester.request("limited")
                            self.assertEqual(response.status, 429)
                        else:
                            with self.assertRaisesRegex(
                                RequestException,
                                "Proxy connection failed with HTTP 429",
                            ):
                                requester.request("limited")
                    finally:
                        requester.close()
                    self.assertEqual(len(proxy.events), 1)
                    self.assertEqual(target.events, [])

    def test_async_replay_uses_proxy_with_cookies_and_auth(self):
        async def run():
            with RequestTargetServer() as origin, RequestTargetServer() as proxy:
                requester = AsyncRequester(
                    tls_config(
                        auth_type="bearer",
                        auth="replay-token",
                    )
                )
                requester.set_url(origin.url)
                try:
                    await requester.request("cookie/set")
                    response = await requester.replay_request("replay", proxy.url)
                    return response, proxy.cookies, proxy.authorizations
                finally:
                    await requester.close()

        response, cookies, authorizations = asyncio.run(run())
        self.assertEqual(response.status, 200)
        self.assertEqual(cookies, ["session=native"])
        self.assertEqual(authorizations, ["Bearer replay-token"])
