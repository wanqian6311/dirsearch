"""Optional curl_cffi transport helpers for browser TLS/HTTP2 impersonation."""

from __future__ import annotations

import random
from types import SimpleNamespace
from urllib import request as urllib_request
from urllib.parse import urlparse

from lib.connection.proxy import (
    add_proxy_authentication,
    format_proxy_error,
    proxy_error_status,
)
from lib.core.exceptions import RequestException
from lib.core.fingerprint import (
    DEFAULT_USER_AGENT,
    TLS_IMPERSONATE_AUTO,
    get_tls_impersonate_error,
    tls_target_for_user_agent,
)
from lib.core.settings import MAX_REDIRECTS, PROXY_SCHEMES

CURLAUTH_BASIC = 1
CURLAUTH_DIGEST = 2
CURLAUTH_NTLM = 8

_CURL_API: SimpleNamespace | None = None


def _curl_api() -> SimpleNamespace:
    global _CURL_API
    if _CURL_API is not None:
        return _CURL_API

    try:
        from curl_cffi import CurlOpt
        from curl_cffi.requests import AsyncSession, Session
        from curl_cffi.requests import exceptions as curl_exceptions
    except ImportError as error:
        raise RequestException(
            "TLS impersonation requires the curl_cffi package; "
            "install it with 'pip install curl_cffi'"
        ) from error

    _CURL_API = SimpleNamespace(
        CurlOpt=CurlOpt,
        Session=Session,
        AsyncSession=AsyncSession,
        exceptions=curl_exceptions,
    )
    return _CURL_API


def _timeout_ms(timeout: float) -> int:
    return max(1, int(round(float(timeout) * 1000)))


def _resolve_entries(ip_overrides) -> list[str]:
    entries = []
    for host, port, address in ip_overrides.connection_overrides():
        if ":" in address and not address.startswith("["):
            address = f"[{address}]"
        entries.append(f"{host}:{port}:{address}")
    return entries


def _curl_options(config, ip_overrides) -> dict:
    api = _curl_api()
    options = api.CurlOpt
    curl_options = {
        options.PATH_AS_IS: 1,
        options.PROXY_SSL_VERIFYPEER: 0,
        options.PROXY_SSL_VERIFYHOST: 0,
        options.TIMEOUT_MS: _timeout_ms(config.timeout),
        options.CONNECTTIMEOUT_MS: _timeout_ms(config.timeout),
    }
    resolve = _resolve_entries(ip_overrides)
    if resolve:
        curl_options[options.RESOLVE] = resolve
    return curl_options


def _initial_target(config, headers) -> str:
    value = config.tls_impersonate
    error = get_tls_impersonate_error(value)
    if error:
        raise RequestException(error)
    if value == TLS_IMPERSONATE_AUTO:
        user_agent = headers.get("user-agent") or DEFAULT_USER_AGENT
        return tls_target_for_user_agent(user_agent)
    return value


def build_sync_session(config, *, cert, network_interface, ip_overrides, headers):
    api = _curl_api()
    target = _initial_target(config, headers)
    return api.Session(
        impersonate=target,
        default_headers=False,
        verify=False,
        trust_env=False,
        timeout=config.timeout,
        max_redirects=MAX_REDIRECTS,
        retry=0,
        headers={},
        http_version="v2tls",
        interface=network_interface or None,
        cert=cert,
        curl_options=_curl_options(config, ip_overrides),
    )


def build_async_session(
    config,
    *,
    cert,
    network_interface,
    ip_overrides,
    headers,
    proxy: str | None = None,
):
    api = _curl_api()
    target = _initial_target(config, headers)
    kwargs = {
        "impersonate": target,
        "default_headers": False,
        "verify": False,
        "trust_env": False,
        "timeout": config.timeout,
        "max_redirects": MAX_REDIRECTS,
        "retry": 0,
        "headers": {},
        "http_version": "v2tls",
        "interface": network_interface or None,
        "cert": cert,
        "curl_options": _curl_options(config, ip_overrides),
        "max_clients": max(1, config.concurrency),
    }
    if proxy:
        kwargs["proxy"] = proxy
    return api.AsyncSession(**kwargs)


def target_for_headers(config, headers, fallback_target: str) -> str:
    if config.tls_impersonate != TLS_IMPERSONATE_AUTO:
        return fallback_target
    user_agent = headers.get("user-agent") or DEFAULT_USER_AGENT
    return tls_target_for_user_agent(user_agent)


def normalize_proxy_url(proxy: str, proxy_cred: str | None) -> str:
    if not proxy.startswith(PROXY_SCHEMES):
        proxy = f"http://{proxy}"
    return add_proxy_authentication(proxy, proxy_cred)


def environment_proxy_for(url: str) -> str | None:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    try:
        if host and urllib_request.proxy_bypass(host):
            return None
        proxies = urllib_request.getproxies()
    except Exception:
        return None

    proxy = proxies.get(parsed.scheme) or proxies.get("all")
    if not proxy:
        return None
    if not proxy.startswith(PROXY_SCHEMES):
        proxy = f"http://{proxy}"
    return proxy


def select_proxy_url(
    url: str,
    *,
    proxy: str | None,
    config_proxies,
    proxy_cred: str | None,
) -> str | None:
    if proxy:
        return normalize_proxy_url(proxy, proxy_cred)
    if config_proxies:
        try:
            selected = random.choice(config_proxies)
        except IndexError:
            return None
        return normalize_proxy_url(selected, proxy_cred)
    return environment_proxy_for(url)


def update_ip_overrides(session, ip_overrides) -> None:
    api = _curl_api()
    entries = _resolve_entries(ip_overrides)
    if entries:
        session.curl_options[api.CurlOpt.RESOLVE] = entries
    else:
        session.curl_options.pop(api.CurlOpt.RESOLVE, None)


class CurlAuthState:
    """Requester-owned authentication state mapped onto curl request options."""

    def __init__(self) -> None:
        self.kind: str | None = None
        self.credential: str | None = None

    def set(self, kind: str, credential: str) -> None:
        self.kind = kind
        self.credential = credential

    def snapshot(self) -> tuple[str, str] | None:
        if self.kind is None or self.credential is None:
            return None
        return self.kind, self.credential

    def restore(self, snapshot: tuple[str, str] | None) -> None:
        if snapshot is None:
            self.kind = None
            self.credential = None
        else:
            self.kind, self.credential = snapshot

    def request_auth(self) -> tuple[str, str] | None:
        if self.kind not in ("basic", "digest", "ntlm"):
            return None
        if self.credential is None:
            return None
        user, separator, password = self.credential.partition(":")
        if not separator:
            password = ""
        return user, password

    def authorization_header(self) -> str | None:
        if self.kind in ("bearer", "jwt") and self.credential is not None:
            return f"Bearer {self.credential}"
        return None

    def http_auth_flag(self) -> int | None:
        if self.kind == "basic":
            return CURLAUTH_BASIC
        if self.kind == "digest":
            return CURLAUTH_DIGEST
        if self.kind == "ntlm":
            return CURLAUTH_NTLM
        return None

    def apply_session_options(self, session) -> None:
        api = _curl_api()
        flag = self.http_auth_flag()
        if flag is None:
            session.curl_options.pop(api.CurlOpt.HTTPAUTH, None)
        else:
            session.curl_options[api.CurlOpt.HTTPAUTH] = flag


def _is_proxy_error(exc: BaseException, curl_exceptions) -> bool:
    if isinstance(exc, curl_exceptions.ProxyError):
        return True
    if proxy_error_status(exc) is not None:
        return True
    message = str(exc).lower()
    return (
        "connect tunnel failed" in message
        or "proxy connect" in message
        or "could not connect to proxy" in message
        or "proxy handshake" in message
    )


def _format_curl_ssl_error(exc: BaseException, url: str, logger=None) -> str:
    detail = str(exc)
    lowered = detail.lower()
    api = _curl_api()

    if "self signed" in lowered or "self-signed" in lowered:
        message = (
            "SSL certificate verification failed "
            f"(self-signed certificate): {url}"
        )
    elif "certificate has expired" in lowered or "expired" in lowered:
        message = (
            "SSL certificate verification failed "
            f"(certificate expired): {url}"
        )
    elif "not yet valid" in lowered:
        message = (
            "SSL certificate verification failed "
            f"(certificate not yet valid): {url}"
        )
    elif "hostname" in lowered and "match" in lowered:
        message = (
            "SSL certificate verification failed "
            f"(hostname mismatch): {url}"
        )
    elif isinstance(exc, api.exceptions.CertificateVerifyError) or (
        "certificate verify failed" in lowered
        or "certificate problem" in lowered
    ):
        message = f"SSL certificate verification failed: {url}"
    elif "wrong version" in lowered or "unsupported protocol" in lowered:
        message = f"SSL protocol version mismatch: {url}"
    elif "handshake" in lowered:
        message = f"SSL handshake failed: {url}"
    else:
        message = f"SSL error: {detail}"

    if logger is not None:
        logger.warning(f"SSL error for {url}: {detail}")
    return message


def format_curl_error(
    exc: BaseException,
    url: str,
    *,
    proxy: str | None = None,
    logger=None,
) -> tuple[str, bool]:
    """Map a curl_cffi exception to dirsearch's error contract.

    Returns ``(message, immediate)`` where ``immediate`` requests raising
    without another retry (proxy authentication and rate-limit rejections).
    """
    api = _curl_api()
    errors = api.exceptions

    if isinstance(exc, errors.DNSError):
        return "Couldn't resolve DNS", False
    if isinstance(exc, errors.Timeout):
        return f"Request timeout: {url}", False
    if isinstance(exc, (errors.CertificateVerifyError, errors.SSLError)):
        return _format_curl_ssl_error(exc, url, logger), False
    if isinstance(exc, errors.TooManyRedirects):
        return f"Too many redirects: {url}", False
    if isinstance(exc, errors.InvalidProxyURL):
        return f"Invalid proxy URL: {proxy}", False
    if isinstance(exc, errors.InvalidURL):
        return f"Invalid URL: {url}", False

    status = proxy_error_status(exc)
    if isinstance(exc, errors.ProxyError) or _is_proxy_error(exc, errors):
        message = format_proxy_error(exc)
        return message, status in (407, 429)

    if isinstance(
        exc,
        (
            errors.IncompleteRead,
            errors.ChunkedEncodingError,
            errors.ContentDecodingError,
            errors.StreamConsumedError,
            errors.UnrewindableBodyError,
        ),
    ):
        return f"Failed to read response body: {url}", False

    if isinstance(exc, errors.ConnectionError):
        return f"Cannot connect to: {urlparse(url).netloc}", False

    return f"There was a problem in the request to: {url}", False
