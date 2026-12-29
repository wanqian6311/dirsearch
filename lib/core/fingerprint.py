"""Browser-like HTTP request fingerprint profiles shared by all scan backends."""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType

from lib.core.structures import CaseInsensitiveDict

CHROME_VERSION = "136.0.0.0"
CHROME_MAJOR = CHROME_VERSION.split(".", 1)[0]

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    f"Chrome/{CHROME_VERSION} Safari/537.36"
)

CHROMIUM_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "image/avif,image/webp,image/apng,*/*;q=0.8,"
    "application/signed-exchange;v=b3;q=0.7"
)
BROWSER_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

# Keep to encodings every bundled HTTP stack can decode without optional codecs.
ACCEPT_ENCODING = "gzip, deflate"

# Only Chromium-family browsers emit client hints by default. When random user
# agents draw from mixed browser families, static Chromium hints are removed so
# they never contradict a Firefox or Safari User-Agent.
CLIENT_HINT_HEADERS = frozenset({
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-model",
    "sec-ch-ua-wow64",
})

_PROFILE_MANAGED_HEADERS = CLIENT_HINT_HEADERS | {
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "upgrade-insecure-requests",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
}

_CHROME_MAJOR_RE = re.compile(r"Chrome/(\d+)")
_EDGE_RE = re.compile(r"Edg/(\d+)")
_OPERA_RE = re.compile(r"OPR/(\d+)")
_FIREFOX_RE = re.compile(r"Firefox/(\d+)")
_SAFARI_RE = re.compile(r"Version/[\d.]+.*Safari/")


def is_client_hint_header(name: str) -> bool:
    lowered = name.lower()
    return lowered in CLIENT_HINT_HEADERS or lowered.startswith("sec-ch-ua-")


def _platform_hint(user_agent: str) -> tuple[str, str]:
    if "Android" in user_agent:
        return '"Android"', "?1" if "Mobile" in user_agent else "?0"
    if "iPhone" in user_agent or "iPad" in user_agent:
        return '"iOS"', "?1"
    if "Windows NT" in user_agent:
        return '"Windows"', "?0"
    if "Macintosh" in user_agent or "Mac OS X" in user_agent:
        return '"macOS"', "?0"
    return '"Linux"', "?0"


def _chromium_headers(
    user_agent: str, brand: str, major: str, *, chromium_major: str | None = None,
) -> dict[str, str]:
    platform, mobile = _platform_hint(user_agent)
    # Ordered to mirror Chromium navigation header order on the wire.
    return {
        "sec-ch-ua": (
            f'"Chromium";v="{chromium_major or major}", '
            f'"{brand}";v="{major}", "Not_A Brand";v="99"'
        ),
        "sec-ch-ua-mobile": mobile,
        "sec-ch-ua-platform": platform,
        "upgrade-insecure-requests": "1",
        "user-agent": user_agent,
        "accept": CHROMIUM_ACCEPT,
        "sec-fetch-site": "none",
        "sec-fetch-mode": "navigate",
        "sec-fetch-user": "?1",
        "sec-fetch-dest": "document",
        "accept-encoding": ACCEPT_ENCODING,
        "accept-language": "en-US,en;q=0.9",
    }


def profile_for_user_agent(user_agent: str) -> dict[str, str] | None:
    """Return headers consistent with a browser UA, or None for custom tokens."""
    if match := _EDGE_RE.search(user_agent):
        return _chromium_headers(user_agent, "Microsoft Edge", match.group(1))
    if match := _OPERA_RE.search(user_agent):
        chrome_match = _CHROME_MAJOR_RE.search(user_agent)
        return _chromium_headers(
            user_agent,
            "Opera",
            match.group(1),
            chromium_major=chrome_match.group(1) if chrome_match else None,
        )
    if "Chromium/" not in user_agent:
        if match := _CHROME_MAJOR_RE.search(user_agent):
            return _chromium_headers(user_agent, "Google Chrome", match.group(1))
    if _FIREFOX_RE.search(user_agent):
        return {
            "user-agent": user_agent,
            "accept": BROWSER_ACCEPT,
            "accept-language": "en-US,en;q=0.5",
            "accept-encoding": ACCEPT_ENCODING,
            "upgrade-insecure-requests": "1",
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
        }
    if _SAFARI_RE.search(user_agent):
        return {
            "user-agent": user_agent,
            "accept": BROWSER_ACCEPT,
            "accept-language": "en-US,en;q=0.9",
            "accept-encoding": ACCEPT_ENCODING,
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
        }
    return None


DEFAULT_BROWSER_HEADERS = MappingProxyType(
    _chromium_headers(DEFAULT_USER_AGENT, "Google Chrome", CHROME_MAJOR)
)


def headers_for_random_user_agent(
    base_headers: Mapping[str, str],
    user_agent: str,
) -> CaseInsensitiveDict:
    """Apply a random UA and matching hints without mutating base headers.

    Headers explicitly customized by the user (values different from the default
    profile) are preserved. Unrecognized/custom UA tokens still replace the
    User-Agent while leaving the remaining headers untouched.
    """
    result = CaseInsensitiveDict(base_headers)
    profile = profile_for_user_agent(user_agent)
    if profile is None:
        result["user-agent"] = user_agent
        return result

    for name in _PROFILE_MANAGED_HEADERS:
        if name not in result or result[name] == DEFAULT_BROWSER_HEADERS.get(name):
            result.pop(name, None)
    for name, value in profile.items():
        if name not in result:
            result[name] = value
    result["user-agent"] = user_agent
    return result

# curl_cffi impersonation targets aligned with the browser families in the
# bundled User-Agent pool. "auto" selects one per request from the effective UA.
CHROME_TLS_TARGET = "chrome136"
FIREFOX_TLS_TARGET = "firefox144"
SAFARI_TLS_TARGET = "safari184"

TLS_IMPERSONATE_AUTO = "auto"
TLS_IMPERSONATE_OFF_VALUES = frozenset({"", "none", "off", "false", "0"})
TLS_IMPERSONATE_ALIASES = {
    "chrome": CHROME_TLS_TARGET,
    "chromium": CHROME_TLS_TARGET,
    "edge": CHROME_TLS_TARGET,
    "opera": CHROME_TLS_TARGET,
    "firefox": FIREFOX_TLS_TARGET,
    "safari": SAFARI_TLS_TARGET,
}


def normalize_tls_impersonate(value: str | None) -> str | None:
    """Normalize a CLI/config TLS impersonation value, or None when disabled."""
    if value is None:
        return None

    normalized = str(value).strip().lower()
    if normalized in TLS_IMPERSONATE_OFF_VALUES:
        return None
    if normalized == TLS_IMPERSONATE_AUTO:
        return TLS_IMPERSONATE_AUTO
    return TLS_IMPERSONATE_ALIASES.get(normalized, normalized)


def tls_target_for_user_agent(user_agent: str) -> str:
    """Pick the closest curl_cffi target for a User-Agent browser family."""
    if _FIREFOX_RE.search(user_agent):
        return FIREFOX_TLS_TARGET
    if _SAFARI_RE.search(user_agent):
        return SAFARI_TLS_TARGET
    return CHROME_TLS_TARGET


def available_tls_impersonate_targets() -> tuple[str, ...]:
    """Return installed curl_cffi browser targets, or an empty tuple."""
    try:
        from curl_cffi.requests import BrowserType
    except ImportError:
        return ()
    return tuple(browser.value for browser in BrowserType)


def get_tls_impersonate_error(value: str | None) -> str | None:
    """Validate an explicit or automatic TLS impersonation request."""
    normalized = normalize_tls_impersonate(value)
    if normalized is None:
        return None

    targets = available_tls_impersonate_targets()
    if not targets:
        return (
            "TLS impersonation requires the curl_cffi package; "
            "install it with 'pip install curl_cffi'"
        )

    if normalized == TLS_IMPERSONATE_AUTO:
        missing = [
            target
            for target in (
                CHROME_TLS_TARGET,
                FIREFOX_TLS_TARGET,
                SAFARI_TLS_TARGET,
            )
            if target not in targets
        ]
        if missing:
            return (
                "Installed curl_cffi does not provide the browser targets "
                "required by 'auto': " + ", ".join(missing)
            )
        return None

    if normalized not in targets:
        return (
            f"Unsupported TLS impersonation target: {value}. Use 'auto', "
            f"a browser family alias (chrome, firefox, safari), or a "
            f"curl_cffi target such as {CHROME_TLS_TARGET}"
        )
    return None

