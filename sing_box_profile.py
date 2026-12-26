#!/usr/bin/env python3
"""Enhance sing-box subscriptions, serve them locally, and manage autostart."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
import hashlib
from http import HTTPStatus
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPHandler, HTTPSHandler, Request, build_opener

DEFAULT_LISTEN_ADDRESS = "127.0.0.1"
DEFAULT_LISTEN_PORT = 18080
DEFAULT_USER_AGENT = "sing-box"
DEFAULT_SERVICE_NAME = "sing-box-profile-sync"
DEFAULT_MACOS_LABEL = "com.sing-box-profile.sync"
DEFAULT_CHECK_MODE = "auto"

DEFAULT_TS_STATE_DIR = "tailscale"
DEFAULT_TS_AUTH_KEY_FILE = "auth-key.txt"
DEFAULT_INTERNAL_DNS_SERVER = "192.168.1.1"

TS_TAG = "ts-ep"
TS_DNS_TAG = "DNS-TS"
TS_SUFFIX = "ts.net"
TS_CIDR = "100.64.0.0/10"
TS_CIDR6 = "fd7a:115c:a1e0::/48"

INTERNAL_DNS_TAG = "LOCAL-INTERNAL-DNS"
DIRECT_DNS_TYPES = frozenset({"udp", "tcp", "tls", "https", "quic", "h3", "local", "dhcp"})
VALID_LOG_LEVELS = frozenset({"trace", "debug", "info", "warn", "error", "fatal", "panic"})
VALID_CHECK_MODES = ("auto", "always", "never")
URLTEST_DEFAULT_INTERVAL = 3 * 60 * 1_000_000_000
URLTEST_DEFAULT_IDLE_TIMEOUT = 30 * 60 * 1_000_000_000
GO_DURATION_PART_RE = re.compile(r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)")
GO_DURATION_UNIT_NS = {
    "ns": 1,
    "us": 1_000,
    "µs": 1_000,
    "μs": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60 * 1_000_000_000,
    "h": 60 * 60 * 1_000_000_000,
}
PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
RESERVED_PROFILE_NAMES = frozenset({"health", "config"})
MACOS_HOMEBREW_SING_BOX_PATHS = ("/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box")
ANDROID_ROOT_SERVICE_DIR = Path("/data/adb/service.d")
ANDROID_ROOT_CACHE_DIR = Path("/data/adb/sing-box-profile-sync")
ANDROID_SFA_PACKAGE = "io.nekohasekai.sfa"
ANDROID_SFA_VPN_SERVICE = f"{ANDROID_SFA_PACKAGE}/.bg.VPNService"
ANDROID_SFA_VPN_ACTION = f"{ANDROID_SFA_PACKAGE}.SERVICE"
ANDROID_SFA_BOOT_RECEIVER = f"{ANDROID_SFA_PACKAGE}/{ANDROID_SFA_PACKAGE}.bg.BootReceiver"
ANDROID_SFA_SETTINGS_DB = Path(f"/data/user/0/{ANDROID_SFA_PACKAGE}/databases/settings.db")
ANDROID_SFA_AUTOSTART_SERVICE_NAME = "sing-box-autostart"
ANDROID_SFA_AUTOSTART_LOCK = Path("/data/local/tmp/sing_box_autostart.lock")
FORWARDED_SUBSCRIPTION_HEADERS = (
    ("subscription-userinfo", "Subscription-Userinfo"),
    ("profile-title", "Profile-Title"),
    ("profile-update-interval", "Profile-Update-Interval"),
    ("profile-web-page-url", "Profile-Web-Page-Url"),
    ("content-disposition", "Content-Disposition"),
)

# GUI clients abandon slow profile updates, so HTTP requests wait up to
# FRESH_WAIT_SECONDS before falling back to the last validated cached copy.
FRESH_WAIT_SECONDS = 10
FETCH_TIMEOUT_SECONDS = 30
FETCH_RETRY_DELAYS = (1, 2, 4)
PER_ADDR_CONNECT_TIMEOUT = 5.0

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_SETTINGS_FILE = SCRIPT_DIR / "settings.json"


@dataclass(frozen=True)
class TailscaleSettings:
    enabled: bool = False
    state_directory: str = DEFAULT_TS_STATE_DIR
    auth_key: str = ""
    auth_key_file: Path | None = None


@dataclass(frozen=True)
class InternalDnsSettings:
    enabled: bool = False
    server: str = DEFAULT_INTERNAL_DNS_SERVER
    domain_suffix: tuple[str, ...] = ()


@dataclass(frozen=True)
class RealIpProxySettings:
    enabled: bool = False
    domain_suffix: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileConfig:
    url: str = ""
    url_file: Path | None = None
    user_agent: str = ""
    check: str = DEFAULT_CHECK_MODE
    tailscale: TailscaleSettings = field(default_factory=TailscaleSettings)
    internal_dns: InternalDnsSettings = field(default_factory=InternalDnsSettings)
    real_ip_proxy: RealIpProxySettings = field(default_factory=RealIpProxySettings)
    local_direct: bool = False


@dataclass(frozen=True)
class AndroidDirectSettings:
    packages: tuple[str, ...] = ()
    except_domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class AppSettings:
    base_dir: Path = SCRIPT_DIR
    default_profile: str | None = None
    user_agent: str = ""
    listen: str = DEFAULT_LISTEN_ADDRESS
    port: int = DEFAULT_LISTEN_PORT
    check: str = DEFAULT_CHECK_MODE
    sing_box_bin: str = ""
    tailscale: TailscaleSettings = field(default_factory=TailscaleSettings)
    internal_dns: InternalDnsSettings = field(default_factory=InternalDnsSettings)
    real_ip_proxy: RealIpProxySettings = field(default_factory=RealIpProxySettings)
    profiles: dict[str, ProfileConfig] = field(default_factory=dict)
    android_direct: AndroidDirectSettings = field(default_factory=AndroidDirectSettings)


class ProfileNotFoundError(LookupError):
    """Raised when a requested named profile is not defined in settings."""


@dataclass(frozen=True)
class PatchOptions:
    tailscale: TailscaleSettings = field(default_factory=TailscaleSettings)
    internal_dns: InternalDnsSettings = field(default_factory=InternalDnsSettings)
    real_ip_proxy: RealIpProxySettings = field(default_factory=RealIpProxySettings)
    log_level: str | None = None
    android_direct: AndroidDirectSettings = field(default_factory=AndroidDirectSettings)
    local_direct: bool = False


def is_android() -> bool:
    return sys.platform == "android" or (
        sys.platform.startswith("linux") and bool(os.environ.get("ANDROID_ROOT"))
    )


def _is_root_posix() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def default_cache_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    if base:
        return Path(base) / "sing-box-profile-sync"
    if is_android() and _is_root_posix():
        return ANDROID_ROOT_CACHE_DIR
    return Path.home() / ".cache" / "sing-box-profile-sync"


def require_object(parent: dict[str, Any], key: str) -> dict[str, Any]:
    value = parent.setdefault(key, {})
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be a JSON object")
    return value


def require_array(parent: dict[str, Any], key: str) -> list[Any]:
    value = parent.setdefault(key, [])
    if not isinstance(value, list):
        raise ValueError(f"{key} must be a JSON array")
    return value


def replace_tagged(items: list[Any], tag: str, replacement: dict[str, Any]) -> list[Any]:
    kept = [item for item in items if not isinstance(item, dict) or item.get("tag") != tag]
    kept.append(replacement)
    return kept


def list_value(value: Any) -> list[str]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    if isinstance(value, str):
        return [value]
    return []


def validate_ip(address: str, label: str = "internal_dns.server") -> str:
    try:
        ipaddress.ip_address(address)
    except ValueError as error:
        raise ValueError(f"invalid {label} address: {address}") from error
    return address


def validate_port(value: str | int) -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535") from error
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535")
    return port


def validate_log_level(level: str | None) -> str | None:
    if level is None or level == "":
        return None
    normalized = level.strip().lower()
    if normalized not in VALID_LOG_LEVELS:
        allowed = ", ".join(sorted(VALID_LOG_LEVELS))
        raise ValueError(f"invalid log level '{level}'; expected one of: {allowed}")
    return normalized


def validate_check_mode(mode: str) -> str:
    normalized = mode.strip().lower()
    if normalized not in VALID_CHECK_MODES:
        allowed = ", ".join(VALID_CHECK_MODES)
        raise ValueError(f"invalid check mode '{mode}'; expected one of: {allowed}")
    return normalized


def parse_go_duration(value: Any) -> int | None:
    """Parse a Go time.Duration JSON value into nanoseconds; None if invalid."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not value.is_integer():
            return None
        return int(value)
    if not isinstance(value, str) or not value:
        return None
    text = value
    negative = False
    if text[0] in "+-":
        negative = text[0] == "-"
        text = text[1:]
    if text == "0":
        return 0
    if not text:
        return None
    total = Decimal(0)
    position = 0
    while position < len(text):
        match = GO_DURATION_PART_RE.match(text, position)
        if match is None:
            return None
        total += Decimal(match.group(1)) * GO_DURATION_UNIT_NS[match.group(2)]
        position = match.end()
    if negative:
        total = -total
    if total < -9_223_372_036_854_775_808 or total > 9_223_372_036_854_775_807:
        return None
    return int(total)


def _effective_urltest_duration(value: Any, default: int) -> int | None:
    if value is None:
        return default
    parsed = parse_go_duration(value)
    if parsed is None:
        return None
    return default if parsed == 0 else parsed


def _normalize_urltest_outbounds(config: dict[str, Any]) -> None:
    """Keep urltest within sing-box 1.14's interval <= idle_timeout constraint."""
    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list):
        return
    for outbound in outbounds:
        if not isinstance(outbound, dict) or outbound.get("type") != "urltest":
            continue
        interval_value = outbound.get("interval")
        interval = _effective_urltest_duration(interval_value, URLTEST_DEFAULT_INTERVAL)
        idle_timeout = _effective_urltest_duration(
            outbound.get("idle_timeout"), URLTEST_DEFAULT_IDLE_TIMEOUT
        )
        if interval is None or idle_timeout is None or interval <= idle_timeout:
            continue
        if interval_value is not None and parse_go_duration(interval_value) == interval:
            outbound["idle_timeout"] = interval_value
        else:
            # interval was omitted, zero, or otherwise replaced by the 3m default.
            outbound["idle_timeout"] = "3m"


def parse_bool_query(value: str, name: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"invalid boolean query parameter {name}={value}")


def _resolve_relative_path(raw: Any, base_dir: Path) -> Path | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("path fields in settings must be strings")
    stripped = raw.strip()
    if not stripped:
        return None
    path = Path(stripped).expanduser()
    return path if path.is_absolute() else (base_dir / path).resolve()


def _parse_string_list(raw: Any, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raise ValueError(f"{field_name} must be a list of strings")
    result: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{field_name} entries must be non-empty strings")
        result.append(item.strip())
    return tuple(dict.fromkeys(result))


def _parse_bool(raw: Any, default: bool, field_name: str) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ValueError(f"{field_name} must be a boolean")
    return raw


def _parse_string(raw: Any, default: str, field_name: str) -> str:
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} must be a string")
    return raw.strip()


def _parse_tailscale_settings(
    raw: Any,
    base_dir: Path,
    defaults: TailscaleSettings,
    prefix: str = "tailscale",
) -> TailscaleSettings:
    if raw is None:
        return defaults
    if not isinstance(raw, dict):
        raise ValueError(f"{prefix} must be a JSON object")
    auth_key_file = (
        _resolve_relative_path(raw.get("auth_key_file"), base_dir)
        if "auth_key_file" in raw
        else defaults.auth_key_file
    )
    state_dir = _parse_string(
        raw.get("state_directory"),
        defaults.state_directory,
        f"{prefix}.state_directory",
    )
    if not state_dir:
        raise ValueError(f"{prefix}.state_directory must not be empty")
    return TailscaleSettings(
        enabled=_parse_bool(raw.get("enabled"), defaults.enabled, f"{prefix}.enabled"),
        state_directory=state_dir,
        auth_key=_parse_string(raw.get("auth_key"), defaults.auth_key, f"{prefix}.auth_key"),
        auth_key_file=auth_key_file,
    )


def _parse_internal_dns_settings(
    raw: Any,
    defaults: InternalDnsSettings,
    prefix: str = "internal_dns",
) -> InternalDnsSettings:
    if raw is None:
        return defaults
    if not isinstance(raw, dict):
        raise ValueError(f"{prefix} must be a JSON object")
    enabled = _parse_bool(raw.get("enabled"), defaults.enabled, f"{prefix}.enabled")
    server = _parse_string(raw.get("server"), defaults.server, f"{prefix}.server")
    suffixes = (
        _parse_string_list(raw.get("domain_suffix"), f"{prefix}.domain_suffix")
        if "domain_suffix" in raw
        else defaults.domain_suffix
    )
    if enabled and suffixes:
        validate_ip(server, f"{prefix}.server")
    return InternalDnsSettings(enabled=enabled, server=server, domain_suffix=suffixes)


def _parse_real_ip_proxy_settings(
    raw: Any,
    defaults: RealIpProxySettings,
    prefix: str = "real_ip_proxy",
) -> RealIpProxySettings:
    if raw is None:
        return defaults
    if not isinstance(raw, dict):
        raise ValueError(f"{prefix} must be a JSON object")
    enabled = _parse_bool(raw.get("enabled"), defaults.enabled, f"{prefix}.enabled")
    suffixes = (
        _parse_string_list(raw.get("domain_suffix"), f"{prefix}.domain_suffix")
        if "domain_suffix" in raw
        else defaults.domain_suffix
    )
    return RealIpProxySettings(enabled=enabled, domain_suffix=suffixes)


def _parse_profiles(
    raw: Any,
    base_dir: Path,
    default_user_agent: str,
    default_check: str,
    default_tailscale: TailscaleSettings,
    default_internal_dns: InternalDnsSettings,
    default_real_ip_proxy: RealIpProxySettings,
) -> dict[str, ProfileConfig]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("profiles must be a JSON object")

    profiles: dict[str, ProfileConfig] = {}
    for name, entry in raw.items():
        if not isinstance(name, str) or not PROFILE_NAME_RE.fullmatch(name):
            raise ValueError(
                f"invalid profile name '{name}': use 1-64 letters, digits, '-' or '_'"
            )
        if name.lower() in RESERVED_PROFILE_NAMES:
            raise ValueError(f"profile name '{name}' is reserved")
        if not isinstance(entry, dict):
            raise ValueError(f"profiles.{name} must be a JSON object")

        prefix = f"profiles.{name}"
        sub_url = _parse_string(entry.get("url"), "", f"{prefix}.url")
        sub_file = (
            _resolve_relative_path(entry.get("url_file"), base_dir)
            if "url_file" in entry
            else None
        )
        if not sub_url and sub_file is None:
            raise ValueError(f"{prefix} must specify url or url_file")
        ua = _parse_string(entry.get("user_agent"), default_user_agent, f"{prefix}.user_agent")
        check_mode = validate_check_mode(
            _parse_string(entry.get("check"), default_check, f"{prefix}.check")
        )
        ts = _parse_tailscale_settings(
            entry.get("tailscale"),
            base_dir,
            default_tailscale,
            f"{prefix}.tailscale",
        )
        internal = _parse_internal_dns_settings(
            entry.get("internal_dns"),
            default_internal_dns,
            f"{prefix}.internal_dns",
        )
        real_ip = _parse_real_ip_proxy_settings(
            entry.get("real_ip_proxy"),
            default_real_ip_proxy,
            f"{prefix}.real_ip_proxy",
        )
        profiles[name] = ProfileConfig(
            url=sub_url,
            url_file=sub_file,
            user_agent=ua,
            check=check_mode,
            tailscale=ts,
            internal_dns=internal,
            real_ip_proxy=real_ip,
            local_direct=_parse_bool(entry.get("local_direct"), False, f"{prefix}.local_direct"),
        )
    return profiles


def _resolve_default_profile_name(
    raw: Any,
    profiles: dict[str, ProfileConfig],
) -> str | None:
    explicit = _parse_string(raw, "", "default_profile")
    if explicit:
        if explicit not in profiles:
            raise ValueError(f"default_profile '{explicit}' is not defined in profiles")
        return explicit
    if len(profiles) == 1:
        return next(iter(profiles))
    if "main" in profiles:
        return "main"
    return None


def load_settings(path: Path | None) -> AppSettings:
    if path is None:
        return AppSettings(
            base_dir=SCRIPT_DIR,
            tailscale=TailscaleSettings(auth_key_file=SCRIPT_DIR / DEFAULT_TS_AUTH_KEY_FILE),
        )

    resolved = path.resolve()
    try:
        raw_text = resolved.read_text(encoding="utf-8-sig")
    except OSError as error:
        raise RuntimeError(f"cannot read settings file {resolved}: {error}") from error

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON in settings file {resolved}: {error}") from error

    if not isinstance(data, dict):
        raise ValueError(f"settings file {resolved} must contain a JSON object")

    base_dir = resolved.parent
    user_agent = _parse_string(data.get("user_agent"), "", "user_agent")
    listen = _parse_string(data.get("listen"), DEFAULT_LISTEN_ADDRESS, "listen") or DEFAULT_LISTEN_ADDRESS
    raw_port = data.get("port", DEFAULT_LISTEN_PORT)
    if isinstance(raw_port, bool):
        raise ValueError("port must be an integer from 1 to 65535")
    try:
        port = validate_port(raw_port)
    except argparse.ArgumentTypeError as error:
        raise ValueError(str(error)) from error

    check_mode = validate_check_mode(_parse_string(data.get("check"), DEFAULT_CHECK_MODE, "check"))
    sing_box_bin = _parse_string(data.get("sing_box_bin"), "", "sing_box_bin")

    tailscale = _parse_tailscale_settings(
        data.get("tailscale"),
        base_dir,
        TailscaleSettings(auth_key_file=(base_dir / DEFAULT_TS_AUTH_KEY_FILE).resolve()),
    )
    internal_dns = _parse_internal_dns_settings(
        data.get("internal_dns"),
        InternalDnsSettings(),
    )
    real_ip_proxy = _parse_real_ip_proxy_settings(
        data.get("real_ip_proxy"),
        RealIpProxySettings(),
    )
    profiles = _parse_profiles(
        data.get("profiles"),
        base_dir,
        user_agent,
        check_mode,
        tailscale,
        internal_dns,
        real_ip_proxy,
    )
    default_profile = _resolve_default_profile_name(data.get("default_profile"), profiles)
    android = require_object(data, "android_direct")
    android_direct = AndroidDirectSettings(
        packages=_parse_string_list(android.get("packages"), "android_direct.packages"),
        except_domains=_parse_string_list(android.get("except_domains"), "android_direct.except_domains"),
    )
    if android_direct.except_domains and not android_direct.packages:
        raise ValueError("android_direct.except_domains requires android_direct.packages")

    return AppSettings(
        base_dir=base_dir,
        default_profile=default_profile,
        user_agent=user_agent,
        listen=listen,
        port=port,
        check=check_mode,
        sing_box_bin=sing_box_bin,
        tailscale=tailscale,
        internal_dns=internal_dns,
        real_ip_proxy=real_ip_proxy,
        profiles=profiles,
        android_direct=android_direct,
    )


def resolve_tailscale_auth_key(ts: TailscaleSettings) -> str:
    if ts.auth_key:
        return ts.auth_key
    if ts.auth_key_file is not None and ts.auth_key_file.is_file():
        return ts.auth_key_file.read_text(encoding="utf-8-sig").strip()
    return ""


def find_direct_tag(outbounds: list[Any]) -> str:
    candidates = [
        item["tag"]
        for item in outbounds
        if isinstance(item, dict) and item.get("type") == "direct" and item.get("tag")
    ]
    for preferred in ("Direct", "direct"):
        if preferred in candidates:
            return preferred
    if candidates:
        return candidates[0]

    used_tags = {
        item.get("tag")
        for item in outbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str)
    }
    tag = "Direct" if "Direct" not in used_tags else "LOCAL-ENHANCE-DIRECT"
    outbounds.append({"type": "direct", "tag": tag})
    return tag


def is_plain_direct_outbound(outbounds: list[Any], tag: str) -> bool:
    for item in outbounds:
        if isinstance(item, dict) and item.get("tag") == tag:
            return item.get("type") == "direct" and set(item.keys()) == {"type", "tag"}
    return False


def find_direct_dns_tag(dns_servers: list[Any], outbounds: list[Any], direct_tag: str) -> str:
    candidates = [
        item["tag"]
        for item in dns_servers
        if isinstance(item, dict)
        and item.get("tag")
        and item.get("type") not in {"fakeip", "tailscale"}
        and item.get("tag") not in {INTERNAL_DNS_TAG, TS_DNS_TAG}
    ]
    for preferred in ("DNS-DIRECT", "DNS-NODE-RESOLVER", "DNS-RESOLVER"):
        if preferred in candidates:
            return preferred
    for item in dns_servers:
        if (
            isinstance(item, dict)
            and item.get("tag") in candidates
            and item.get("detour") == direct_tag
        ):
            return item["tag"]
    for item in dns_servers:
        if (
            isinstance(item, dict)
            and item.get("tag") in candidates
            and not item.get("detour")
            and item.get("type") in DIRECT_DNS_TYPES
        ):
            return item["tag"]

    used_tags = {
        item.get("tag")
        for item in dns_servers
        if isinstance(item, dict) and isinstance(item.get("tag"), str)
    }
    tag = "LOCAL-DIRECT-DNS" if "LOCAL-DIRECT-DNS" not in used_tags else "LOCAL-ENHANCE-DIRECT-DNS"
    server_entry: dict[str, Any] = {
        "type": "udp",
        "tag": tag,
        "server": "223.5.5.5",
        "server_port": 53,
    }
    # sing-box 1.12+ typed DNS servers dial directly by default and fail at
    # runtime when detour points to a plain empty direct outbound.
    if not is_plain_direct_outbound(outbounds, direct_tag):
        server_entry["detour"] = direct_tag
    dns_servers.append(server_entry)
    return tag


def _is_managed_dns_rule(rule: Any, real_ip_suffixes: set[str]) -> bool:
    if not isinstance(rule, dict):
        return False
    if rule.get("server") in {TS_DNS_TAG, INTERNAL_DNS_TAG}:
        return True
    if not real_ip_suffixes:
        return False
    suffixes = set(list_value(rule.get("domain_suffix")))
    return (
        bool(suffixes)
        and suffixes <= real_ip_suffixes
        and rule.get("action", "route") == "route"
    )


def _is_managed_route_rule(rule: Any, internal_suffixes: set[str]) -> bool:
    if not isinstance(rule, dict):
        return False
    if rule.get("outbound") == TS_TAG:
        return True
    if not internal_suffixes:
        return False
    suffixes = set(list_value(rule.get("domain_suffix")))
    return (
        bool(suffixes)
        and suffixes <= internal_suffixes
        and rule.get("action", "route") == "route"
    )


SING_BOX_UA_MARKERS = ("sing-box", "sfm", "sfw", "sfi", "sfa")


def select_forwarded_user_agent(client_ua: str | None) -> str:
    if client_ua:
        lowered = client_ua.lower()
        if any(marker in lowered for marker in SING_BOX_UA_MARKERS):
            return client_ua
    return DEFAULT_USER_AGENT


def _tailscale_route_insertion_index(route_rules: list[Any]) -> int:
    """Return index after leading sniff/resolve actions before any route/reject rules."""
    insert_at = 0
    for index, rule in enumerate(route_rules):
        if not isinstance(rule, dict):
            break
        action = rule.get("action")
        if action in {"sniff", "resolve"}:
            insert_at = index + 1
            continue
        if action == "hijack-dns":
            continue
        break
    return insert_at


def _internal_route_insertion_index(route_rules: list[Any]) -> int:
    """Return index right after the last sniff rule so TUN traffic has domain metadata."""
    sniff_indexes = [
        index
        for index, rule in enumerate(route_rules)
        if isinstance(rule, dict) and rule.get("action") == "sniff"
    ]
    return sniff_indexes[-1] + 1 if sniff_indexes else 0


def _tun_has_ipv6(tuns: list[dict[str, Any]]) -> bool:
    for tun in tuns:
        for key in ("address", "inet6_address"):
            if any(":" in addr for addr in list_value(tun.get(key))):
                return True
    return False


def _apply_local_direct(config: dict[str, Any]) -> None:
    # Preserve the TUN's own subnet, including its virtual DNS server.
    networks = ("10.0.0.0/8", TS_CIDR, "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    for tun in config.get("inbounds", []):
        if tun.get("type") != "tun":
            continue
        excluded = list_value(tun.get("route_exclude_address"))
        blocks = [ipaddress.ip_network(n) for n in networks]
        for addr in list_value(tun.get("address")):
            subnet = ipaddress.ip_interface(addr).network
            # Keep the enclosing /16 for IPv4 and /48 for IPv6 out of the bypass list.
            keep = subnet.supernet(new_prefix=min(subnet.prefixlen, 16 if subnet.version == 4 else 48))
            remaining = []
            for block in blocks:
                if not block.overlaps(keep):
                    remaining.append(block)
                elif keep.subnet_of(block):
                    remaining.extend(block.address_exclude(keep))
            blocks = remaining
        tun["route_exclude_address"] = list(dict.fromkeys(excluded + [str(n) for n in blocks]))

    direct = find_direct_tag(require_array(config, "outbounds"))
    rules = require_array(require_object(config, "route"), "rules")
    dns = {"port": 53, "action": "hijack-dns"}
    private = {"ip_is_private": True, "action": "route", "outbound": direct}
    rest = []
    for rule in rules:
        if rule in (dns, private, {"ip_is_private": True, "outbound": direct}):
            continue
        if rule.get("action") == "sniff":
            rule.setdefault("timeout", "300ms")
        rest.append(rule)
    rules[:] = [dns, private, *rest]


def _apply_android_direct(config: dict[str, Any], settings: AndroidDirectSettings) -> None:
    if not settings.packages:
        return
    direct = find_direct_tag(require_array(config, "outbounds"))
    rules = require_array(require_object(config, "route"), "rules")
    packages = list(settings.packages)
    # System UDP must precede upstream QUIC rejection. Keep DNS and overlay routes first.
    udp = {"package_name": packages, "network": "udp", "action": "route", "outbound": direct}
    tcp: dict[str, Any] = {
        "type": "logical", "mode": "and",
        "rules": [{"package_name": packages}, {"network": "tcp"}],
        "action": "route", "outbound": direct,
    }
    if settings.except_domains:
        tcp["rules"].append({"domain": list(settings.except_domains), "invert": True})
    rules[:] = [r for r in rules if r != udp and r != tcp]
    first_policy = next(
        (i for i, r in enumerate(rules) if r.get("action") not in {"sniff", "hijack-dns", "resolve"}
         and r.get("outbound") != TS_TAG and not r.get("ip_is_private")),
        len(rules),
    )
    rules.insert(first_policy, udp)
    # TCP hostname exceptions require FakeIP metadata or a completed sniff action.
    tcp_index = max(first_policy + 1, _internal_route_insertion_index(rules))
    while tcp_index < len(rules) and rules[tcp_index].get("action") == "hijack-dns":
        tcp_index += 1
    rules.insert(tcp_index, tcp)


def enhance_config_bytes(raw: bytes, options: PatchOptions) -> bytes:
    log_level = validate_log_level(options.log_level)
    internal_active = options.internal_dns.enabled and bool(options.internal_dns.domain_suffix)
    real_ip_active = options.real_ip_proxy.enabled and bool(options.real_ip_proxy.domain_suffix)
    ts_active = options.tailscale.enabled

    if internal_active:
        validate_ip(options.internal_dns.server, "internal_dns.server")

    try:
        config = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"could not parse sing-box JSON: {error}") from error

    if not isinstance(config, dict):
        raise ValueError("the sing-box configuration root must be a JSON object")

    _normalize_urltest_outbounds(config)

    if log_level:
        require_object(config, "log")["level"] = log_level

    direct_tag: str | None = None
    outbounds: list[Any] | None = None
    if internal_active or real_ip_active:
        outbounds = require_array(config, "outbounds")
        direct_tag = find_direct_tag(outbounds)

    ts_cidrs: list[str] = []
    if ts_active:
        ep: dict[str, Any] = {
            "type": "tailscale",
            "tag": TS_TAG,
            "state_directory": options.tailscale.state_directory,
        }
        auth_key = resolve_tailscale_auth_key(options.tailscale)
        if auth_key:
            ep["auth_key"] = auth_key
        endpoints = require_array(config, "endpoints")
        config["endpoints"] = replace_tagged(endpoints, TS_TAG, ep)

        inbounds = [item for item in config.get("inbounds", []) if isinstance(item, dict)]
        tuns = [item for item in inbounds if item.get("type") == "tun"]
        ts_cidrs = [TS_CIDR]
        if _tun_has_ipv6(tuns):
            ts_cidrs.append(TS_CIDR6)
        for tun in tuns:
            if "route_exclude_address" in tun:
                tun["route_exclude_address"] = [
                    addr
                    for addr in list_value(tun["route_exclude_address"])
                    if addr not in ts_cidrs
                ]

    if ts_active or internal_active or real_ip_active:
        dns = require_object(config, "dns")
        dns_servers = require_array(dns, "servers")

        if ts_active:
            dns_servers = replace_tagged(
                dns_servers,
                TS_DNS_TAG,
                {
                    "type": "tailscale",
                    "tag": TS_DNS_TAG,
                    "endpoint": TS_TAG,
                    "accept_default_resolvers": False,
                },
            )

        if internal_active:
            assert outbounds is not None and direct_tag is not None
            internal_server: dict[str, Any] = {
                "type": "udp",
                "tag": INTERNAL_DNS_TAG,
                "server": options.internal_dns.server,
            }
            if not is_plain_direct_outbound(outbounds, direct_tag):
                internal_server["detour"] = direct_tag
            dns_servers = replace_tagged(dns_servers, INTERNAL_DNS_TAG, internal_server)

        direct_dns_tag: str | None = None
        if real_ip_active:
            assert outbounds is not None and direct_tag is not None
            direct_dns_tag = find_direct_dns_tag(dns_servers, outbounds, direct_tag)

        dns["servers"] = dns_servers

        real_ip_suffix_set = set(options.real_ip_proxy.domain_suffix) if real_ip_active else set()
        dns_rules = [
            rule
            for rule in require_array(dns, "rules")
            if not _is_managed_dns_rule(rule, real_ip_suffix_set)
        ]
        new_dns_rules: list[dict[str, Any]] = []
        if ts_active:
            new_dns_rules.append(
                {
                    "domain_suffix": [TS_SUFFIX],
                    "action": "route",
                    "server": TS_DNS_TAG,
                }
            )
        if internal_active:
            new_dns_rules.append(
                {
                    "domain_suffix": list(options.internal_dns.domain_suffix),
                    "action": "route",
                    "server": INTERNAL_DNS_TAG,
                    "disable_cache": True,
                }
            )
        if real_ip_active:
            assert direct_dns_tag is not None
            new_dns_rules.append(
                {
                    "domain_suffix": list(options.real_ip_proxy.domain_suffix),
                    "action": "route",
                    "server": direct_dns_tag,
                }
            )
        dns["rules"] = new_dns_rules + dns_rules

    if ts_active or internal_active:
        route = require_object(config, "route")
        internal_suffix_set = (
            set(options.internal_dns.domain_suffix) if internal_active else set()
        )
        route_rules = [
            rule
            for rule in require_array(route, "rules")
            if not _is_managed_route_rule(rule, internal_suffix_set)
        ]
        ts_index: int | None = None
        if ts_active:
            ts_index = _tailscale_route_insertion_index(route_rules)
            route_rules.insert(
                ts_index,
                {
                    "ip_cidr": ts_cidrs,
                    "action": "route",
                    "outbound": TS_TAG,
                },
            )
        if internal_active:
            assert direct_tag is not None
            internal_index = _internal_route_insertion_index(route_rules)
            if ts_index is not None and internal_index == ts_index:
                internal_index = ts_index + 1
            route_rules.insert(
                internal_index,
                {
                    "domain_suffix": list(options.internal_dns.domain_suffix),
                    "action": "route",
                    "outbound": direct_tag,
                },
            )
        route["rules"] = route_rules

    if options.local_direct and not ts_active:
        _apply_local_direct(config)
    _apply_android_direct(config, options.android_direct)
    rendered = json.dumps(config, ensure_ascii=False, indent=2) + "\n"
    return rendered.encode("utf-8")


def atomic_write_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp creates mode 0600 on POSIX; on Windows it inherits the user ACL.
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
        os.replace(temporary_name, path)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def is_http_url(value: str) -> bool:
    parsed = urlsplit(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def normalize_subscription_url(raw: str) -> str:
    value = raw.strip()
    markdown_link = re.fullmatch(r"\[(https?://[^\]\r\n]+)\]\((https?://[^)\r\n]+)\)", value)
    if markdown_link:
        label_url, target_url = markdown_link.groups()
        if label_url != target_url:
            raise ValueError("Markdown link label and target contain different URLs")
        value = target_url
    if not is_http_url(value):
        raise ValueError("use a raw HTTP(S) URL, not surrounding Markdown or other text")
    return value


def _fallback_profile(settings: AppSettings) -> ProfileConfig:
    return ProfileConfig(
        user_agent=settings.user_agent,
        check=settings.check,
        tailscale=settings.tailscale,
        internal_dns=settings.internal_dns,
        real_ip_proxy=settings.real_ip_proxy,
    )


def resolve_profile(
    settings: AppSettings,
    profile_name: str | None,
    *,
    allow_fallback: bool = False,
) -> ProfileConfig:
    target = profile_name if profile_name is not None else settings.default_profile
    if target is None:
        if allow_fallback:
            return _fallback_profile(settings)
        raise ProfileNotFoundError("no default profile is configured")
    profile = settings.profiles.get(target)
    if profile is None:
        raise ProfileNotFoundError(f"unknown profile: {target}")
    return profile


def resolve_subscription_url(
    profile: ProfileConfig,
    explicit_url: str | None = None,
    explicit_file: Path | None = None,
) -> str:
    if explicit_file is not None:
        try:
            raw = explicit_file.read_text(encoding="utf-8-sig")
        except OSError as error:
            raise RuntimeError(f"cannot read source URL file {explicit_file}: {error}") from error
        return normalize_subscription_url(raw)
    if explicit_url:
        return normalize_subscription_url(explicit_url)
    if profile.url:
        return normalize_subscription_url(profile.url)
    if profile.url_file is not None:
        try:
            raw = profile.url_file.read_text(encoding="utf-8-sig")
        except OSError as error:
            raise RuntimeError(
                f"cannot read subscription URL file {profile.url_file}: {error}"
            ) from error
        return normalize_subscription_url(raw)
    raise RuntimeError("no subscription URL configured in profiles or command-line arguments")


def validate_has_subscription_source(
    settings: AppSettings,
    explicit_url: str | None = None,
    explicit_file: Path | None = None,
) -> None:
    if explicit_url or explicit_file is not None:
        resolve_subscription_url(_fallback_profile(settings), explicit_url, explicit_file)
        return
    if not settings.profiles:
        raise RuntimeError("no profiles configured in settings.json and no source URL provided")
    errors: list[str] = []
    for name, profile in settings.profiles.items():
        try:
            resolve_subscription_url(profile)
            return
        except (RuntimeError, ValueError) as error:
            errors.append(f"profiles.{name}: {error}")
    raise RuntimeError("; ".join(errors))


def _interleave_addrinfos(infos: list[Any]) -> list[Any]:
    """Order IPv4 and IPv6 candidates alternately with IPv4 first to avoid dead-IPv6 stalls."""
    v4 = [info for info in infos if info[0] == socket.AF_INET]
    v6 = [info for info in infos if info[0] == socket.AF_INET6]
    other = [info for info in infos if info[0] not in (socket.AF_INET, socket.AF_INET6)]
    ordered: list[Any] = []
    for idx in range(max(len(v4), len(v6))):
        if idx < len(v4):
            ordered.append(v4[idx])
        if idx < len(v6):
            ordered.append(v6[idx])
    ordered.extend(other)
    return ordered


def _create_connection_bounded(
    address: tuple[str, int],
    timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    host, port = address
    if timeout is socket._GLOBAL_DEFAULT_TIMEOUT:
        timeout = socket.getdefaulttimeout()
    deadline = time.monotonic() + timeout if timeout is not None else None

    infos = _interleave_addrinfos(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
    if not infos:
        raise OSError("getaddrinfo returns an empty list")

    last_error: OSError | None = None
    for index, (af, socktype, proto, _, sa) in enumerate(infos):
        remaining = None
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                last_error = TimeoutError("timed out")
                break
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            has_more = index + 1 < len(infos)
            if remaining is not None:
                attempt_timeout = min(remaining, PER_ADDR_CONNECT_TIMEOUT) if has_more else remaining
                sock.settimeout(attempt_timeout)
            elif timeout is not None:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            if deadline is not None:
                sock.settimeout(max(0.1, deadline - time.monotonic()))
            return sock
        except OSError as error:
            last_error = error
            if sock is not None:
                sock.close()

    assert last_error is not None
    raise last_error


class _BoundedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = _create_connection_bounded


class _BoundedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = _create_connection_bounded


class _BoundedHTTPHandler(HTTPHandler):
    def http_open(self, req: Request) -> Any:
        return self.do_open(_BoundedHTTPConnection, req)


class _BoundedHTTPSHandler(HTTPSHandler):
    def https_open(self, req: Request) -> Any:
        return self.do_open(_BoundedHTTPSConnection, req, context=self._context)


class FetchedSubscription(bytes):
    """Subscription body bytes carrying whitelisted upstream response headers."""

    headers: dict[str, str]

    def __new__(cls, data: bytes, headers: dict[str, str] | None = None) -> FetchedSubscription:
        obj = super().__new__(cls, data)
        obj.headers = dict(headers) if headers else {}
        return obj


@dataclass(frozen=True)
class SubscriptionPayload:
    content: bytes
    headers: dict[str, str] = field(default_factory=dict)


def extract_forwarded_headers(raw_headers: Any) -> dict[str, str]:
    if raw_headers is None:
        return {}
    lowered: dict[str, str] = {}
    items = raw_headers.items() if hasattr(raw_headers, "items") else ()
    for key, value in items:
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        cleaned = value.strip()
        if not cleaned or "\r" in cleaned or "\n" in cleaned:
            continue
        lowered[key.lower()] = cleaned
    forwarded: dict[str, str] = {}
    for lower_name, canonical_name in FORWARDED_SUBSCRIPTION_HEADERS:
        if lower_name in lowered:
            forwarded[canonical_name] = lowered[lower_name]
    return forwarded


def fetch_subscription(
    url: str,
    user_agent: str,
    timeout: float = FETCH_TIMEOUT_SECONDS,
    retry_delays: tuple[float, ...] = FETCH_RETRY_DELAYS,
) -> FetchedSubscription:
    if not is_http_url(url):
        raise ValueError("subscription URL must use http or https")

    deadline = time.monotonic() + timeout
    remaining = timeout
    last_error = "unknown error"

    for attempt in range(len(retry_delays) + 1):
        # A fresh opener picks up OS system proxy changes between attempts.
        request = Request(url, headers={"User-Agent": user_agent})
        try:
            opener = build_opener(_BoundedHTTPHandler(), _BoundedHTTPSHandler())
            with opener.open(request, timeout=remaining) as response:
                body = response.read()
                headers = extract_forwarded_headers(getattr(response, "headers", None))
                return FetchedSubscription(body, headers=headers)
        except HTTPError as error:
            last_error = f"HTTP {error.code}"
            if error.code != 429 and 400 <= error.code < 500:
                break
        except URLError as error:
            last_error = f"network error: {error.reason}"
        except (TimeoutError, OSError) as error:
            last_error = f"network error: {error}"

        if attempt == len(retry_delays):
            break
        delay = retry_delays[attempt]
        if time.monotonic() + delay >= deadline:
            break
        time.sleep(delay)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

    raise RuntimeError(f"could not download subscription ({last_error})")


class SingBoxValidator:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._verified_bins: set[str] = set()
        self._logged_missing = False

    def find_binary(self, explicit: str | None = None) -> str | None:
        candidate = explicit or os.environ.get("SING_BOX_BIN") or shutil.which("sing-box")
        if candidate:
            return candidate
        if sys.platform == "darwin":
            for path in MACOS_HOMEBREW_SING_BOX_PATHS:
                if os.access(path, os.X_OK):
                    return path
        return None

    def _ensure_valid_binary(self, candidate: str) -> None:
        with self._lock:
            if candidate in self._verified_bins:
                return
        try:
            version_result = subprocess.run(
                [candidate, "version"],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as error:
            raise RuntimeError(f"failed to execute sing-box binary {candidate}: {error}") from error
        combined = (version_result.stdout or "") + (version_result.stderr or "")
        if "sing-box version" not in combined:
            raise RuntimeError(f"{candidate} does not appear to be the sing-box command-line core")
        with self._lock:
            self._verified_bins.add(candidate)

    def check_bytes(
        self,
        content: bytes,
        mode: str,
        explicit_bin: str | None = None,
        logger: Logger | None = None,
    ) -> bool:
        mode = validate_check_mode(mode)
        if mode == "never":
            return False

        candidate = self.find_binary(explicit_bin)
        if not candidate:
            if mode == "always":
                raise RuntimeError("sing-box CLI was not found; install sing-box or set --sing-box")
            with self._lock:
                should_log = not self._logged_missing
                self._logged_missing = True
            if should_log and logger is not None:
                logger.log("sing-box CLI not found; skipping config validation (check=auto)")
            return False

        self._ensure_valid_binary(candidate)
        with tempfile.TemporaryDirectory(prefix="sing-box-check-") as temp_dir:
            temp_path = Path(temp_dir) / "config.json"
            temp_path.write_bytes(content)
            result = subprocess.run(
                [candidate, "check", "-c", str(temp_path)],
                capture_output=True,
                text=True,
                check=False,
            )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            suffix = f": {detail}" if detail else f" (exit code {result.returncode})"
            raise RuntimeError(f"sing-box check failed{suffix}")
        return True


class Logger:
    def __init__(self, log_file: Path | None) -> None:
        self._lock = threading.Lock()
        self._log_file = log_file

    def log(self, message: str) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{timestamp}] {message}\n"
        with self._lock:
            if self._log_file is not None:
                try:
                    self._log_file.parent.mkdir(parents=True, exist_ok=True)
                    with self._log_file.open("a", encoding="utf-8") as stream:
                        stream.write(line)
                except OSError:
                    pass
                return
            if sys.stderr is not None:
                try:
                    sys.stderr.write(line)
                    sys.stderr.flush()
                except OSError:
                    pass


@dataclass(frozen=True)
class CliOverrides:
    source_url: str | None = None
    source_file: Path | None = None
    user_agent: str | None = None
    check: str | None = None
    sing_box_bin: str | None = None
    tailscale_enabled: bool | None = None
    tailscale_state_dir: str | None = None
    internal_dns_enabled: bool | None = None
    internal_dns_server: str | None = None
    real_ip_proxy_enabled: bool | None = None
    log_level: str | None = None


@dataclass(frozen=True)
class RequestOverrides:
    profile_name: str | None = None
    user_agent: str = DEFAULT_USER_AGENT
    tailscale_enabled: bool | None = None
    internal_dns_enabled: bool | None = None
    real_ip_proxy_enabled: bool | None = None
    log_level: str | None = None


def build_effective_request(
    settings: AppSettings,
    cli: CliOverrides,
    req: RequestOverrides,
) -> tuple[str, str, PatchOptions, str, str | None]:
    has_cli_source = bool(cli.source_url or cli.source_file is not None)
    profile = resolve_profile(
        settings,
        req.profile_name,
        allow_fallback=has_cli_source and req.profile_name is None,
    )
    url = resolve_subscription_url(profile, cli.source_url, cli.source_file)
    user_agent = cli.user_agent or profile.user_agent or req.user_agent or DEFAULT_USER_AGENT

    ts_enabled = profile.tailscale.enabled
    if cli.tailscale_enabled is not None:
        ts_enabled = cli.tailscale_enabled
    if req.tailscale_enabled is not None:
        ts_enabled = req.tailscale_enabled

    ts_state_dir = cli.tailscale_state_dir or profile.tailscale.state_directory
    tailscale = TailscaleSettings(
        enabled=ts_enabled,
        state_directory=ts_state_dir,
        auth_key=profile.tailscale.auth_key,
        auth_key_file=profile.tailscale.auth_key_file,
    )

    internal_enabled = profile.internal_dns.enabled
    if cli.internal_dns_enabled is not None:
        internal_enabled = cli.internal_dns_enabled
    if req.internal_dns_enabled is not None:
        internal_enabled = req.internal_dns_enabled
    internal_server = cli.internal_dns_server or profile.internal_dns.server
    internal_dns = InternalDnsSettings(
        enabled=internal_enabled,
        server=internal_server,
        domain_suffix=profile.internal_dns.domain_suffix,
    )

    real_ip_enabled = profile.real_ip_proxy.enabled
    if cli.real_ip_proxy_enabled is not None:
        real_ip_enabled = cli.real_ip_proxy_enabled
    if req.real_ip_proxy_enabled is not None:
        real_ip_enabled = req.real_ip_proxy_enabled
    real_ip_proxy = RealIpProxySettings(
        enabled=real_ip_enabled,
        domain_suffix=profile.real_ip_proxy.domain_suffix,
    )

    log_level = validate_log_level(req.log_level if req.log_level is not None else cli.log_level)
    options = PatchOptions(
        tailscale=tailscale,
        internal_dns=internal_dns,
        real_ip_proxy=real_ip_proxy,
        log_level=log_level,
        android_direct=settings.android_direct,
        local_direct=profile.local_direct,
    )

    check_mode = validate_check_mode(cli.check or profile.check)
    sing_box_bin = cli.sing_box_bin or settings.sing_box_bin or None
    return url, user_agent, options, check_mode, sing_box_bin


def compute_cache_key(url: str, user_agent: str, options: PatchOptions) -> str:
    auth_key = resolve_tailscale_auth_key(options.tailscale)
    auth_key_digest = hashlib.sha256(auth_key.encode("utf-8")).hexdigest()[:16] if auth_key else ""
    payload = {
        "url": url,
        "user_agent": user_agent,
        "log_level": options.log_level,
        "tailscale": {
            "enabled": options.tailscale.enabled,
            "state_directory": options.tailscale.state_directory,
            "auth_key_digest": auth_key_digest,
        },
        "internal_dns": {
            "enabled": options.internal_dns.enabled,
            "server": options.internal_dns.server,
            "domain_suffix": list(options.internal_dns.domain_suffix),
        },
        "real_ip_proxy": {
            "enabled": options.real_ip_proxy.enabled,
            "domain_suffix": list(options.real_ip_proxy.domain_suffix),
        },
    }
    if options.local_direct:
        payload["local_direct"] = True
    if options.android_direct.packages:
        payload["android_direct"] = {
            "packages": options.android_direct.packages,
            "except_domains": options.android_direct.except_domains,
        }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


class Generation:
    def __init__(self) -> None:
        self.finished = threading.Event()
        self.content: bytes | None = None
        self.headers: dict[str, str] = {}
        self.error: Exception | None = None


class Generator:
    """Runs at most one fetch/enhance/check job per cache key concurrently."""

    def __init__(
        self,
        settings_path: Path | None,
        cli_overrides: CliOverrides,
        cache_dir: Path,
        logger: Logger,
        validator: SingBoxValidator | None = None,
    ) -> None:
        self._settings_path = settings_path
        self._cli_overrides = cli_overrides
        self._cache_dir = cache_dir
        self._logger = logger
        self._validator = validator or SingBoxValidator()
        self._lock = threading.Lock()
        self._in_flight: dict[str, Generation] = {}

    def _cache_path(self, cache_key: str) -> Path:
        return self._cache_dir / f"config-{cache_key}.json"

    def _cache_headers_path(self, cache_key: str) -> Path:
        return self._cache_dir / f"config-{cache_key}.headers.json"

    def _load_cache(self, cache_key: str) -> SubscriptionPayload | None:
        try:
            content = self._cache_path(cache_key).read_bytes()
        except OSError:
            return None
        headers: dict[str, str] = {}
        try:
            raw_meta = self._cache_headers_path(cache_key).read_text(encoding="utf-8")
            parsed_meta = json.loads(raw_meta)
            if isinstance(parsed_meta, dict):
                headers = extract_forwarded_headers(parsed_meta)
        except (OSError, ValueError):
            headers = {}
        return SubscriptionPayload(content=content, headers=headers)

    def _store_cache(
        self,
        cache_key: str,
        content: bytes,
        headers: dict[str, str] | None = None,
    ) -> None:
        atomic_write_bytes(self._cache_path(cache_key), content)
        headers_path = self._cache_headers_path(cache_key)
        clean_headers = extract_forwarded_headers(headers)
        if clean_headers:
            encoded = json.dumps(clean_headers, sort_keys=True, ensure_ascii=False).encode("utf-8")
            atomic_write_bytes(headers_path, encoded)
        else:
            try:
                headers_path.unlink()
            except FileNotFoundError:
                pass

    def _start(
        self,
        cache_key: str,
        url: str,
        user_agent: str,
        options: PatchOptions,
        check_mode: str,
        sing_box_bin: str | None,
    ) -> Generation:
        with self._lock:
            existing = self._in_flight.get(cache_key)
            if existing is not None:
                return existing
            generation = Generation()
            self._in_flight[cache_key] = generation
            threading.Thread(
                target=self._run,
                args=(cache_key, generation, url, user_agent, options, check_mode, sing_box_bin),
                daemon=True,
            ).start()
            return generation

    def _run(
        self,
        cache_key: str,
        generation: Generation,
        url: str,
        user_agent: str,
        options: PatchOptions,
        check_mode: str,
        sing_box_bin: str | None,
    ) -> None:
        try:
            raw = fetch_subscription(url, user_agent)
            forwarded_headers = extract_forwarded_headers(getattr(raw, "headers", None))
            content = enhance_config_bytes(raw, options)
            self._validator.check_bytes(content, check_mode, sing_box_bin, self._logger)
            try:
                self._store_cache(cache_key, content, forwarded_headers)
            except OSError as error:
                self._logger.log(f"could not save cached config: {error}")
            generation.headers = forwarded_headers
            generation.content = content
        except Exception as error:
            generation.error = error
            self._logger.log(f"generation failed: {error}")
        finally:
            with self._lock:
                self._in_flight.pop(cache_key, None)
            generation.finished.set()

    def response_for_request(self, req: RequestOverrides) -> SubscriptionPayload:
        settings = load_settings(self._settings_path)
        url, user_agent, options, check_mode, sing_box_bin = build_effective_request(
            settings,
            self._cli_overrides,
            req,
        )
        cache_key = compute_cache_key(url, user_agent, options)
        generation = self._start(cache_key, url, user_agent, options, check_mode, sing_box_bin)
        generation.finished.wait(FRESH_WAIT_SECONDS)
        if generation.content is not None:
            return SubscriptionPayload(content=generation.content, headers=dict(generation.headers))
        cached = self._load_cache(cache_key)
        if cached is not None:
            reason = "generation failed" if generation.error else "generation is still running"
            self._logger.log(f"serving cached config: {reason}")
            return cached
        generation.finished.wait()
        if generation.content is None:
            raise RuntimeError(str(generation.error or "no configuration is available"))
        return SubscriptionPayload(content=generation.content, headers=dict(generation.headers))

    def config_for_request(self, req: RequestOverrides) -> bytes:
        return self.response_for_request(req).content


class LocalSubscriptionServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


def parse_profile_path(path: str) -> str | None:
    if path in {"/", "/config.json"}:
        return None
    trimmed = path.strip("/")
    if not trimmed or "/" in trimmed:
        raise ProfileNotFoundError(f"unknown path: {path}")
    if trimmed.endswith(".json"):
        trimmed = trimmed[:-5]
    if not PROFILE_NAME_RE.fullmatch(trimmed) or trimmed.lower() in RESERVED_PROFILE_NAMES:
        raise ProfileNotFoundError(f"unknown path: {path}")
    return trimmed


def parse_request_overrides(
    query_string: str,
    user_agent: str,
    profile_name: str | None = None,
) -> RequestOverrides:
    params = parse_qs(query_string)

    def opt_bool(name: str) -> bool | None:
        values = params.get(name)
        if not values:
            return None
        return parse_bool_query(values[0], name)

    log_values = params.get("log")
    log_level = validate_log_level(log_values[0]) if log_values else None
    return RequestOverrides(
        profile_name=profile_name,
        user_agent=select_forwarded_user_agent(user_agent),
        tailscale_enabled=opt_bool("ts"),
        internal_dns_enabled=opt_bool("internal"),
        real_ip_proxy_enabled=opt_bool("real_ip"),
        log_level=log_level,
    )


def make_handler(generator: Generator, logger: Logger) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "sing-box-profile/3"

        def handle(self) -> None:
            try:
                super().handle()
            except ConnectionError:
                logger.log(f"{self.address_string()} - client disconnected before response")

        def _handle_subscription(self, *, head_only: bool) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/health":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            try:
                profile_name = parse_profile_path(path)
            except ProfileNotFoundError:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            try:
                req = parse_request_overrides(
                    parsed.query,
                    self.headers.get("User-Agent", DEFAULT_USER_AGENT),
                    profile_name=profile_name,
                )
            except ValueError as error:
                self.send_error(HTTPStatus.BAD_REQUEST, str(error))
                return
            try:
                payload = generator.response_for_request(req)
            except ProfileNotFoundError:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            except (RuntimeError, ValueError) as error:
                logger.log(f"{self.address_string()} - request failed: {error}")
                self.send_error(HTTPStatus.BAD_GATEWAY, "subscription generation failed")
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload.content)))
            self.send_header("Cache-Control", "no-store")
            for header_name, header_value in payload.headers.items():
                self.send_header(header_name, header_value)
            self.end_headers()
            if not head_only:
                self.wfile.write(payload.content)

        def do_GET(self) -> None:
            self._handle_subscription(head_only=False)

        def do_HEAD(self) -> None:
            self._handle_subscription(head_only=True)

        def log_message(self, format: str, *args: Any) -> None:
            logger.log(f"{self.address_string()} - {format % args}")

    return Handler


def _discover_settings_path(explicit: str | None) -> Path | None:
    if explicit:
        path = Path(explicit).resolve()
        if not path.is_file():
            raise RuntimeError(f"settings file does not exist: {path}")
        return path
    return DEFAULT_SETTINGS_FILE if DEFAULT_SETTINGS_FILE.is_file() else None


def _cli_overrides_from_args(args: argparse.Namespace) -> CliOverrides:
    source_file = Path(args.source_file).resolve() if getattr(args, "source_file", None) else None
    return CliOverrides(
        source_url=getattr(args, "source_url", None),
        source_file=source_file,
        user_agent=getattr(args, "user_agent", None),
        check=getattr(args, "check", None),
        sing_box_bin=getattr(args, "sing_box", None),
        tailscale_enabled=getattr(args, "tailscale", None),
        tailscale_state_dir=getattr(args, "tailscale_state_dir", None),
        internal_dns_enabled=getattr(args, "internal_dns", None),
        internal_dns_server=getattr(args, "lab_dns", None),
        real_ip_proxy_enabled=getattr(args, "real_ip_proxy", None),
        log_level=getattr(args, "log_level", None),
    )


def command_enhance(args: argparse.Namespace) -> int:
    if args.source == args.output:
        raise ValueError("SOURCE and OUTPUT must be different files")

    settings_path = _discover_settings_path(args.settings)
    settings = load_settings(settings_path)
    cli = _cli_overrides_from_args(args)
    req = RequestOverrides(
        profile_name=args.profile,
        user_agent=args.user_agent or settings.user_agent or DEFAULT_USER_AGENT,
    )

    # Resolve patch options without requiring a subscription URL when SOURCE is a local file.
    _, user_agent, options, check_mode, sing_box_bin = build_effective_request(
        settings,
        CliOverrides(
            source_url="https://placeholder.invalid/" if not is_http_url(args.source) else args.source,
            user_agent=cli.user_agent,
            check=cli.check,
            sing_box_bin=cli.sing_box_bin,
            tailscale_enabled=cli.tailscale_enabled,
            tailscale_state_dir=cli.tailscale_state_dir,
            internal_dns_enabled=cli.internal_dns_enabled,
            internal_dns_server=cli.internal_dns_server,
            real_ip_proxy_enabled=cli.real_ip_proxy_enabled,
            log_level=cli.log_level,
        ),
        req,
    )
    if args.check is None and not args.sing_box:
        # In enhance mode, check only when requested or configured to "always".
        if check_mode == "auto":
            check_mode = "never"
    elif args.sing_box and args.check is None:
        check_mode = "always"

    if is_http_url(args.source):
        raw = fetch_subscription(args.source, user_agent)
    else:
        source_path = Path(args.source)
        try:
            raw = source_path.read_bytes()
        except OSError as error:
            raise RuntimeError(f"cannot read source {source_path}: {error}") from error

    rendered = enhance_config_bytes(raw, options)
    validator = SingBoxValidator()
    validator.check_bytes(rendered, check_mode, sing_box_bin)

    if args.output == "-":
        sys.stdout.buffer.write(rendered)
        sys.stdout.buffer.flush()
        return 0

    output_path = Path(args.output)
    atomic_write_bytes(output_path, rendered)
    if not args.quiet and os.environ.get("QUIET") != "1" and sys.stderr is not None:
        print(f"Generated {output_path}", file=sys.stderr)
    return 0


def format_subscription_endpoints(settings: AppSettings, listen: str, port: int) -> str:
    base = f"http://{listen}:{port}"
    if not settings.profiles:
        return f"{base}/"
    urls = ", ".join(f"{base}/{name}" for name in settings.profiles)
    if settings.default_profile:
        if len(settings.profiles) == 1:
            return f"{urls} (default: {base}/)"
        return f"{urls} (default: {base}/ -> {settings.default_profile})"
    return urls


def command_serve(args: argparse.Namespace) -> int:
    settings_path = _discover_settings_path(args.settings)
    settings = load_settings(settings_path)
    cli = _cli_overrides_from_args(args)

    # Validate source configuration early so misconfigured startups fail fast.
    validate_has_subscription_source(settings, cli.source_url, cli.source_file)

    listen = args.listen or settings.listen
    port = args.port if args.port is not None else settings.port
    cache_dir = Path(args.cache_dir) if args.cache_dir else default_cache_dir()
    log_file = Path(args.log_file) if args.log_file else None
    logger = Logger(log_file)
    generator = Generator(
        settings_path=settings_path,
        cli_overrides=cli,
        cache_dir=cache_dir,
        logger=logger,
    )

    try:
        server = LocalSubscriptionServer(
            (listen, port),
            make_handler(generator, logger),
        )
    except OSError as error:
        logger.log(f"failed to bind http://{listen}:{port}: {error}")
        raise RuntimeError(f"failed to bind http://{listen}:{port}: {error}") from error

    logger.log(f"Local subscriptions: {format_subscription_endpoints(settings, listen, port)}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _windows_pythonw_executable() -> Path:
    executable = Path(sys.executable).resolve()
    pythonw = executable.with_name("pythonw.exe")
    return pythonw if pythonw.is_file() else executable


def _validate_no_quotes(value: str, label: str) -> str:
    if any(ch in value for ch in ('"', "\r", "\n")):
        raise ValueError(f"{label} must not contain double quotes or newlines")
    return value


def _build_service_serve_args(
    script_path: Path,
    settings_path: Path | None,
    source_file: Path | None,
    listen: str,
    port: int,
    log_file: Path,
) -> list[str]:
    argv = [str(script_path), "serve"]
    if settings_path is not None:
        argv.extend(["--settings", str(settings_path)])
    if source_file is not None:
        argv.extend(["--source-file", str(source_file)])
    argv.extend(["--listen", listen, "--port", str(port), "--log-file", str(log_file)])
    return argv


def _install_windows_service(
    service_name: str,
    serve_args: list[str],
    working_dir: Path,
    listen: str,
    port: int,
    endpoints_summary: str,
    force: bool,
    start_now: bool,
) -> int:
    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if not powershell:
        raise RuntimeError("Windows PowerShell was not found")

    python_exe = _windows_pythonw_executable()
    _validate_no_quotes(str(python_exe), "Python path")
    for item in serve_args:
        _validate_no_quotes(item, "Service argument")

    task_arguments = " ".join(f'"{item}"' if (" " in item or "\\" in item) else item for item in serve_args)
    ps_script = """
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TaskName,
    [Parameter(Mandatory)][string]$PythonExe,
    [Parameter(Mandatory)][string]$TaskArguments,
    [Parameter(Mandatory)][string]$WorkingDirectory,
    [Parameter(Mandatory)][string]$LocalUrl,
    [Parameter(Mandatory)][string]$ListenAddress,
    [Parameter(Mandatory)][int]$ListenPort,
    [switch]$Force,
    [switch]$StartNow
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask -and -not $Force) {
    throw "Scheduled task '$TaskName' already exists. Use --force to replace it."
}

if ($existingTask -and $Force) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $stopDeadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $stopDeadline) {
        $current = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if (-not $current -or $current.State -ne 'Running') {
            break
        }
        Start-Sleep -Milliseconds 100
    }
    $portDeadline = (Get-Date).AddSeconds(2)
    while ((Get-Date) -lt $portDeadline) {
        $listener = Get-NetTCPConnection -LocalAddress $ListenAddress -LocalPort $ListenPort -State Listen -ErrorAction SilentlyContinue
        if (-not $listener) {
            break
        }
        Start-Sleep -Milliseconds 100
    }
}

$userId = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $PythonExe -Argument $TaskArguments -WorkingDirectory $WorkingDirectory
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $userId
$principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
$task = New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Serve the enhanced local sing-box subscription at user logon.'

Register-ScheduledTask -TaskName $TaskName -InputObject $task -Force | Out-Null

if ($StartNow) {
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 1
}

$registeredTask = Get-ScheduledTask -TaskName $TaskName
[pscustomobject]@{
    TaskName = $registeredTask.TaskName
    State = $registeredTask.State.ToString()
    User = $userId
    LocalSubscription = $LocalUrl
    Executable = $PythonExe
} | Format-List
"""
    with tempfile.TemporaryDirectory(prefix="sing-box-install-") as temp_dir:
        ps_file = Path(temp_dir) / "install.ps1"
        ps_file.write_text(ps_script, encoding="utf-8")
        command = [
            powershell,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps_file),
            "-TaskName",
            service_name,
            "-PythonExe",
            str(python_exe),
            "-TaskArguments",
            task_arguments,
            "-WorkingDirectory",
            str(working_dir),
            "-LocalUrl",
            endpoints_summary,
            "-ListenAddress",
            listen,
            "-ListenPort",
            str(port),
        ]
        if force:
            command.append("-Force")
        if start_now:
            command.append("-StartNow")
        result = subprocess.run(command, check=False)
        return result.returncode


def _uninstall_windows_service(service_name: str) -> int:
    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if not powershell:
        raise RuntimeError("Windows PowerShell was not found")

    ps_script = """
param([Parameter(Mandatory)][string]$TaskName)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Output "Scheduled task '$TaskName' is not installed."
    exit 0
}
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Output "Removed scheduled task '$TaskName'."
"""
    with tempfile.TemporaryDirectory(prefix="sing-box-uninstall-") as temp_dir:
        ps_file = Path(temp_dir) / "uninstall.ps1"
        ps_file.write_text(ps_script, encoding="utf-8")
        result = subprocess.run(
            [
                powershell,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ps_file),
                "-TaskName",
                service_name,
            ],
            check=False,
        )
        return result.returncode


def _macos_launch_agent_path(label: str) -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"


def _macos_bootout_and_wait(uid: int, label: str) -> None:
    target = f"gui/{uid}/{label}"
    check = subprocess.run(["launchctl", "print", target], capture_output=True, check=False)
    if check.returncode != 0:
        return
    subprocess.run(["launchctl", "bootout", target], capture_output=True, check=False)
    # bootout returns before launchd finishes unloading; bootstrapping inside
    # that window fails with "Input/output error".
    for _ in range(40):
        probe = subprocess.run(["launchctl", "print", target], capture_output=True, check=False)
        if probe.returncode != 0:
            break
        time.sleep(0.25)


def build_macos_plist_bytes(
    label: str,
    python_exe: Path,
    serve_args: list[str],
    working_dir: Path,
    log_file: Path,
) -> bytes:
    payload = {
        "Label": label,
        "ProgramArguments": [str(python_exe), *serve_args],
        "WorkingDirectory": str(working_dir),
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(log_file),
        "StandardErrorPath": str(log_file),
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML)


def _install_macos_service(
    label: str,
    serve_args: list[str],
    working_dir: Path,
    endpoints_summary: str,
    log_file: Path,
    force: bool,
    start_now: bool,
) -> int:
    plist_path = _macos_launch_agent_path(label)
    if plist_path.exists() and not force:
        raise RuntimeError(f"LaunchAgent '{label}' already exists. Use --force to replace it.")

    log_file.parent.mkdir(parents=True, exist_ok=True)
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    python_exe = Path(sys.executable).resolve()
    plist_bytes = build_macos_plist_bytes(label, python_exe, serve_args, working_dir, log_file)
    atomic_write_bytes(plist_path, plist_bytes)

    uid = os.getuid()
    _macos_bootout_and_wait(uid, label)
    if start_now:
        result = subprocess.run(
            ["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(f"launchctl bootstrap failed: {detail}")

    print(f"Installed LaunchAgent {label}: {endpoints_summary}")
    return 0


def _uninstall_macos_service(label: str) -> int:
    uid = os.getuid()
    _macos_bootout_and_wait(uid, label)
    plist_path = _macos_launch_agent_path(label)
    if plist_path.exists():
        plist_path.unlink()
    print(f"Removed LaunchAgent {label}")
    return 0


def _linux_unit_path(service_name: str) -> Path:
    config_home = os.environ.get("XDG_CONFIG_HOME")
    base = Path(config_home) if config_home else Path.home() / ".config"
    return base / "systemd" / "user" / f"{service_name}.service"


def _systemd_quote(arg: str) -> str:
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"' if any(ch.isspace() or ch in '"\\' for ch in arg) else arg


def build_linux_systemd_unit(
    python_exe: Path,
    serve_args: list[str],
    working_dir: Path,
) -> str:
    exec_start = " ".join(_systemd_quote(part) for part in [str(python_exe), *serve_args])
    return "\n".join(
        [
            "[Unit]",
            "Description=Local sing-box subscription enhancer",
            "After=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"WorkingDirectory={_systemd_quote(str(working_dir))}",
            f"ExecStart={exec_start}",
            "Restart=on-failure",
            "RestartSec=3",
            "",
            "[Install]",
            "WantedBy=default.target",
            "",
        ]
    )


def _install_linux_service(
    service_name: str,
    serve_args: list[str],
    working_dir: Path,
    endpoints_summary: str,
    log_file: Path,
    force: bool,
    start_now: bool,
) -> int:
    if not shutil.which("systemctl"):
        raise RuntimeError("systemctl was not found")

    unit_path = _linux_unit_path(service_name)
    if unit_path.exists() and not force:
        raise RuntimeError(f"systemd user unit '{service_name}' already exists. Use --force to replace it.")

    log_file.parent.mkdir(parents=True, exist_ok=True)
    python_exe = Path(sys.executable).resolve()
    unit_content = build_linux_systemd_unit(python_exe, serve_args, working_dir).encode("utf-8")
    atomic_write_bytes(unit_path, unit_content)

    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    enable_cmd = ["systemctl", "--user", "enable"]
    if start_now:
        enable_cmd.append("--now")
    enable_cmd.append(f"{service_name}.service")
    subprocess.run(enable_cmd, check=True)
    if start_now and force:
        subprocess.run(["systemctl", "--user", "restart", f"{service_name}.service"], check=True)

    print(f"Installed systemd user unit {service_name}.service: {endpoints_summary}")
    return 0


def _uninstall_linux_service(service_name: str) -> int:
    unit_path = _linux_unit_path(service_name)
    if shutil.which("systemctl"):
        subprocess.run(
            ["systemctl", "--user", "disable", "--now", f"{service_name}.service"],
            capture_output=True,
            check=False,
        )
    if unit_path.exists():
        unit_path.unlink()
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, check=False)
    print(f"Removed systemd user unit {service_name}.service")
    return 0


def _android_service_backend() -> tuple[str, Path]:
    if _is_root_posix() and (
        ANDROID_ROOT_SERVICE_DIR.is_dir() or ANDROID_ROOT_SERVICE_DIR.parent.is_dir()
    ):
        return "root", ANDROID_ROOT_SERVICE_DIR
    prefix = os.environ.get("PREFIX", "")
    home = Path.home()
    if "com.termux" in prefix or str(home).startswith("/data/data/com.termux"):
        return "termux", home / ".termux" / "boot"
    raise RuntimeError(
        "Android service installation requires root (/data/adb/service.d) or Termux"
    )


def _extract_serve_arg_value(serve_args: list[str], flag: str) -> str | None:
    for index, part in enumerate(serve_args):
        if part == flag and index + 1 < len(serve_args):
            return serve_args[index + 1]
        if part.startswith(f"{flag}="):
            return part.split("=", 1)[1]
    return None


def build_android_service_script(
    backend: str,
    python_exe: Path,
    serve_args: list[str],
    working_dir: Path,
    pid_file: Path,
) -> str:
    shebang = "#!/system/bin/sh" if backend == "root" else "#!/data/data/com.termux/files/usr/bin/sh"
    quoted_cmd = " ".join(shlex.quote(part) for part in [str(python_exe), *serve_args])
    quoted_dir = shlex.quote(str(working_dir))
    quoted_pid = shlex.quote(str(pid_file))
    quoted_pid_dir = shlex.quote(str(pid_file.parent))
    log_file = _extract_serve_arg_value(serve_args, "--log-file")
    log_dir = str(PurePosixPath(log_file).parent) if log_file else None
    output_redirect = f">>{shlex.quote(log_file)} 2>&1" if log_file else ">/dev/null 2>&1"

    def launch_lines(indent: str = "") -> list[str]:
        body: list[str] = [f"{indent}mkdir -p {quoted_pid_dir}"]
        if backend == "root":
            body.append(f"{indent}chmod 700 {quoted_pid_dir} 2>/dev/null || true")
        if log_dir and log_dir != str(pid_file.parent):
            body.append(f"{indent}mkdir -p {shlex.quote(log_dir)}")
        body.extend(
            [
                f"{indent}if [ -f {quoted_pid} ]; then",
                f"{indent}    old_pid=$(cat {quoted_pid} 2>/dev/null)",
                f'{indent}    if [ -n "$old_pid" ] && grep -qa sing_box_profile.py "/proc/$old_pid/cmdline" 2>/dev/null; then',
                f'{indent}        kill "$old_pid" 2>/dev/null || true',
                f"{indent}        sleep 1",
                f"{indent}    fi",
                f"{indent}fi",
                f"{indent}cd {quoted_dir} || exit 1",
                f"{indent}{quoted_cmd} </dev/null {output_redirect} &",
                f"{indent}echo $! > {quoted_pid}",
            ]
        )
        return body

    if backend == "root":
        # Wait in a background subshell until both boot completes and required paths
        # (such as Termux Python in CE storage after first unlock) become accessible.
        wait_checks = [
            '[ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]',
            f"[ ! -x {shlex.quote(str(python_exe))} ]",
            f"[ ! -d {quoted_dir} ]",
        ]
        readable_paths: list[str] = []
        if serve_args and not serve_args[0].startswith("-"):
            readable_paths.append(serve_args[0])
        for flag in ("--settings", "--source-file"):
            value = _extract_serve_arg_value(serve_args, flag)
            if value:
                readable_paths.append(value)
        for path in dict.fromkeys(readable_paths):
            wait_checks.append(f"[ ! -r {shlex.quote(path)} ]")

        lines = [shebang, "("]
        for idx, check in enumerate(wait_checks):
            prefix = "    while " if idx == 0 else "        || "
            suffix = "; do" if idx == len(wait_checks) - 1 else " \\"
            lines.append(f"{prefix}{check}{suffix}")
        lines.extend(
            [
                "        sleep 2",
                "    done",
                *launch_lines("    "),
                ") </dev/null >/dev/null 2>&1 &",
                "",
            ]
        )
        return "\n".join(lines)

    lines = [
        shebang,
        "command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock",
        *launch_lines(),
        "",
    ]
    return "\n".join(lines)


def build_android_sfa_autostart_script(
    python_exe: Path,
    port: int,
    log_file: Path,
    lock_file: Path = ANDROID_SFA_AUTOSTART_LOCK,
    settings_db: Path = ANDROID_SFA_SETTINGS_DB,
) -> str:
    port_hex = f"{port:04X}"
    quoted_python = shlex.quote(str(python_exe))
    quoted_log = shlex.quote(str(log_file))
    quoted_log_dir = shlex.quote(str(log_file.parent))
    quoted_lock = shlex.quote(str(lock_file))
    quoted_db = shlex.quote(str(settings_db))
    quoted_pkg = shlex.quote(ANDROID_SFA_PACKAGE)
    quoted_action = shlex.quote(ANDROID_SFA_VPN_ACTION)
    quoted_svc = shlex.quote(ANDROID_SFA_VPN_SERVICE)
    py_read_flag = (
        "import sqlite3, sys; "
        "p = sys.argv[1]; "
        "con = sqlite3.connect(f'file:{p}?mode=ro', uri=True); "
        "r = con.execute('SELECT value FROM KeyValueEntity WHERE key=?', ('started_by_user',)).fetchone(); "
        "con.close(); "
        "print('1' if r and r[0] == b'\\x01' else '0')"
    )
    quoted_py_code = shlex.quote(py_read_flag)

    lines = [
        "#!/system/bin/sh",
        f"LOG={quoted_log}",
        f"LOCK={quoted_lock}",
        "",
        "log() {",
        f"    mkdir -p {quoted_log_dir} 2>/dev/null || true",
        '    printf \'[%s] %s\\n\' "$(date \'+%Y-%m-%d %H:%M:%S\')" "$*" >> "$LOG"',
        "}",
        "",
        "acquire_lock() {",
        "    if [ -x /data/adb/ksu/bin/busybox ]; then",
        "        /data/adb/ksu/bin/busybox flock -n 9 9>&9",
        "    elif [ -x /data/adb/magisk/busybox ]; then",
        "        /data/adb/magisk/busybox flock -n 9 9>&9",
        "    elif command -v flock >/dev/null 2>&1; then",
        "        flock -n 9 9>&9",
        "    else",
        "        return 0",
        "    fi",
        "}",
        "",
        "is_vpn_running() {",
        '    dumpsys vpn_management 2>/dev/null | grep -Fq "sessionId=sing-box"',
        "}",
        "",
        "cleanup_stale_iptables() {",
        "    for bin in /system/bin/iptables /system/bin/ip6tables; do",
        '        [ -x "$bin" ] || continue',
        "        for tbl in nat mangle filter raw; do",
        '            "$bin" -w -t "$tbl" -S 2>/dev/null | grep -i \'sing-box\' | while IFS= read -r rule; do',
        '                case "$rule" in',
        "                    -A\\ *)",
        '                        del_rule="${rule#-A }"',
        '                        "$bin" -w -t "$tbl" -D $del_rule 2>/dev/null || true',
        "                        ;;",
        "                esac",
        "            done",
        '            "$bin" -w -t "$tbl" -S 2>/dev/null | awk \'/^-N / && tolower($2) ~ /sing-box/ {print $2}\' | while IFS= read -r chain; do',
        '                "$bin" -w -t "$tbl" -F "$chain" 2>/dev/null || true',
        '                "$bin" -w -t "$tbl" -X "$chain" 2>/dev/null || true',
        "            done",
        "        done",
        "    done",
        "}",
        "",
        "(",
        '    exec 9>"$LOCK"',
        "    acquire_lock || exit 0",
        "",
        '    while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] \\',
        f"        || [ ! -x {quoted_python} ] \\",
        f"        || [ ! -r {quoted_db} ]; do",
        "        sleep 2",
        "    done",
        "",
        "    i=0",
        '    while [ "$i" -lt 15 ]; do',
        f'        if grep -Eq ":{port_hex}[[:space:]]+[0-9A-F]+:0000[[:space:]]+0A[[:space:]]" /proc/net/tcp /proc/net/tcp6 2>/dev/null; then',
        "            break",
        "        fi",
        "        sleep 1",
        "        i=$((i + 1))",
        "    done",
        "",
        "    if is_vpn_running; then",
        '        log "already running (sessionId=sing-box), skip"',
        "        exit 0",
        "    fi",
        "",
        f"    should_start=$({quoted_python} -c {quoted_py_code} {quoted_db} 2>/dev/null || echo 0)",
        '    if [ "$should_start" != "1" ]; then',
        '        log "started_by_user=$should_start, skip autostart"',
        "        exit 0",
        "    fi",
        "",
        f"    cmd appops set {quoted_pkg} ACTIVATE_VPN allow 2>/dev/null || true",
        f"    cmd appops set {quoted_pkg} ESTABLISH_VPN_SERVICE allow 2>/dev/null || true",
        "",
        "    for attempt in 1 2 3; do",
        "        if is_vpn_running; then",
        '            log "running on attempt $attempt"',
        "            exit 0",
        "        fi",
        "        cleanup_stale_iptables",
        f'        log "attempt $attempt: starting {ANDROID_SFA_VPN_SERVICE}"',
        f"        am start-foreground-service -a {quoted_action} -n {quoted_svc} >/dev/null 2>&1 || true",
        "        sleep 6",
        "        if is_vpn_running; then",
        '            log "started successfully on attempt $attempt"',
        "            exit 0",
        "        fi",
        "    done",
        '    log "failed to confirm sessionId=sing-box after 3 attempts"',
        ") </dev/null >/dev/null 2>&1 &",
        "",
    ]
    return "\n".join(lines)


def _android_sfa_installed() -> bool:
    return ANDROID_SFA_SETTINGS_DB.parent.parent.is_dir()


def _set_android_component_state(component: str, enabled: bool) -> None:
    action = "enable" if enabled else "disable"
    try:
        subprocess.run(["pm", action, component], capture_output=True, check=False)
    except OSError:
        pass


def _set_android_selinux_context(path: Path, context: str = "u:object_r:adb_data_file:s0") -> None:
    try:
        subprocess.run(["chcon", context, str(path)], capture_output=True, check=False)
    except OSError:
        pass


def _pid_matches_service(pid: int) -> bool:
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return b"sing_box_profile.py" in cmdline


def _stop_android_service(pid_file: Path) -> None:
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pid = None
        if pid is not None and _pid_matches_service(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and _pid_matches_service(pid):
                time.sleep(0.1)
            if _pid_matches_service(pid):
                try:
                    os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                except OSError:
                    pass
        try:
            pid_file.unlink()
        except OSError:
            pass


def _validate_service_filename(service_name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", service_name):
        raise ValueError(f"invalid service name '{service_name}'")
    return service_name


def _install_android_service(
    service_name: str,
    serve_args: list[str],
    working_dir: Path,
    endpoints_summary: str,
    log_file: Path,
    force: bool,
    start_now: bool,
    port: int = DEFAULT_LISTEN_PORT,
    sfa_autostart: bool | None = None,
) -> int:
    _validate_service_filename(service_name)
    backend, service_dir = _android_service_backend()
    if sfa_autostart is True and backend != "root":
        raise RuntimeError("--sfa-autostart requires Android root (/data/adb/service.d)")
    install_sfa = (
        backend == "root"
        and (sfa_autostart is True or (sfa_autostart is None and _android_sfa_installed()))
    )
    script_path = service_dir / f"{service_name}.sh"
    if script_path.exists() and not force:
        raise RuntimeError(
            f"Android service script '{script_path}' already exists. Use --force to replace it."
        )
    autostart_script_path = service_dir / f"{ANDROID_SFA_AUTOSTART_SERVICE_NAME}.sh"
    if install_sfa and autostart_script_path.exists() and not force:
        raise RuntimeError(
            f"Android SFA autostart script '{autostart_script_path}' already exists. "
            "Use --force to replace it."
        )

    cache_dir = default_cache_dir()
    cache_dir.mkdir(parents=True, exist_ok=True)
    if backend == "root":
        os.chmod(cache_dir, 0o700)
    log_file.parent.mkdir(parents=True, exist_ok=True)

    pid_file = cache_dir / f"{service_name}.pid"
    # Keep the un-dereferenced executable path (e.g. Termux's python3 symlink) so
    # minor Python upgrades do not break the generated boot script.
    python_exe = Path(os.path.abspath(sys.executable))
    script_bytes = build_android_service_script(
        backend=backend,
        python_exe=python_exe,
        serve_args=serve_args,
        working_dir=working_dir,
        pid_file=pid_file,
    ).encode("utf-8")
    atomic_write_bytes(script_path, script_bytes)
    os.chmod(script_path, 0o755)
    if backend == "root":
        _set_android_selinux_context(script_path)

    if install_sfa:
        autostart_log = cache_dir / "autostart.log"
        autostart_bytes = build_android_sfa_autostart_script(
            python_exe=python_exe,
            port=port,
            log_file=autostart_log,
        ).encode("utf-8")
        atomic_write_bytes(autostart_script_path, autostart_bytes)
        os.chmod(autostart_script_path, 0o755)
        _set_android_selinux_context(autostart_script_path)
        _set_android_component_state(ANDROID_SFA_BOOT_RECEIVER, enabled=False)

    if start_now:
        _stop_android_service(pid_file)
        proc = subprocess.Popen(
            [str(python_exe), *serve_args],
            cwd=str(working_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        atomic_write_bytes(pid_file, f"{proc.pid}\n".encode("utf-8"))
        time.sleep(0.5)
        if proc.poll() is not None:
            raise RuntimeError(
                f"service exited immediately with code {proc.returncode}; check {log_file}"
            )
        if install_sfa:
            subprocess.Popen(
                ["/system/bin/sh", str(autostart_script_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )

    print(f"Installed Android service ({backend}) {script_path}: {endpoints_summary}")
    if install_sfa:
        print(
            f"Installed Android SFA autostart {autostart_script_path} "
            f"(disabled {ANDROID_SFA_BOOT_RECEIVER})"
        )
    return 0


def _uninstall_android_service(service_name: str) -> int:
    _validate_service_filename(service_name)
    backend, service_dir = _android_service_backend()
    pid_file = default_cache_dir() / f"{service_name}.pid"
    _stop_android_service(pid_file)
    script_path = service_dir / f"{service_name}.sh"
    if script_path.exists():
        script_path.unlink()
    print(f"Removed Android service ({backend}) {script_path}")
    if backend == "root":
        autostart_path = service_dir / f"{ANDROID_SFA_AUTOSTART_SERVICE_NAME}.sh"
        if autostart_path.exists():
            autostart_path.unlink()
            _set_android_component_state(ANDROID_SFA_BOOT_RECEIVER, enabled=True)
            print(f"Removed Android SFA autostart {autostart_path}")
    return 0


def _default_service_identifier() -> str:
    return DEFAULT_MACOS_LABEL if sys.platform == "darwin" else DEFAULT_SERVICE_NAME


def command_install_service(args: argparse.Namespace) -> int:
    settings_path = _discover_settings_path(args.settings)
    settings = load_settings(settings_path)
    source_file = Path(args.source_file).resolve() if args.source_file else None
    if source_file is not None and not source_file.is_file():
        raise RuntimeError(f"subscription URL file does not exist: {source_file}")
    validate_has_subscription_source(settings, explicit_file=source_file)

    listen = args.listen or settings.listen
    port = args.port if args.port is not None else settings.port
    script_path = Path(__file__).resolve()
    log_file = Path(args.log_file).resolve() if args.log_file else default_cache_dir() / "sync.log"
    serve_args = _build_service_serve_args(
        script_path=script_path,
        settings_path=settings_path,
        source_file=source_file,
        listen=listen,
        port=port,
        log_file=log_file,
    )
    service_name = args.name or _default_service_identifier()
    start_now = not args.no_start
    endpoints_summary = format_subscription_endpoints(settings, listen, port)

    if os.name == "nt":
        return _install_windows_service(
            service_name=service_name,
            serve_args=serve_args,
            working_dir=script_path.parent,
            listen=listen,
            port=port,
            endpoints_summary=endpoints_summary,
            force=args.force,
            start_now=start_now,
        )
    if sys.platform == "darwin":
        return _install_macos_service(
            label=service_name,
            serve_args=serve_args,
            working_dir=script_path.parent,
            endpoints_summary=endpoints_summary,
            log_file=log_file,
            force=args.force,
            start_now=start_now,
        )
    if is_android():
        return _install_android_service(
            service_name=service_name,
            serve_args=serve_args,
            working_dir=script_path.parent,
            endpoints_summary=endpoints_summary,
            log_file=log_file,
            force=args.force,
            start_now=start_now,
            port=port,
            sfa_autostart=args.sfa_autostart,
        )
    if args.sfa_autostart is True:
        raise RuntimeError("--sfa-autostart is only supported on Android (root)")
    if sys.platform.startswith("linux"):
        return _install_linux_service(
            service_name=service_name,
            serve_args=serve_args,
            working_dir=script_path.parent,
            endpoints_summary=endpoints_summary,
            log_file=log_file,
            force=args.force,
            start_now=start_now,
        )
    raise RuntimeError(f"unsupported platform for service installation: {sys.platform}")


def command_uninstall_service(args: argparse.Namespace) -> int:
    service_name = args.name or _default_service_identifier()
    if os.name == "nt":
        return _uninstall_windows_service(service_name)
    if sys.platform == "darwin":
        return _uninstall_macos_service(service_name)
    if is_android():
        return _uninstall_android_service(service_name)
    if sys.platform.startswith("linux"):
        return _uninstall_linux_service(service_name)
    raise RuntimeError(f"unsupported platform for service uninstallation: {sys.platform}")


def _add_feature_override_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--settings",
        metavar="FILE",
        help="Path to settings JSON (defaults to settings.json next to this script if present)",
    )
    parser.add_argument(
        "--tailscale",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable Tailscale endpoint patching",
    )
    parser.add_argument(
        "--tailscale-state-dir",
        metavar="PATH",
        help="Override Tailscale endpoint state_directory",
    )
    parser.add_argument(
        "--internal-dns",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable internal DNS and direct route patching",
    )
    parser.add_argument(
        "--lab-dns",
        metavar="IP",
        help="Override internal DNS server IP",
    )
    parser.add_argument(
        "--real-ip-proxy",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable pre-fakeip real-IP DNS rules",
    )
    parser.add_argument(
        "--check",
        nargs="?",
        const="always",
        choices=VALID_CHECK_MODES,
        default=None,
        help="sing-box check mode: auto, always, or never (flag without value means always)",
    )
    parser.add_argument(
        "--sing-box",
        metavar="PATH",
        help="Explicit path to sing-box CLI binary",
    )
    parser.add_argument(
        "--user-agent",
        help="Override User-Agent sent to upstream subscription",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Enhance sing-box subscriptions with configurable Tailscale, internal DNS, "
            "and real-IP rules; serve them locally; or manage cross-platform autostart."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    enhance = subparsers.add_parser("enhance", help="Generate an enhanced sing-box JSON profile")
    enhance.add_argument("source", metavar="SOURCE", help="Local JSON file or HTTP(S) URL")
    enhance.add_argument("output", metavar="OUTPUT", help="Output file path, or '-' for stdout")
    _add_feature_override_args(enhance)
    enhance.add_argument("--profile", metavar="NAME", help="Use a named profile from settings.json")
    enhance.add_argument("--log-level", help="Override sing-box log.level")
    enhance.add_argument("-q", "--quiet", action="store_true", help="Suppress output message")
    enhance.set_defaults(handler=command_enhance)

    serve = subparsers.add_parser("serve", help="Serve the enhanced subscription over local HTTP")
    source_group = serve.add_mutually_exclusive_group()
    source_group.add_argument("source_url", nargs="?", metavar="SOURCE_URL", help="Upstream URL")
    source_group.add_argument("--source-file", metavar="FILE", help="File containing upstream URL")
    _add_feature_override_args(serve)
    serve.add_argument("--listen", help="Override listen address")
    serve.add_argument("--port", type=validate_port, help="Override listen port")
    serve.add_argument("--cache-dir", metavar="DIR", help="Override cache directory")
    serve.add_argument("--log-file", metavar="FILE", help="Append logs to FILE instead of stderr")
    serve.set_defaults(handler=command_serve)

    install = subparsers.add_parser(
        "install-service",
        help="Install and start user autostart service (Windows/macOS/Linux/Android)",
    )
    install.add_argument("--settings", metavar="FILE", help="Path to settings JSON")
    install.add_argument("--source-file", metavar="FILE", help="Optional upstream URL file override")
    install.add_argument("--name", help="Service / task / LaunchAgent identifier")
    install.add_argument("--listen", help="Override listen address")
    install.add_argument("--port", type=validate_port, help="Override listen port")
    install.add_argument("--log-file", metavar="FILE", help="Override service log file path")
    install.add_argument("--force", action="store_true", help="Replace an existing service")
    install.add_argument("--no-start", action="store_true", help="Register without starting immediately")
    install.add_argument(
        "--sfa-autostart",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Android root only: install SFA VPN boot script, clean stale iptables chains "
            "before start, and disable SFA BootReceiver (default: auto when SFA is installed)"
        ),
    )
    install.set_defaults(handler=command_install_service)

    uninstall = subparsers.add_parser(
        "uninstall-service",
        help="Stop and remove the user autostart service (Windows/macOS/Linux/Android)",
    )
    uninstall.add_argument("--name", help="Service / task / LaunchAgent identifier")
    uninstall.set_defaults(handler=command_uninstall_service)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ValueError, RuntimeError, ProfileNotFoundError, subprocess.CalledProcessError) as error:
        if sys.stderr is not None:
            print(f"{Path(sys.argv[0]).name}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
