#!/usr/bin/env python3
"""Enhance sing-box subscriptions, serve them locally, and install autostart."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

DEFAULT_LAB_DNS = "192.168.1.1"
DEFAULT_LISTEN_ADDRESS = "127.0.0.1"
DEFAULT_LISTEN_PORT = 18080
DEFAULT_USER_AGENT = "sing-box"
DEFAULT_TASK_NAME = "sing-box-profile-sync"

# Managed domain rules injected on top of the upstream subscription.
INTERNAL_DNS_TAG = "LOCAL-INTERNAL-DNS"
INTERNAL_DIRECT_DOMAIN_SUFFIXES = ["lab.example", "office.example"]
REAL_IP_PROXY_DOMAIN_SUFFIXES = ["awswaf.com"]

# sing-box Desktop abandons slow profile updates, so /config.json waits up to
# FRESH_WAIT_SECONDS before falling back to the last successfully cached copy.
FRESH_WAIT_SECONDS = 10
FETCH_TIMEOUT_SECONDS = 20
FETCH_RETRIES = 3

SCRIPT_DIR = Path(__file__).resolve().parent


def default_cache_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME")
    root = Path(base) if base else Path.home() / ".cache"
    return root / "sing-box-profile-sync"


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
        return value
    if isinstance(value, str):
        return [value]
    return []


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


def find_direct_dns_tag(dns_servers: list[Any], direct_tag: str) -> str:
    candidates = [
        item["tag"]
        for item in dns_servers
        if isinstance(item, dict)
        and item.get("tag")
        and item.get("type") != "fakeip"
        and item.get("tag") != INTERNAL_DNS_TAG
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

    used_tags = {
        item.get("tag")
        for item in dns_servers
        if isinstance(item, dict) and isinstance(item.get("tag"), str)
    }
    tag = "LOCAL-DIRECT-DNS" if "LOCAL-DIRECT-DNS" not in used_tags else "LOCAL-ENHANCE-DIRECT-DNS"
    dns_servers.append(
        {
            "type": "udp",
            "tag": tag,
            "server": "223.5.5.5",
            "server_port": 53,
            "detour": direct_tag,
        }
    )
    return tag


def is_managed_dns_rule(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    if rule.get("server") == INTERNAL_DNS_TAG:
        return True
    suffixes = set(list_value(rule.get("domain_suffix")))
    return (
        bool(suffixes)
        and suffixes <= set(REAL_IP_PROXY_DOMAIN_SUFFIXES)
        and rule.get("action", "route") == "route"
    )


def is_internal_route_rule(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    suffixes = set(list_value(rule.get("domain_suffix")))
    return (
        bool(suffixes)
        and suffixes <= set(INTERNAL_DIRECT_DOMAIN_SUFFIXES)
        and rule.get("action", "route") == "route"
    )


def validate_ip(address: str) -> str:
    try:
        ipaddress.ip_address(address)
    except ValueError as error:
        raise ValueError(f"invalid --lab-dns address: {address}") from error
    return address


def validate_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535") from error
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535")
    return port


def enhance_config_bytes(raw: bytes, lab_dns: str) -> bytes:
    validate_ip(lab_dns)
    try:
        config = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"could not parse sing-box JSON: {error}") from error

    if not isinstance(config, dict):
        raise ValueError("the sing-box configuration root must be a JSON object")

    outbounds = require_array(config, "outbounds")
    direct_tag = find_direct_tag(outbounds)

    dns = require_object(config, "dns")
    dns_servers = require_array(dns, "servers")
    dns_servers = replace_tagged(
        dns_servers,
        INTERNAL_DNS_TAG,
        {
            "type": "udp",
            "tag": INTERNAL_DNS_TAG,
            "server": lab_dns,
            "detour": direct_tag,
        },
    )
    direct_dns_tag = find_direct_dns_tag(dns_servers, direct_tag)
    dns["servers"] = dns_servers

    dns_rules = [rule for rule in require_array(dns, "rules") if not is_managed_dns_rule(rule)]
    dns["rules"] = [
        {
            "domain_suffix": list(INTERNAL_DIRECT_DOMAIN_SUFFIXES),
            "action": "route",
            "server": INTERNAL_DNS_TAG,
            "disable_cache": True,
        },
        # Resolve before fakeip so TUN forwards real IPv4 destinations to proxy nodes
        # whose remote resolution for these domains times out, while keeping proxy routing.
        {
            "domain_suffix": list(REAL_IP_PROXY_DOMAIN_SUFFIXES),
            "action": "route",
            "server": direct_dns_tag,
        },
    ] + dns_rules

    route = require_object(config, "route")
    route_rules = [
        rule for rule in require_array(route, "rules") if not is_internal_route_rule(rule)
    ]
    internal_route = {
        "domain_suffix": list(INTERNAL_DIRECT_DOMAIN_SUFFIXES),
        "action": "route",
        "outbound": direct_tag,
    }
    sniff_indexes = [
        index
        for index, rule in enumerate(route_rules)
        if isinstance(rule, dict) and rule.get("action") == "sniff"
    ]
    insert_at = sniff_indexes[-1] + 1 if sniff_indexes else 0
    route_rules.insert(insert_at, internal_route)
    route["rules"] = route_rules

    rendered = json.dumps(config, ensure_ascii=False, indent=2) + "\n"
    return rendered.encode("utf-8")


def atomic_write_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Profiles contain proxy credentials. mkstemp creates mode 0600 on POSIX;
    # on Windows it inherits the per-user ACL of the destination directory.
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


def fetch_subscription(
    url: str,
    user_agent: str,
    timeout: int = FETCH_TIMEOUT_SECONDS,
    retries: int = FETCH_RETRIES,
) -> bytes:
    if not is_http_url(url):
        raise ValueError("subscription URL must use http or https")

    last_error = "unknown error"
    for attempt in range(retries + 1):
        request = Request(url, headers={"User-Agent": user_agent})
        try:
            with urlopen(request, timeout=timeout) as response:
                return response.read()
        except HTTPError as error:
            last_error = f"HTTP {error.code}"
            if error.code != 429 and 400 <= error.code < 500:
                break
        except URLError as error:
            last_error = f"network error: {error.reason}"
        except (TimeoutError, OSError) as error:
            last_error = f"network error: {error}"

        if attempt < retries:
            time.sleep(min(2**attempt, 4))

    raise RuntimeError(f"could not download subscription ({last_error})")


def check_config_with_sing_box(output_path: Path, sing_box_bin: str | None) -> None:
    candidate = sing_box_bin or os.environ.get("SING_BOX_BIN") or shutil.which("sing-box")
    if not candidate:
        raise RuntimeError("sing-box core was not found; use --sing-box PATH")

    version_result = subprocess.run(
        [candidate, "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    combined = (version_result.stdout or "") + (version_result.stderr or "")
    if "sing-box version" not in combined:
        raise RuntimeError(f"{candidate} does not appear to be the sing-box command-line core")

    check_result = subprocess.run([candidate, "check", "-c", str(output_path)], check=False)
    if check_result.returncode != 0:
        raise RuntimeError(f"sing-box check failed with exit code {check_result.returncode}")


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


class Generation:
    def __init__(self) -> None:
        self.finished = threading.Event()
        self.content: bytes | None = None
        self.error: Exception | None = None


class Generator:
    """Runs at most one fetch/enhance job at a time; concurrent requests share it."""

    def __init__(
        self,
        source_url: str | None,
        source_file: Path | None,
        lab_dns: str,
        user_agent: str,
        cache_dir: Path,
        logger: Logger,
    ) -> None:
        self._source_url = source_url
        self._source_file = source_file
        self._lab_dns = lab_dns
        self._user_agent = user_agent
        self._cache_dir = cache_dir
        self._logger = logger
        self._lock = threading.Lock()
        self._current: Generation | None = None

    def _read_url(self) -> str:
        if self._source_file is not None:
            try:
                raw = self._source_file.read_text(encoding="utf-8-sig")
            except OSError as error:
                raise RuntimeError(f"could not read source URL file: {error}") from error
            return normalize_subscription_url(raw)
        if self._source_url is None:
            raise RuntimeError("no subscription source configured")
        return normalize_subscription_url(self._source_url)

    def _cache_path(self, url: str) -> Path:
        key = hashlib.sha256(f"{url}\n{self._lab_dns}".encode("utf-8")).hexdigest()[:16]
        return self._cache_dir / f"config-{key}.json"

    def _load_cache(self) -> bytes | None:
        try:
            return self._cache_path(self._read_url()).read_bytes()
        except (OSError, RuntimeError, ValueError):
            return None

    def _store_cache(self, url: str, content: bytes) -> None:
        atomic_write_bytes(self._cache_path(url), content)

    def _start(self) -> Generation:
        with self._lock:
            if self._current is None:
                self._current = Generation()
                threading.Thread(target=self._run, args=(self._current,), daemon=True).start()
            return self._current

    def _run(self, generation: Generation) -> None:
        try:
            url = self._read_url()
            raw = fetch_subscription(url, self._user_agent)
            content = enhance_config_bytes(raw, self._lab_dns)
            try:
                self._store_cache(url, content)
            except OSError as error:
                self._logger.log(f"could not save cached config: {error}")
            generation.content = content
        except Exception as error:
            generation.error = error
            self._logger.log(f"generation failed: {error}")
        finally:
            with self._lock:
                self._current = None
            generation.finished.set()

    def config_for_request(self) -> bytes:
        generation = self._start()
        generation.finished.wait(FRESH_WAIT_SECONDS)
        if generation.content is not None:
            return generation.content
        cached = self._load_cache()
        if cached is not None:
            reason = "generation failed" if generation.error else "generation is still running"
            self._logger.log(f"serving cached config: {reason}")
            return cached
        generation.finished.wait()
        if generation.content is None:
            raise RuntimeError("no configuration is available")
        return generation.content


class LocalSubscriptionServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


def make_handler(generator: Generator, logger: Logger) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "sing-box-local-subscription/2"

        def handle(self) -> None:
            try:
                super().handle()
            except ConnectionError:
                logger.log(f"{self.address_string()} - client disconnected before response")

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/health":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            if path != "/config.json":
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            try:
                content = generator.config_for_request()
            except RuntimeError:
                self.send_error(HTTPStatus.BAD_GATEWAY, "subscription generation failed")
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, format: str, *args: Any) -> None:
            logger.log(f"{self.address_string()} - {format % args}")

    return Handler


def command_enhance(args: argparse.Namespace) -> int:
    if args.source == args.output:
        raise ValueError("SOURCE and OUTPUT must be different files")
    validate_ip(args.lab_dns)

    if is_http_url(args.source):
        raw = fetch_subscription(args.source, args.user_agent)
    else:
        source_path = Path(args.source)
        try:
            raw = source_path.read_bytes()
        except OSError as error:
            raise RuntimeError(f"cannot read source: {source_path} ({error})") from error

    rendered = enhance_config_bytes(raw, args.lab_dns)

    if args.output == "-":
        if args.check or args.sing_box:
            raise ValueError("--check requires a file OUTPUT")
        sys.stdout.buffer.write(rendered)
        sys.stdout.buffer.flush()
        return 0

    output_path = Path(args.output)
    atomic_write_bytes(output_path, rendered)

    if args.check or args.sing_box:
        check_config_with_sing_box(output_path, args.sing_box)

    if not args.quiet and os.environ.get("QUIET") != "1" and sys.stderr is not None:
        print(f"Generated {output_path}", file=sys.stderr)
    return 0


def command_serve(args: argparse.Namespace) -> int:
    validate_ip(args.lab_dns)
    if args.source_file:
        source_file: Path | None = Path(args.source_file).resolve()
        if not source_file.is_file():
            raise RuntimeError(f"cannot read source URL file: {source_file}")
        source_url: str | None = None
    elif args.source_url:
        source_url = args.source_url
        source_file = None
    else:
        raise ValueError("SOURCE_URL or --source-file is required")

    cache_dir = Path(args.cache_dir) if args.cache_dir else default_cache_dir()
    log_file = Path(args.log_file) if args.log_file else None
    logger = Logger(log_file)
    generator = Generator(
        source_url=source_url,
        source_file=source_file,
        lab_dns=args.lab_dns,
        user_agent=args.user_agent,
        cache_dir=cache_dir,
        logger=logger,
    )

    try:
        server = LocalSubscriptionServer(
            (args.listen, args.port),
            make_handler(generator, logger),
        )
    except OSError as error:
        logger.log(f"failed to bind http://{args.listen}:{args.port}: {error}")
        raise RuntimeError(f"failed to bind http://{args.listen}:{args.port}: {error}") from error

    logger.log(f"Local subscription: http://{args.listen}:{args.port}/config.json")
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


def command_install_task(args: argparse.Namespace) -> int:
    if os.name != "nt":
        raise RuntimeError("Windows Task Scheduler is only available on Windows")

    validate_ip(args.lab_dns)
    powershell = shutil.which("powershell.exe") or shutil.which("powershell")
    if not powershell:
        raise RuntimeError("Windows PowerShell was not found")

    script_path = Path(__file__).resolve()
    source_file = Path(args.source_file).resolve()
    if not source_file.is_file():
        raise RuntimeError(f"Subscription URL file does not exist: {source_file}")

    python_exe = _windows_pythonw_executable()
    log_file = default_cache_dir() / "sync.log"

    for value, label in (
        (str(python_exe), "Python path"),
        (str(script_path), "Script path"),
        (str(source_file), "Subscription URL file path"),
        (str(log_file), "Log file path"),
    ):
        _validate_no_quotes(value, label)

    task_arguments = (
        f'"{script_path}" serve'
        f' --source-file "{source_file}"'
        f' --lab-dns "{args.lab_dns}"'
        f' --listen "{args.listen}"'
        f" --port {args.port}"
        f' --log-file "{log_file}"'
    )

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

    local_url = f"http://{args.listen}:{args.port}/config.json"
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
            args.task_name,
            "-PythonExe",
            str(python_exe),
            "-TaskArguments",
            task_arguments,
            "-WorkingDirectory",
            str(script_path.parent),
            "-LocalUrl",
            local_url,
            "-ListenAddress",
            args.listen,
            "-ListenPort",
            str(args.port),
        ]
        if args.force:
            command.append("-Force")
        if args.start:
            command.append("-StartNow")

        result = subprocess.run(command, check=False)
        return result.returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Enhance sing-box subscriptions with internal lab DNS and real-IP "
            "pre-fakeip rules, serve them locally, or install Windows autostart."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    enhance = subparsers.add_parser("enhance", help="Generate an enhanced sing-box JSON profile")
    enhance.add_argument("source", metavar="SOURCE", help="Local JSON file or HTTP(S) URL")
    enhance.add_argument("output", metavar="OUTPUT", help="Output file path, or '-' for stdout")
    enhance.add_argument(
        "--lab-dns",
        default=os.environ.get("LAB_DNS", DEFAULT_LAB_DNS),
        help="Internal DNS server for lab domains (default: %(default)s)",
    )
    enhance.add_argument(
        "--check",
        action="store_true",
        help="Validate OUTPUT with sing-box found in PATH or SING_BOX_BIN",
    )
    enhance.add_argument(
        "--sing-box",
        metavar="PATH",
        help="Validate OUTPUT with the specified sing-box core",
    )
    enhance.add_argument("-q", "--quiet", action="store_true", help="Suppress output message")
    enhance.add_argument(
        "--user-agent",
        default=os.environ.get("SUBSCRIPTION_USER_AGENT", DEFAULT_USER_AGENT),
        help="User-Agent for HTTP(S) sources (default: %(default)s)",
    )
    enhance.set_defaults(handler=command_enhance)

    serve = subparsers.add_parser("serve", help="Serve the enhanced subscription over local HTTP")
    source_group = serve.add_mutually_exclusive_group(required=True)
    source_group.add_argument("source_url", nargs="?", metavar="SOURCE_URL", help="Upstream URL")
    source_group.add_argument("--source-file", metavar="FILE", help="File containing upstream URL")
    serve.add_argument(
        "--lab-dns",
        default=os.environ.get("LAB_DNS", DEFAULT_LAB_DNS),
        help="Internal DNS server for lab domains (default: %(default)s)",
    )
    serve.add_argument(
        "--listen",
        default=os.environ.get("LISTEN_ADDRESS", DEFAULT_LISTEN_ADDRESS),
        help="Listen address (default: %(default)s)",
    )
    serve.add_argument(
        "--port",
        type=validate_port,
        default=int(os.environ.get("LISTEN_PORT", str(DEFAULT_LISTEN_PORT))),
        help="Listen port (default: %(default)s)",
    )
    serve.add_argument(
        "--user-agent",
        default=os.environ.get("SUBSCRIPTION_USER_AGENT", DEFAULT_USER_AGENT),
        help="User-Agent for HTTP(S) sources (default: %(default)s)",
    )
    serve.add_argument("--cache-dir", metavar="DIR", help="Override cache directory")
    serve.add_argument("--log-file", metavar="FILE", help="Append logs to FILE instead of stderr")
    serve.set_defaults(handler=command_serve)

    install = subparsers.add_parser(
        "install-task",
        help="Register a Windows Task Scheduler task to run serve at logon",
    )
    install.add_argument(
        "--task-name",
        default=DEFAULT_TASK_NAME,
        help="Scheduled task name (default: %(default)s)",
    )
    install.add_argument(
        "--source-file",
        default=str(SCRIPT_DIR / "subscription-url.txt"),
        help="File containing upstream subscription URL (default: %(default)s)",
    )
    install.add_argument(
        "--lab-dns",
        default=os.environ.get("LAB_DNS", DEFAULT_LAB_DNS),
        help="Internal DNS server for lab domains (default: %(default)s)",
    )
    install.add_argument(
        "--listen",
        default=os.environ.get("LISTEN_ADDRESS", DEFAULT_LISTEN_ADDRESS),
        help="Listen address (default: %(default)s)",
    )
    install.add_argument(
        "--port",
        type=validate_port,
        default=int(os.environ.get("LISTEN_PORT", str(DEFAULT_LISTEN_PORT))),
        help="Listen port (default: %(default)s)",
    )
    install.add_argument("--force", action="store_true", help="Replace an existing task")
    install.add_argument("--start", action="store_true", help="Start the task immediately")
    install.set_defaults(handler=command_install_task)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ValueError, RuntimeError) as error:
        if sys.stderr is not None:
            print(f"{Path(sys.argv[0]).name}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
