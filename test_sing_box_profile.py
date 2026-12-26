import io
import json
from pathlib import Path, PurePosixPath
import plistlib
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import sing_box_profile as sbp


def sample_upstream_config(*, ipv6_tun: bool = False, plain_direct: bool = True) -> dict:
    direct_outbound = {"type": "direct", "tag": "Direct"}
    if not plain_direct:
        direct_outbound["routing_mark"] = 1
    tun = {
        "type": "tun",
        "tag": "tun-in",
        "address": ["172.19.0.1/30", "fd00::1/64"] if ipv6_tun else ["172.19.0.1/30"],
        "route_exclude_address": [sbp.TS_CIDR, sbp.TS_CIDR6, "10.0.0.0/8"],
    }
    return {
        "log": {"level": "warn"},
        "inbounds": [tun],
        "outbounds": [
            direct_outbound,
            {"type": "selector", "tag": "Proxy", "outbounds": ["Direct"]},
        ],
        "dns": {
            "servers": [
                {"type": "https", "tag": "DNS-PROXY", "server": "1.1.1.1", "detour": "Proxy"},
                {"type": "udp", "tag": "DNS-DIRECT", "server": "223.5.5.5"},
                {"type": "fakeip", "tag": "DNS-FAKEIP"},
            ],
            "rules": [
                {"query_type": ["A", "AAAA"], "action": "route", "server": "DNS-FAKEIP"},
            ],
        },
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "action": "route", "outbound": "Direct"},
            ],
        },
    }


class SettingsTests(unittest.TestCase):
    def test_load_minimal_mac_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_file = root / "settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "tailscale": {"enabled": True},
                        "internal_dns": {"enabled": False},
                        "real_ip_proxy": {"enabled": True, "domain_suffix": ["awswaf.com"]},
                        "profiles": {"main": {"url_file": "sub.txt"}},
                    }
                ),
                encoding="utf-8",
            )
            settings = sbp.load_settings(settings_file)
            self.assertEqual(settings.default_profile, "main")
            self.assertEqual(settings.profiles["main"].url_file, (root / "sub.txt").resolve())
            self.assertTrue(settings.tailscale.enabled)
            self.assertEqual(settings.tailscale.state_directory, "tailscale")
            self.assertFalse(settings.internal_dns.enabled)
            self.assertTrue(settings.real_ip_proxy.enabled)
            self.assertEqual(settings.real_ip_proxy.domain_suffix, ("awswaf.com",))
            self.assertEqual(settings.listen, "127.0.0.1")
            self.assertEqual(settings.port, 18080)
            self.assertEqual(settings.check, "auto")

    def test_invalid_internal_dns_ip_raises_when_enabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings_file = Path(tmp) / "settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "internal_dns": {
                            "enabled": True,
                            "server": "not-an-ip",
                            "domain_suffix": ["lab.example"],
                        },
                        "profiles": {"main": {"url": "https://example.invalid/sub"}},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                sbp.load_settings(settings_file)

    def test_named_profiles_inherit_and_override_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_file = root / "settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "default_profile": "main",
                        "tailscale": {"enabled": True, "state_directory": "ts-state"},
                        "real_ip_proxy": {"enabled": True, "domain_suffix": ["awswaf.com"]},
                        "profiles": {
                            "main": {"url": "https://main.invalid/sub"},
                            "backup": {
                                "url_file": "backup.url",
                                "user_agent": "sing-box/1.14.0",
                                "tailscale": {"enabled": False},
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            settings = sbp.load_settings(settings_file)
            self.assertEqual(settings.default_profile, "main")
            self.assertIn("backup", settings.profiles)
            backup = settings.profiles["backup"]
            self.assertEqual(backup.url_file, (root / "backup.url").resolve())
            self.assertEqual(backup.user_agent, "sing-box/1.14.0")
            self.assertFalse(backup.tailscale.enabled)
            self.assertEqual(backup.tailscale.state_directory, "ts-state")
            self.assertTrue(backup.real_ip_proxy.enabled)
            self.assertEqual(backup.real_ip_proxy.domain_suffix, ("awswaf.com",))

    def test_invalid_default_profile_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings_file = Path(tmp) / "settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "default_profile": "missing",
                        "profiles": {"main": {"url": "https://example.invalid/sub"}},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                sbp.load_settings(settings_file)

    def test_invalid_or_reserved_profile_names_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            for bad_name in ("health", "config", "bad/name", "../escape"):
                settings_file = Path(tmp) / "settings.json"
                settings_file.write_text(
                    json.dumps(
                        {
                            "profiles": {
                                bad_name: {"url": "https://example.invalid/sub"}
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ValueError):
                        sbp.load_settings(settings_file)


class PatchTests(unittest.TestCase):
    def test_parse_go_duration(self):
        self.assertEqual(sbp.parse_go_duration("1h30m"), 5_400 * 1_000_000_000)
        self.assertEqual(sbp.parse_go_duration("1.5s"), 1_500_000_000)
        self.assertEqual(sbp.parse_go_duration("500ms"), 500_000_000)
        self.assertEqual(sbp.parse_go_duration("43200m"), 720 * 3_600 * 1_000_000_000)
        self.assertEqual(sbp.parse_go_duration("+2m"), 120_000_000_000)
        self.assertEqual(sbp.parse_go_duration("-1s"), -1_000_000_000)
        self.assertEqual(sbp.parse_go_duration("0"), 0)
        for invalid in ("", "1d", "1m ", "abc", None, True, 1.5, "1h30"):
            with self.subTest(invalid=invalid):
                self.assertIsNone(sbp.parse_go_duration(invalid))

    def test_urltest_interval_raises_short_or_missing_idle_timeout(self):
        cfg = sample_upstream_config()
        cfg["outbounds"].append({
            "type": "urltest",
            "tag": "Auto",
            "outbounds": ["Proxy"],
            "interval": "43200m",
        })
        patched = json.loads(
            sbp.enhance_config_bytes(json.dumps(cfg).encode("utf-8"), sbp.PatchOptions())
        )
        auto = patched["outbounds"][-1]
        self.assertEqual(auto["interval"], "43200m")
        self.assertEqual(auto["idle_timeout"], "43200m")
        # Re-running the enhancer must not keep changing the outbound.
        self.assertEqual(
            json.loads(
                sbp.enhance_config_bytes(
                    json.dumps(patched).encode("utf-8"), sbp.PatchOptions()
                )
            ),
            patched,
        )

    def test_urltest_interval_raises_explicitly_shorter_idle_timeout(self):
        cfg = sample_upstream_config()
        cfg["outbounds"].append({
            "type": "urltest",
            "tag": "Auto",
            "outbounds": ["Proxy"],
            "interval": "1h",
            "idle_timeout": "30m",
        })
        patched = json.loads(
            sbp.enhance_config_bytes(json.dumps(cfg).encode("utf-8"), sbp.PatchOptions())
        )
        self.assertEqual(patched["outbounds"][-1]["interval"], "1h")
        self.assertEqual(patched["outbounds"][-1]["idle_timeout"], "1h")

    def test_urltest_default_interval_raises_too_small_idle_timeout(self):
        cfg = sample_upstream_config()
        cfg["outbounds"].append({
            "type": "urltest",
            "tag": "Auto",
            "outbounds": ["Proxy"],
            "idle_timeout": "1m",
        })
        patched = json.loads(
            sbp.enhance_config_bytes(json.dumps(cfg).encode("utf-8"), sbp.PatchOptions())
        )
        self.assertEqual(patched["outbounds"][-1].get("interval"), None)
        self.assertEqual(patched["outbounds"][-1]["idle_timeout"], "3m")

    def test_urltest_valid_or_unparseable_durations_are_untouched(self):
        cfg = sample_upstream_config()
        auto = {
            "type": "urltest",
            "tag": "Auto",
            "outbounds": ["Proxy"],
            "interval": "43200m",
            "idle_timeout": "43201m",
        }
        malformed = {
            "type": "urltest",
            "tag": "Malformed",
            "outbounds": ["Proxy"],
            "interval": "30d",
            "idle_timeout": "1m",
        }
        cfg["outbounds"].extend([auto, malformed])
        patched = json.loads(
            sbp.enhance_config_bytes(json.dumps(cfg).encode("utf-8"), sbp.PatchOptions())
        )
        self.assertEqual(patched, cfg)

    def test_local_direct_is_per_profile_and_preserves_tun_dns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({"profiles": {
                "a": {"url": "https://example.invalid/a", "local_direct": True},
                "b": {"url": "https://example.invalid/b"},
            }}))
            settings = sbp.load_settings(path)
            self.assertFalse(settings.profiles["b"].local_direct)
            _, _, opts, _, _ = sbp.build_effective_request(
                settings, sbp.CliOverrides(), sbp.RequestOverrides(profile_name="a")
            )
        cfg = sample_upstream_config()
        cfg["inbounds"][0]["route_exclude_address"] = ["192.0.2.1/32"]
        raw = json.dumps(cfg).encode()
        result = sbp.enhance_config_bytes(raw, opts)
        self.assertEqual(sbp.enhance_config_bytes(result, opts), result)
        patched = json.loads(result)
        bypass = patched["inbounds"][0]["route_exclude_address"]
        self.assertIn("192.0.2.1/32", bypass)
        self.assertIn("100.64.0.0/10", bypass)
        self.assertIn("172.18.0.0/16", bypass)
        self.assertNotIn("172.19.0.0/16", bypass)
        self.assertNotIn("172.16.0.0/12", bypass)
        self.assertEqual(patched["route"]["rules"][:3], [
            {"port": 53, "action": "hijack-dns"},
            {"ip_is_private": True, "action": "route", "outbound": "Direct"},
            {"action": "sniff", "timeout": "300ms"},
        ])
        self.assertNotEqual(sbp.compute_cache_key("url", "SFW", opts),
                            sbp.compute_cache_key("url", "SFW", sbp.PatchOptions()))
        ts = sbp.TailscaleSettings(enabled=True)
        self.assertEqual(sbp.enhance_config_bytes(raw, sbp.PatchOptions(tailscale=ts, local_direct=True)),
                         sbp.enhance_config_bytes(raw, sbp.PatchOptions(tailscale=ts)))

    def test_android_system_routing(self):
        cfg = sample_upstream_config()
        reject = {"network": "udp", "port": 443, "action": "reject"}
        cfg["route"]["rules"] = [
            {"port": 53, "action": "hijack-dns"},
            {"ip_is_private": True, "outbound": "Direct"},
            reject, {"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"},
            {"domain": ["www.google.com"], "outbound": "Proxy"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({
                "android_direct": {"packages": ["android", "com.oplus.battery", "android"],
                                   "except_domains": ["www.google.com"]},
                "profiles": {"main": {"url": "https://example.invalid/sub"}},
            }))
            settings = sbp.load_settings(path)
            _, _, opts, _, _ = sbp.build_effective_request(
                settings, sbp.CliOverrides(), sbp.RequestOverrides(profile_name="main", user_agent="SFA")
            )
        raw = json.dumps(cfg).encode()
        self.assertEqual(json.loads(sbp.enhance_config_bytes(raw, sbp.PatchOptions())), cfg)
        result = sbp.enhance_config_bytes(raw, opts)
        self.assertEqual(sbp.enhance_config_bytes(result, opts), result)
        rules = json.loads(result)["route"]["rules"]
        self.assertEqual(rules[:2], cfg["route"]["rules"][:2])
        self.assertEqual(rules[2], {"network": "udp", "package_name": ["android", "com.oplus.battery"],
                                    "action": "route", "outbound": "Direct"})
        self.assertEqual(rules[3:6], cfg["route"]["rules"][2:5])
        self.assertEqual(rules[6]["mode"], "and")
        self.assertEqual(rules[6]["rules"], [{"package_name": ["android", "com.oplus.battery"]},
                                              {"network": "tcp"}, {"domain": ["www.google.com"], "invert": True}])
        self.assertEqual(rules[6]["outbound"], "Direct")
        self.assertEqual(rules[7], cfg["route"]["rules"][-1])
        self.assertNotEqual(sbp.compute_cache_key("url", "SFA", opts),
                            sbp.compute_cache_key("url", "SFA", sbp.PatchOptions()))

    def test_combined_tailscale_internal_and_real_ip_patch(self):
        raw = json.dumps(sample_upstream_config(ipv6_tun=True, plain_direct=True)).encode("utf-8")
        options = sbp.PatchOptions(
            tailscale=sbp.TailscaleSettings(enabled=True, state_directory="tailscale", auth_key="tskey-auth-1"),
            internal_dns=sbp.InternalDnsSettings(
                enabled=True,
                server="192.168.1.1",
                domain_suffix=("lab.example", "office.example"),
            ),
            real_ip_proxy=sbp.RealIpProxySettings(
                enabled=True,
                domain_suffix=("awswaf.com",),
            ),
            log_level="info",
        )
        patched = json.loads(sbp.enhance_config_bytes(raw, options).decode("utf-8"))

        self.assertEqual(patched["log"]["level"], "info")
        self.assertEqual(
            patched["endpoints"],
            [
                {
                    "type": "tailscale",
                    "tag": sbp.TS_TAG,
                    "state_directory": "tailscale",
                    "auth_key": "tskey-auth-1",
                }
            ],
        )

        # TUN excludes drop Tailscale IPv4 & IPv6 CIDRs while preserving unrelated entries.
        self.assertEqual(patched["inbounds"][0]["route_exclude_address"], ["10.0.0.0/8"])

        # Plain direct outbound omits detour on LOCAL-INTERNAL-DNS for sing-box 1.12+ compatibility.
        dns_servers_by_tag = {s["tag"]: s for s in patched["dns"]["servers"]}
        self.assertIn(sbp.TS_DNS_TAG, dns_servers_by_tag)
        self.assertIn(sbp.INTERNAL_DNS_TAG, dns_servers_by_tag)
        self.assertNotIn("detour", dns_servers_by_tag[sbp.INTERNAL_DNS_TAG])

        # DNS rules precede fakeip in deterministic order.
        dns_rules = patched["dns"]["rules"]
        self.assertEqual(dns_rules[0]["domain_suffix"], [sbp.TS_SUFFIX])
        self.assertEqual(dns_rules[0]["server"], sbp.TS_DNS_TAG)
        self.assertEqual(dns_rules[1]["domain_suffix"], ["lab.example", "office.example"])
        self.assertEqual(dns_rules[1]["server"], sbp.INTERNAL_DNS_TAG)
        self.assertTrue(dns_rules[1]["disable_cache"])
        self.assertEqual(dns_rules[2]["domain_suffix"], ["awswaf.com"])
        self.assertEqual(dns_rules[2]["server"], "DNS-DIRECT")
        self.assertEqual(dns_rules[3]["server"], "DNS-FAKEIP")

        # Route rules place ts-ep before ip_is_private and internal domains after sniff.
        route_rules = patched["route"]["rules"]
        self.assertEqual(route_rules[0], {"action": "sniff"})
        self.assertEqual(
            route_rules[1],
            {"ip_cidr": [sbp.TS_CIDR, sbp.TS_CIDR6], "action": "route", "outbound": sbp.TS_TAG},
        )
        self.assertEqual(
            route_rules[2],
            {"domain_suffix": ["lab.example", "office.example"], "action": "route", "outbound": "Direct"},
        )
        self.assertEqual(route_rules[3], {"protocol": "dns", "action": "hijack-dns"})

        # Applying the same patch twice is idempotent.
        reparsed = json.loads(
            sbp.enhance_config_bytes(json.dumps(patched).encode("utf-8"), options).decode("utf-8")
        )
        self.assertEqual(reparsed, patched)

    def test_non_plain_direct_keeps_detour_on_internal_dns(self):
        raw = json.dumps(sample_upstream_config(plain_direct=False)).encode("utf-8")
        options = sbp.PatchOptions(
            internal_dns=sbp.InternalDnsSettings(
                enabled=True,
                server="192.168.1.1",
                domain_suffix=("lab.example",),
            )
        )
        patched = json.loads(sbp.enhance_config_bytes(raw, options).decode("utf-8"))
        internal_server = next(
            s for s in patched["dns"]["servers"] if s["tag"] == sbp.INTERNAL_DNS_TAG
        )
        self.assertEqual(internal_server["detour"], "Direct")

    def test_tailscale_only_ipv4_skips_ipv6_cidr_and_does_not_add_internal_dns(self):
        raw = json.dumps(sample_upstream_config(ipv6_tun=False)).encode("utf-8")
        options = sbp.PatchOptions(tailscale=sbp.TailscaleSettings(enabled=True))
        patched = json.loads(sbp.enhance_config_bytes(raw, options).decode("utf-8"))

        self.assertEqual(patched["inbounds"][0]["route_exclude_address"], [sbp.TS_CIDR6, "10.0.0.0/8"])
        self.assertEqual(patched["route"]["rules"][1]["ip_cidr"], [sbp.TS_CIDR])
        dns_tags = {s["tag"] for s in patched["dns"]["servers"]}
        self.assertIn(sbp.TS_DNS_TAG, dns_tags)
        self.assertNotIn(sbp.INTERNAL_DNS_TAG, dns_tags)

    def test_find_direct_dns_skips_tailscale_and_picks_untagged_direct_dns(self):
        cfg = {
            "outbounds": [{"type": "direct", "tag": "Direct"}],
            "dns": {
                "servers": [
                    {"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "Proxy"},
                    {"type": "https", "tag": "ali", "server": "223.5.5.5"},
                    {"type": "fakeip", "tag": "fake"},
                ],
                "rules": [],
            },
            "route": {"rules": []},
        }
        options = sbp.PatchOptions(
            tailscale=sbp.TailscaleSettings(enabled=True),
            real_ip_proxy=sbp.RealIpProxySettings(enabled=True, domain_suffix=("awswaf.com",)),
        )
        patched = json.loads(
            sbp.enhance_config_bytes(json.dumps(cfg).encode("utf-8"), options).decode("utf-8")
        )
        real_ip_rule = next(
            r for r in patched["dns"]["rules"] if r.get("domain_suffix") == ["awswaf.com"]
        )
        self.assertEqual(real_ip_rule["server"], "ali")

    def test_route_insertion_splits_tailscale_before_private_and_internal_after_late_sniff(self):
        cfg = sample_upstream_config()
        cfg["route"]["rules"] = [
            {"protocol": "dns", "action": "hijack-dns"},
            {"ip_is_private": True, "action": "route", "outbound": "Direct"},
            {"inbound": ["tun-in"], "action": "sniff"},
            {"domain": ["example.com"], "action": "route", "outbound": "Proxy"},
        ]
        options = sbp.PatchOptions(
            tailscale=sbp.TailscaleSettings(enabled=True),
            internal_dns=sbp.InternalDnsSettings(
                enabled=True,
                server="192.168.1.1",
                domain_suffix=("lab.example",),
            ),
        )
        patched = json.loads(
            sbp.enhance_config_bytes(json.dumps(cfg).encode("utf-8"), options).decode("utf-8")
        )
        rules = patched["route"]["rules"]
        self.assertEqual(rules[0]["outbound"], sbp.TS_TAG)
        self.assertEqual(rules[1]["action"], "hijack-dns")
        self.assertTrue(rules[2]["ip_is_private"])
        self.assertEqual(rules[3]["action"], "sniff")
        self.assertEqual(rules[4]["domain_suffix"], ["lab.example"])
        self.assertEqual(rules[4]["outbound"], "Direct")

    def test_route_insertion_after_hijack_dns_followed_by_sniff_and_before_late_resolve(self):
        cfg = sample_upstream_config()
        cfg["route"]["rules"] = [
            {"protocol": "dns", "action": "hijack-dns"},
            {"action": "sniff"},
            {"ip_is_private": True, "action": "route", "outbound": "Direct"},
            {"domain": ["late.example"], "action": "resolve"},
        ]
        options = sbp.PatchOptions(tailscale=sbp.TailscaleSettings(enabled=True))
        patched = json.loads(
            sbp.enhance_config_bytes(json.dumps(cfg).encode("utf-8"), options).decode("utf-8")
        )
        rules = patched["route"]["rules"]
        self.assertEqual(rules[0]["action"], "hijack-dns")
        self.assertEqual(rules[1]["action"], "sniff")
        self.assertEqual(rules[2]["outbound"], sbp.TS_TAG)
        self.assertTrue(rules[3]["ip_is_private"])


class FetchAndValidationTests(unittest.TestCase):
    def test_fetch_retries_with_fresh_opener_and_remaining_budget(self):
        opener = Mock()
        response = io.BytesIO(b'{"ok": true}')
        opener.open.side_effect = [
            URLError(ConnectionResetError()),
            ConnectionResetError(),
            response,
        ]
        with patch("sing_box_profile.build_opener", return_value=opener) as build_opener_mock, \
                patch("sing_box_profile.time") as clock:
            clock.monotonic.side_effect = [0, 1, 2, 4, 6]
            data = sbp.fetch_subscription("https://example.invalid/sub", "SFM")

        self.assertEqual(data, b'{"ok": true}')
        self.assertEqual(build_opener_mock.call_count, 3)
        self.assertEqual(clock.sleep.call_args_list, [call(1), call(2)])
        timeouts = [c.kwargs["timeout"] for c in opener.open.call_args_list]
        self.assertEqual(timeouts, [30, 28, 24])

    def test_fetch_does_not_retry_client_4xx(self):
        opener = Mock()
        opener.open.side_effect = HTTPError("https://example.invalid/", 403, "Forbidden", {}, None)
        with patch("sing_box_profile.build_opener", return_value=opener), \
                patch("sing_box_profile.time") as clock:
            clock.monotonic.return_value = 0
            with self.assertRaises(RuntimeError):
                sbp.fetch_subscription("https://example.invalid/sub", "SFM")
        self.assertEqual(opener.open.call_count, 1)
        clock.sleep.assert_not_called()

    def test_interleave_addrinfos_prefers_ipv4_alternating_with_ipv6(self):
        infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606::1", 443, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606::2", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.26.1.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.26.1.2", 443)),
        ]
        ordered = sbp._interleave_addrinfos(infos)
        self.assertEqual(
            [item[4][0] for item in ordered],
            ["104.26.1.1", "2606::1", "104.26.1.2", "2606::2"],
        )

    def test_validator_auto_skips_when_binary_missing(self):
        validator = sbp.SingBoxValidator()
        with patch.object(validator, "find_binary", return_value=None):
            self.assertFalse(validator.check_bytes(b"{}", "auto"))
            with self.assertRaises(RuntimeError):
                validator.check_bytes(b"{}", "always")

    def test_validator_runs_check_with_closed_temp_file(self):
        validator = sbp.SingBoxValidator()
        version_ok = Mock(returncode=0, stdout="sing-box version 1.12.0\n", stderr="")
        check_ok = Mock(returncode=0, stdout="", stderr="")
        with patch.object(validator, "find_binary", return_value="sing-box"), \
                patch("sing_box_profile.subprocess.run", side_effect=[version_ok, check_ok]) as run_mock:
            self.assertTrue(validator.check_bytes(b'{"ok":true}', "always"))
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(run_mock.call_args_list[1].args[0][:3], ["sing-box", "check", "-c"])


class GeneratorAndServiceTests(unittest.TestCase):
    def test_generator_falls_back_to_cache_when_upstream_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_file = root / "settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "check": "never",
                        "tailscale": {"enabled": True},
                        "profiles": {"main": {"url": "https://example.invalid/sub"}},
                    }
                ),
                encoding="utf-8",
            )
            logger = sbp.Logger(None)
            gen = sbp.Generator(settings_file, sbp.CliOverrides(), root / "cache", logger)
            upstream_bytes = json.dumps(sample_upstream_config()).encode("utf-8")

            with patch("sing_box_profile.fetch_subscription", return_value=upstream_bytes):
                first = gen.config_for_request(sbp.RequestOverrides(user_agent="SFM"))
            self.assertIn(b'"ts-ep"', first)

            with patch("sing_box_profile.fetch_subscription", side_effect=RuntimeError("down")):
                second = gen.config_for_request(sbp.RequestOverrides(user_agent="SFM"))
            self.assertEqual(first, second)

    def test_cache_key_changes_with_query_overrides_and_auth_key(self):
        base = sbp.PatchOptions(tailscale=sbp.TailscaleSettings(enabled=True, auth_key="k1"))
        log_info = sbp.PatchOptions(
            tailscale=sbp.TailscaleSettings(enabled=True, auth_key="k1"),
            log_level="info",
        )
        rotated = sbp.PatchOptions(tailscale=sbp.TailscaleSettings(enabled=True, auth_key="k2"))
        k_base = sbp.compute_cache_key("https://example.invalid/sub", "SFM", base)
        k_log = sbp.compute_cache_key("https://example.invalid/sub", "SFM", log_info)
        k_rot = sbp.compute_cache_key("https://example.invalid/sub", "SFM", rotated)
        self.assertEqual(len({k_base, k_log, k_rot}), 3)

    def test_parse_request_overrides(self):
        req = sbp.parse_request_overrides("ts=1&internal=0&real_ip=true&log=info", "SFM/1.12")
        self.assertEqual(req.user_agent, "SFM/1.12")
        self.assertTrue(req.tailscale_enabled)
        self.assertFalse(req.internal_dns_enabled)
        self.assertTrue(req.real_ip_proxy_enabled)
        self.assertEqual(req.log_level, "info")

        generic = sbp.parse_request_overrides("", "curl/8.5.0")
        self.assertEqual(generic.user_agent, sbp.DEFAULT_USER_AGENT)

        with self.assertRaises(ValueError):
            sbp.parse_request_overrides("log=verbose", "SFM")
        with self.assertRaises(ValueError):
            sbp.parse_request_overrides("ts=maybe", "SFM")

    def test_format_subscription_endpoints(self):
        single = sbp.AppSettings(
            default_profile="primary",
            profiles={"primary": sbp.ProfileConfig(url="https://a.invalid/sub")},
        )
        self.assertEqual(
            sbp.format_subscription_endpoints(single, "127.0.0.1", 18080),
            "http://127.0.0.1:18080/primary (default: http://127.0.0.1:18080/)",
        )
        multi_with_default = sbp.AppSettings(
            default_profile="primary",
            profiles={
                "primary": sbp.ProfileConfig(url="https://a.invalid/sub"),
                "backup": sbp.ProfileConfig(url="https://b.invalid/sub"),
            },
        )
        self.assertEqual(
            sbp.format_subscription_endpoints(multi_with_default, "127.0.0.1", 18080),
            "http://127.0.0.1:18080/primary, http://127.0.0.1:18080/backup "
            "(default: http://127.0.0.1:18080/ -> primary)",
        )
        multi_no_default = sbp.AppSettings(
            default_profile=None,
            profiles={
                "a": sbp.ProfileConfig(url="https://a.invalid/sub"),
                "b": sbp.ProfileConfig(url="https://b.invalid/sub"),
            },
        )
        self.assertEqual(
            sbp.format_subscription_endpoints(multi_no_default, "127.0.0.1", 18080),
            "http://127.0.0.1:18080/a, http://127.0.0.1:18080/b",
        )

    def test_macos_plist_and_linux_unit_builders(self):
        plist_bytes = sbp.build_macos_plist_bytes(
            label="com.sing-box-profile.sync",
            python_exe=PurePosixPath("/opt/homebrew/bin/python3"),
            serve_args=["/app/sing_box_profile.py", "serve", "--settings", "/app/settings.json"],
            working_dir=PurePosixPath("/app"),
            log_file=PurePosixPath("/tmp/sync.log"),
        )
        parsed = plistlib.loads(plist_bytes)
        self.assertEqual(parsed["Label"], "com.sing-box-profile.sync")
        self.assertEqual(parsed["ProgramArguments"][0], "/opt/homebrew/bin/python3")
        self.assertTrue(parsed["KeepAlive"])

        unit = sbp.build_linux_systemd_unit(
            python_exe=PurePosixPath("/usr/bin/python3"),
            serve_args=["/home/user/my app/sing_box_profile.py", "serve"],
            working_dir=PurePosixPath("/home/user/my app"),
        )
        self.assertIn('WorkingDirectory="/home/user/my app"', unit)
        self.assertIn('ExecStart=/usr/bin/python3 "/home/user/my app/sing_box_profile.py" serve', unit)

    def test_android_service_script_builders_and_cache_dir(self):
        root_script = sbp.build_android_service_script(
            backend="root",
            python_exe=PurePosixPath("/data/data/com.termux/files/usr/bin/python3"),
            serve_args=[
                "/data/adb/sing-box-profile/sing_box_profile.py",
                "serve",
                "--settings",
                "/data/adb/sing-box-profile/settings.json",
                "--listen",
                "127.0.0.1",
                "--log-file",
                "/data/adb/sing-box-profile-sync/sync.log",
            ],
            working_dir=PurePosixPath("/data/adb/sing-box-profile"),
            pid_file=PurePosixPath("/data/adb/sing-box-profile-sync/sing-box-profile-sync.pid"),
        )
        self.assertTrue(root_script.startswith("#!/system/bin/sh\n(\n"))
        self.assertTrue(root_script.endswith(") </dev/null >/dev/null 2>&1 &\n"))
        self.assertIn("getprop sys.boot_completed", root_script)
        self.assertIn("[ ! -x /data/data/com.termux/files/usr/bin/python3 ]", root_script)
        self.assertIn("[ ! -d /data/adb/sing-box-profile ]", root_script)
        self.assertIn("[ ! -r /data/adb/sing-box-profile/sing_box_profile.py ]", root_script)
        self.assertIn("[ ! -r /data/adb/sing-box-profile/settings.json ]", root_script)
        self.assertNotIn("-lt 120", root_script)
        self.assertIn("chmod 700 /data/adb/sing-box-profile-sync", root_script)
        self.assertIn(
            "/data/data/com.termux/files/usr/bin/python3 /data/adb/sing-box-profile/sing_box_profile.py serve "
            "--settings /data/adb/sing-box-profile/settings.json --listen 127.0.0.1 "
            "--log-file /data/adb/sing-box-profile-sync/sync.log "
            "</dev/null >>/data/adb/sing-box-profile-sync/sync.log 2>&1 &",
            root_script,
        )

        root_no_log = sbp.build_android_service_script(
            backend="root",
            python_exe=PurePosixPath("/data/data/com.termux/files/usr/bin/python3"),
            serve_args=["/data/adb/sing-box-profile/sing_box_profile.py", "serve", "--listen", "127.0.0.1"],
            working_dir=PurePosixPath("/data/adb/sing-box-profile"),
            pid_file=PurePosixPath("/data/adb/sing-box-profile-sync/sing-box-profile-sync.pid"),
        )
        self.assertIn(
            "/data/data/com.termux/files/usr/bin/python3 /data/adb/sing-box-profile/sing_box_profile.py serve "
            "--listen 127.0.0.1 </dev/null >/dev/null 2>&1 &",
            root_no_log,
        )

        termux_script = sbp.build_android_service_script(
            backend="termux",
            python_exe=PurePosixPath("/data/data/com.termux/files/usr/bin/python3"),
            serve_args=["/data/data/com.termux/files/home/app/sing_box_profile.py", "serve"],
            working_dir=PurePosixPath("/data/data/com.termux/files/home/app"),
            pid_file=PurePosixPath("/data/data/com.termux/files/home/.cache/sing-box-profile-sync/svc.pid"),
        )
        self.assertTrue(termux_script.startswith("#!/data/data/com.termux/files/usr/bin/sh\n"))
        self.assertIn("termux-wake-lock", termux_script)
        self.assertNotIn("getprop sys.boot_completed", termux_script)

        with patch.dict("os.environ", {}, clear=True), \
                patch("sing_box_profile.is_android", return_value=True), \
                patch("sing_box_profile._is_root_posix", return_value=True):
            self.assertEqual(sbp.default_cache_dir(), sbp.ANDROID_ROOT_CACHE_DIR)

    def test_android_sfa_autostart_script_and_install_uninstall(self):
        script = sbp.build_android_sfa_autostart_script(
            python_exe=PurePosixPath("/data/data/com.termux/files/usr/bin/python3"),
            port=18080,
            log_file=PurePosixPath("/data/adb/sing-box-profile-sync/autostart.log"),
        )
        self.assertTrue(script.startswith("#!/system/bin/sh\n"))
        self.assertTrue(script.endswith(") </dev/null >/dev/null 2>&1 &\n"))
        self.assertIn("getprop sys.boot_completed", script)
        self.assertIn(":46A0[[:space:]]+", script)
        self.assertIn("sessionId=sing-box", script)
        self.assertIn("started_by_user", script)
        self.assertIn("cleanup_stale_iptables", script)
        self.assertIn("/system/bin/iptables /system/bin/ip6tables", script)
        self.assertIn("ACTIVATE_VPN allow", script)
        self.assertIn("ESTABLISH_VPN_SERVICE allow", script)
        self.assertIn(
            "am start-foreground-service -a io.nekohasekai.sfa.SERVICE -n io.nekohasekai.sfa/.bg.VPNService",
            script,
        )
        # Verify POSIX shell syntax when sh is available.
        if shutil.which("sh"):
            proc = subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

        custom_port_script = sbp.build_android_sfa_autostart_script(
            python_exe=PurePosixPath("/data/data/com.termux/files/usr/bin/python3"),
            port=19090,
            log_file=PurePosixPath("/data/adb/sing-box-profile-sync/autostart.log"),
        )
        self.assertIn(":4A92[[:space:]]+", custom_port_script)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            svc_dir = root / "service.d"
            cache_dir = root / "cache"
            svc_dir.mkdir()
            with patch("sing_box_profile._android_service_backend", return_value=("root", svc_dir)), \
                    patch("sing_box_profile.default_cache_dir", return_value=cache_dir), \
                    patch("sing_box_profile._android_sfa_installed", return_value=True), \
                    patch("sing_box_profile._set_android_component_state") as set_comp, \
                    patch("sing_box_profile._set_android_selinux_context") as set_ctx:
                rc = sbp._install_android_service(
                    service_name="sing-box-profile-sync",
                    serve_args=["/data/adb/sing-box-profile/sing_box_profile.py", "serve"],
                    working_dir=root,
                    endpoints_summary="http://127.0.0.1:18080/",
                    log_file=cache_dir / "sync.log",
                    force=True,
                    start_now=False,
                    port=18080,
                    sfa_autostart=None,
                )
                self.assertEqual(rc, 0)
                autostart_path = svc_dir / "sing-box-autostart.sh"
                self.assertTrue(autostart_path.is_file())
                set_comp.assert_called_once_with(sbp.ANDROID_SFA_BOOT_RECEIVER, enabled=False)
                self.assertEqual(set_ctx.call_count, 2)

                # Explicit --no-sfa-autostart skips updating the SFA script and BootReceiver.
                autostart_path.unlink()
                set_comp.reset_mock()
                rc = sbp._install_android_service(
                    service_name="sing-box-profile-sync",
                    serve_args=["/data/adb/sing-box-profile/sing_box_profile.py", "serve"],
                    working_dir=root,
                    endpoints_summary="http://127.0.0.1:18080/",
                    log_file=cache_dir / "sync.log",
                    force=True,
                    start_now=False,
                    port=18080,
                    sfa_autostart=False,
                )
                self.assertEqual(rc, 0)
                self.assertFalse(autostart_path.exists())
                set_comp.assert_not_called()

                # Recreate autostart script and verify uninstall removes it and re-enables BootReceiver.
                autostart_path.write_text("#!/system/bin/sh\n", encoding="utf-8")
                rc = sbp._uninstall_android_service("sing-box-profile-sync")
                self.assertEqual(rc, 0)
                self.assertFalse((svc_dir / "sing-box-profile-sync.sh").exists())
                self.assertFalse(autostart_path.exists())
                set_comp.assert_called_once_with(sbp.ANDROID_SFA_BOOT_RECEIVER, enabled=True)

            # Requesting --sfa-autostart on Termux backend raises RuntimeError.
            with patch("sing_box_profile._android_service_backend", return_value=("termux", svc_dir)):
                with self.assertRaises(RuntimeError):
                    sbp._install_android_service(
                        service_name="sing-box-profile-sync",
                        serve_args=["/data/adb/sing-box-profile/sing_box_profile.py", "serve"],
                        working_dir=root,
                        endpoints_summary="http://127.0.0.1:18080/",
                        log_file=cache_dir / "sync.log",
                        force=True,
                        start_now=False,
                        port=18080,
                        sfa_autostart=True,
                    )

    def test_http_server_routes_query_overrides_and_hot_reload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_file = root / "settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "check": "never",
                        "tailscale": {"enabled": True},
                        "internal_dns": {"enabled": False},
                        "profiles": {"main": {"url": "https://example.invalid/sub"}},
                    }
                ),
                encoding="utf-8",
            )
            logger = sbp.Logger(root / "test.log")
            gen = sbp.Generator(settings_file, sbp.CliOverrides(), root / "cache", logger)
            server = sbp.LocalSubscriptionServer(("127.0.0.1", 0), sbp.make_handler(gen, logger))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            upstream_bytes = json.dumps(sample_upstream_config()).encode("utf-8")
            try:
                with urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                    self.assertEqual(resp.status, 204)

                with patch("sing_box_profile.fetch_subscription", return_value=upstream_bytes) as fetch:
                    with urlopen(
                        Request(f"http://127.0.0.1:{port}/?log=info", headers={"User-Agent": "SFM/1.12"}),
                        timeout=5,
                    ) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                    fetch.assert_called_once_with("https://example.invalid/sub", "SFM/1.12")
                    self.assertEqual(data["log"]["level"], "info")
                    self.assertEqual(data["endpoints"][0]["tag"], sbp.TS_TAG)

                    with urlopen(f"http://127.0.0.1:{port}/config.json?ts=0", timeout=5) as resp:
                        data_no_ts = json.loads(resp.read().decode("utf-8"))
                    self.assertNotIn("endpoints", data_no_ts)

                    # Hot-reload settings.json without restarting the HTTP server.
                    settings_file.write_text(
                        json.dumps(
                            {
                                "check": "never",
                                "tailscale": {"enabled": False},
                                "internal_dns": {
                                    "enabled": True,
                                    "server": "192.168.1.1",
                                    "domain_suffix": ["lab.example"],
                                },
                                "profiles": {"main": {"url": "https://example.invalid/sub"}},
                            }
                        ),
                        encoding="utf-8",
                    )
                    with urlopen(f"http://127.0.0.1:{port}/config.json", timeout=5) as resp:
                        data_reloaded = json.loads(resp.read().decode("utf-8"))
                    self.assertNotIn("endpoints", data_reloaded)
                    dns_tags = {s["tag"] for s in data_reloaded["dns"]["servers"]}
                    self.assertIn(sbp.INTERNAL_DNS_TAG, dns_tags)

                with self.assertRaises(HTTPError) as ctx_bad:
                    urlopen(f"http://127.0.0.1:{port}/?log=invalid", timeout=5)
                self.assertEqual(ctx_bad.exception.code, 400)

                with self.assertRaises(HTTPError) as ctx_404:
                    urlopen(f"http://127.0.0.1:{port}/unknown", timeout=5)
                self.assertEqual(ctx_404.exception.code, 404)

                # Hot-add a named profile and serve it via /backup and /backup.json.
                backup_file = root / "backup.url"
                backup_file.write_text("https://backup.invalid/sub\n", encoding="utf-8")
                settings_file.write_text(
                    json.dumps(
                        {
                            "default_profile": "main",
                            "check": "never",
                            "tailscale": {"enabled": True},
                            "profiles": {
                                "main": {"url": "https://example.invalid/sub"},
                                "backup": {
                                    "url_file": "backup.url",
                                    "user_agent": "sing-box/1.14.0",
                                    "tailscale": {"enabled": False},
                                },
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                with patch("sing_box_profile.fetch_subscription", return_value=upstream_bytes) as fetch:
                    with urlopen(f"http://127.0.0.1:{port}/backup", timeout=5) as resp:
                        backup_data = json.loads(resp.read().decode("utf-8"))
                    fetch.assert_called_once_with("https://backup.invalid/sub", "sing-box/1.14.0")
                    self.assertNotIn("endpoints", backup_data)

                    with urlopen(f"http://127.0.0.1:{port}/backup.json?ts=1", timeout=5) as resp:
                        backup_ts_data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(backup_ts_data["endpoints"][0]["tag"], sbp.TS_TAG)

                # Multi-profile without default_profile or 'main' returns 404 on /.
                settings_file.write_text(
                    json.dumps(
                        {
                            "check": "never",
                            "profiles": {
                                "a": {"url": "https://a.invalid/sub"},
                                "b": {"url": "https://b.invalid/sub"},
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                with self.assertRaises(HTTPError) as ctx_no_default:
                    urlopen(f"http://127.0.0.1:{port}/", timeout=5)
                self.assertEqual(ctx_no_default.exception.code, 404)
            finally:
                server.shutdown()
                server.server_close()

    def test_upstream_subscription_headers_passthrough_and_cache_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings_file = root / "settings.json"
            settings_file.write_text(
                json.dumps(
                    {
                        "check": "never",
                        "tailscale": {"enabled": False},
                        "profiles": {"main": {"url": "https://example.invalid/sub"}},
                    }
                ),
                encoding="utf-8",
            )
            logger = sbp.Logger(root / "test.log")
            gen = sbp.Generator(settings_file, sbp.CliOverrides(), root / "cache", logger)
            server = sbp.LocalSubscriptionServer(("127.0.0.1", 0), sbp.make_handler(gen, logger))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            upstream_bytes = json.dumps(sample_upstream_config()).encode("utf-8")
            fake_headers = {
                "subscription-userinfo": "upload=1024; download=2048; total=1073741824; expire=1800000000",
                "Profile-Title": "base64:RHVtcGFpbg==",
                "profile-update-interval": "24",
                "Profile-Web-Page-Url": "https://example.invalid/tok/stats",
                "Content-Disposition": 'attachment; filename="Dumpain.json"',
                "X-Ignore-Me": "should-not-forward",
                "Set-Cookie": "bad=1",
            }

            class _FakeResp:
                headers = fake_headers

                def read(self) -> bytes:
                    return upstream_bytes

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    return False

            fake_opener = Mock()
            fake_opener.open.return_value = _FakeResp()

            try:
                with patch("sing_box_profile.build_opener", return_value=fake_opener):
                    with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertEqual(
                            resp.headers.get("Subscription-Userinfo"),
                            "upload=1024; download=2048; total=1073741824; expire=1800000000",
                        )
                        self.assertEqual(resp.headers.get("Profile-Title"), "base64:RHVtcGFpbg==")
                        self.assertEqual(resp.headers.get("Profile-Update-Interval"), "24")
                        self.assertEqual(
                            resp.headers.get("Profile-Web-Page-Url"),
                            "https://example.invalid/tok/stats",
                        )
                        self.assertEqual(
                            resp.headers.get("Content-Disposition"),
                            'attachment; filename="Dumpain.json"',
                        )
                        self.assertIsNone(resp.headers.get("X-Ignore-Me"))
                        self.assertIsNone(resp.headers.get("Set-Cookie"))
                        body = json.loads(resp.read().decode("utf-8"))
                        self.assertIn("outbounds", body)

                # HEAD request also returns forwarded headers with empty body.
                with patch("sing_box_profile.fetch_subscription", side_effect=RuntimeError("upstream down")):
                    req = Request(f"http://127.0.0.1:{port}/", method="HEAD")
                    with urlopen(req, timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertEqual(
                            resp.headers.get("Subscription-Userinfo"),
                            "upload=1024; download=2048; total=1073741824; expire=1800000000",
                        )
                        self.assertEqual(resp.read(), b"")

                    # GET fallback from cache also preserves forwarded headers.
                    with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertEqual(
                            resp.headers.get("Subscription-Userinfo"),
                            "upload=1024; download=2048; total=1073741824; expire=1800000000",
                        )
                        self.assertEqual(resp.headers.get("Profile-Title"), "base64:RHVtcGFpbg==")

                # CRLF header injection values are discarded.
                sanitized = sbp.extract_forwarded_headers(
                    {
                        "Subscription-Userinfo": "upload=1; download=2\r\nEvil: injected",
                        "Profile-Title": "  clean-title  ",
                    }
                )
                self.assertEqual(sanitized, {"Profile-Title": "clean-title"})
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
