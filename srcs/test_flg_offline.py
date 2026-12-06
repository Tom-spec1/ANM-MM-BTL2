"""Offline contract and boundary tests for the complete BTL2 network-security lab.

No Docker, sudo, network traffic, or host firewall changes.
Green tests prove static invariants, not live packet behavior.
Red benign-neighbor tests flag signatures requiring runtime confirmation.
"""
import hashlib
import ipaddress
import json
import re
import unittest
from pathlib import Path

import lab
import common_tests

ROOT = Path(__file__).resolve().parent
PLAN = lab.plan(json.loads((ROOT / "config.json").read_text())["leader_mssv"])
NFT = lab.nft_template(PLAN)
EXPECTED = {
    ("external", "dmz", "web", "tcp", 8080),
    ("internal", "dmz", "web", "tcp", 8080),
    ("internal", "external", "outside", "tcp", 8080),
    ("vpn", "internal", "office", "tcp", 8080),
    ("external", "dmz", "web", "tcp", 80),
    ("external", "dmz", "web", "tcp", 443),
    ("external", "dmz", "web", "udp", 53),
    ("external", "dmz", "web", "tcp", 53),
    ("internal", "dmz", "web", "tcp", 80),
    ("internal", "dmz", "web", "tcp", 443),
    ("internal", "dmz", "web", "udp", 53),
    ("internal", "dmz", "web", "tcp", 53),
    ("vpn", "internal", "office", "tcp", 22),
}
RULE_RE = re.compile(
    r'iifname "@(\w+)@" oifname "@(\w+)@" ip saddr ([\d./]+) '
    r'ip daddr ([\d.]+) (tcp|udp) dport (\d+) ct state new counter accept'
)

def parsed_accepts(ruletext):
    reverse_hosts = {ip: name for name, ip in PLAN["hosts"].items()}
    result = []
    for a, b, src, dest, proto, port in RULE_RE.findall(ruletext):
        result.append((a, b, reverse_hosts.get(dest, dest), proto, int(port)))
        expected_src = (PLAN["vpn_client"] + "/32"
                        if a == "vpn" else PLAN["subnets"][a])
        if src != expected_src:
            raise AssertionError("Source IP scope mismatch: " + repr((a, src)))
    return result

def sidline(sid):
    for line in (ROOT / "ids/local.rules.tpl").read_text().splitlines():
        if re.search(r"; sid:" + str(sid) + r";", line):
            return line
    raise AssertionError("SID missing " + str(sid))

class BTL2FullOfflineFLG(unittest.TestCase):
    def test_ipv4_subnets_separate_and_private(self):
        networks = [ipaddress.ip_network(s) for s in PLAN["subnets"].values()]
        self.assertEqual(len(set(networks)), 4)
        for i, net in enumerate(networks):
            self.assertTrue(net.is_private)
            for other in networks[i+1:]:
                self.assertFalse(net.overlaps(other))

    def test_current_generated_configuration_matches_source(self):
        self.assertEqual(json.loads((ROOT / "generated/plan.json").read_text()), PLAN)
        self.assertEqual((ROOT / "generated/firewall.nft").read_text(), NFT)
        self.assertEqual(json.loads((ROOT / "generated/compose.json").read_text()),
                         lab.compose(PLAN))

    def test_exact_allow_policy_no_extra_ports(self):
        actual = parsed_accepts(NFT)
        self.assertEqual(len(actual), len(EXPECTED))
        self.assertEqual(set(actual), EXPECTED)

    def test_all_288_source_target_protocol_port_matrix(self):
        actual = set(parsed_accepts(NFT))
        ports = (22, 53, 80, 443, 8080, 9090, 25, 3306, 6379)
        for a in lab.ZONES:
            for target, (b, _) in lab.HOSTS.items():
                for proto in ("tcp", "udp"):
                    for port in ports:
                        verdict = (a, b, target, proto, port) in actual
                        spec = (a, b, target, proto, port) in EXPECTED
                        with self.subTest(a=a, target=target, proto=proto, port=port):
                            self.assertEqual(verdict, spec)
        self.assertNotIn(("external", "internal", "office", "tcp", 22), actual)

    def test_nft_default_deny_and_antispoof(self):
        self.assertIn("type filter hook forward priority 0; policy drop;", NFT)
        self.assertIn("type filter hook input priority 0; policy drop;", NFT)
        self.assertIn("ct state invalid counter drop", NFT)
        self.assertIn("meta nfproto ipv6 counter name forward_drop drop", NFT)
        for zone in lab.ZONES:
            src = (PLAN["vpn_client"] + "/32" if zone == "vpn"
                   else PLAN["subnets"][zone])
            self.assertIn('iifname "@' + zone + '@" ip saddr != ' +
                          src + ' counter name forward_drop drop', NFT)

    def test_nfqueue_precedes_firewall_no_bypass(self):
        self.assertIn("hook forward priority -100", NFT)
        self.assertIn("meta l4proto { tcp, udp }", NFT)
        self.assertIn("queue num 1", NFT)
        self.assertNotIn("bypass", NFT)
        self.assertLess(NFT.index("chain inspect"), NFT.index("chain forward"))

    def test_wireguard_handshake_not_queued(self):
        self.assertIn("udp dport 51820 counter accept", NFT)
        self.assertIn("hook forward priority -100", NFT)
        self.assertNotIn(("vpn", "internal", "office", "udp", 51820), EXPECTED)

    def test_rule_sids_unique_and_mode_actions(self):
        ids = lab.render_rules(PLAN, "ids")
        ips = lab.render_rules(PLAN, "ips")
        for text, expected_drop in ((ids, 0), (ips, 8)):
            lines = [line for line in text.splitlines()
                     if line.startswith(("alert ", "drop "))]
            found = [int(re.search(r"; sid:(\d+);", line).group(1))
                     for line in lines]
            self.assertEqual(set(found), set(range(1000001, 1000015)))
            self.assertEqual(len(found), len(set(found)))
            self.assertEqual(sum(line.startswith("drop ") for line in lines),
                             expected_drop)
        self.assertEqual((ROOT / "generated/local.rules").read_text(),
                         lab.render_rules(PLAN,
                           (ROOT / "generated/mode.txt").read_text().strip()))

    def test_base_case_definitions_and_service_coverage(self):
        self.assertEqual(len(lab.CASES), 11)
        self.assertEqual(len(common_tests.SERVICE_CASES), 13)
        actual = set(parsed_accepts(NFT))
        for _, src, dest, kind, port, allowed in common_tests.SERVICE_CASES:
            zone = "vpn" if src == "remote" and dest == "office" else lab.HOSTS[src][0]
            dest_zone = lab.HOSTS[dest][0]
            proto = "udp" if kind == "dns-udp" else "tcp"
            self.assertEqual((zone, dest_zone, dest, proto, port) in actual,
                             allowed)

    def test_final_snapshot_receipts_are_consistent(self):
        evidence = ROOT / "evidence/live_verified_v2_20261206"
        summary = json.loads((evidence / "postrepair_acceptance_summary.json").read_text())
        self.assertEqual(summary["offline"], {"passed": 51, "total": 51})
        self.assertEqual(summary["live_total"], {"passed": 88, "total": 88})
        for mode in ("ids", "ips"):
            self.assertEqual(summary["live_modes"][mode]["passed"], 44)
            self.assertEqual(summary["live_modes"][mode]["total"], 44)
            filename = f"integrated_live_{mode}_expanded.json"
            raw = (evidence / filename).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),
                             summary["live_modes"][mode]["sha256"])
            data = json.loads(raw)
            self.assertEqual(data["pass_count"], data["total"])
            self.assertEqual(data["total"], 44)
        siem_data = (evidence / "siem_live.json").read_bytes()
        self.assertEqual(hashlib.sha256(siem_data).hexdigest(),
                         summary["siem"]["sha256"])
        self.assertTrue(json.loads(siem_data)["siem_verified"])

    def test_sqli_signature_does_not_hit_benign_book_title(self):
        # "O'Reilly" is a normal book-author search, not SQL injection.
        pattern = re.search(r'pcre:"/(.*)/i"', sidline(1000003)).group(1)
        self.assertIsNone(re.search(pattern, "/books?q=O'Reilly", re.I),
                          "SID 1000003 matches benign apostrophe in book-author search")

    def test_sqli_signature_still_detects_real_injection_examples(self):
        expression = re.search(r'pcre:"/(.*)/i"', sidline(1000003)).group(1)
        for attack in (
            "/vulnerabilities/sqli/?id=1%27%20OR%201=1--",
            "/lookup?x=1' OR 1=1--",
            "/lookup?x=UNION%20SELECT%20password",
            "/lookup?x=1%20AND%202=2",
        ):
            with self.subTest(attack=attack):
                self.assertIsNotNone(re.search(expression, attack, re.I))

    def test_no_legacy_slice_index_alert_cursor_call_sites(self):
        for filename in ("lab.py", "common_tests.py"):
            source = (ROOT / filename).read_text()
            self.assertNotIn("eve_alerts()[before:", source, filename)
            self.assertNotIn("len(eve_alerts())", source, filename)
            self.assertNotIn("len(lab.eve_alerts())", source, filename)

    def test_eve_timestamp_cursor_survives_rolling_log_tail(self):
        import datetime
        from types import SimpleNamespace
        from unittest import mock
        older = {
            "timestamp": "2026-12-06T03:01:00.000001+0000",
            "event_type": "alert", "alert": {"signature_id": 1000002},
        }
        current = {
            "timestamp": "2026-12-06T03:05:00.000001+0000",
            "event_type": "alert", "alert": {"signature_id": 1000012},
        }
        fake_tail = "\n".join(json.dumps(row) for row in (older, current))
        cutoff = datetime.datetime.fromisoformat(
            "2026-12-06T03:04:59+00:00").timestamp()
        with mock.patch.object(lab, "dc", return_value=SimpleNamespace(stdout=fake_tail)):
            got = lab.eve_alerts(cutoff)
            self.assertEqual([x["alert"]["signature_id"] for x in got], [1000012])

    def test_live_suite_targets_near_neighbor_false_positives(self):
        common = (ROOT / "common_tests.py").read_text()
        tests = (ROOT / "lab.py").read_text()
        for benign in ("/.environment", "notbeacon.lab.test", "notexfil.lab.test"):
            self.assertIn(benign, common)
        self.assertIn("not relevant_alerts", common)
        self.assertIn("x.get('dest_port') == port", common)
        self.assertIn("x.get('src_ip') == p['hosts']['outside']", common)
        self.assertIn("x.get('alert', {}).get('signature_id') == target_sid", common)
        self.assertIn("lab.eve_alerts(before)", common)
        self.assertIn("eve_alerts(before_alerts)", tests)
        self.assertIn("/books?q=O%27Reilly", tests)
        self.assertIn("and not clean_alerts", tests)

    def test_env_signature_does_not_hit_benign_environment_page(self):
        rule = sidline(1000012)
        self.assertIn("http.uri", rule)
        self.assertIn('content:"/.env"', rule)
        self.assertIn("startswith;", rule)
        expression = re.search(r'pcre:"/(.*)/i"', rule).group(1)
        self.assertIsNone(re.search(expression, "/.environment", re.I))
        for path in ("/.env", "/.env?k=1", "/.env/secrets"):
            self.assertIsNotNone(re.search(expression, path, re.I))

    def test_dns_exfil_signature_does_not_hit_unrelated_subdomain(self):
        rule = sidline(1000011)
        self.assertIn("dns.query; dotprefix;", rule)
        self.assertIn("endswith", rule)
        needle = re.search(r'content:"([^"]+)"', rule).group(1)
        self.assertTrue(("."+"secret.exfil.lab.test").endswith(needle))
        self.assertTrue(("."+"exfil.lab.test").endswith(needle))
        self.assertFalse(("."+"notexfil.lab.test").endswith(needle))

    def test_tls_sni_signature_does_not_hit_unrelated_subdomain(self):
        rule = sidline(1000013)
        self.assertIn("tls.sni", rule)
        needle = re.search(r'content:"([^"]+)"', rule).group(1)
        size = int(re.search(r"bsize:(\d+);", rule).group(1))
        self.assertEqual(len(needle), size)
        self.assertEqual("beacon.lab.test", needle)
        self.assertNotEqual(len("notbeacon.lab.test"), size)

    def test_clean_http_asserts_absence_of_all_false_positive_alerts(self):
        # Ensure clean-path test actually checks for every alert, not just blocked.
        source = (ROOT / "lab.py").read_text().split("def attack_tests(", 1)[1].split("def run_tests(", 1)[0]
        weak = "not any(x.get('alert', {}).get('action') == 'blocked' for x in clean_alerts)"
        self.assertFalse(weak in source,
                         "S00 test ignores benign HTTP alerts in IDS/IPS, only looks for blocked")

    def test_compose_boundary_cross_component_isolation(self):
        conf = lab.compose(PLAN)
        services = conf["services"]
        for role in ("firewall", "switch", "web", "office", "outside", "remote"):
            self.assertEqual(services[role]["network_mode"], "none")
            self.assertNotIn("ports", services[role])
        self.assertTrue(conf["networks"]["monitoring"]["internal"])
        self.assertEqual(services["kibana"]["ports"], ["127.0.0.1:5601:5601"])
        self.assertEqual(services["filebeat"]["volumes"][1],
                         "suricata_logs:/var/log/suricata:ro")

    def test_fault_injection_failed_case_cannot_publish_pass(self):
        import tempfile
        import contextlib
        import io
        from types import SimpleNamespace
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            gen = root / "generated"
            gen.mkdir()
            (gen / "mode.txt").write_text("ips\n")
            def fail_case(plan, results):
                results.append({"id": "FAULT_INJECTED", "pass": False})
            def no_cases(plan, results, *args):
                return None
            with mock.patch.object(lab, "ROOT", root), \
                 mock.patch.object(lab, "GEN", gen), \
                 mock.patch.object(lab, "base_tests", fail_case), \
                 mock.patch.object(common_tests, "service_tests", no_cases), \
                 mock.patch.object(lab, "attack_tests", no_cases), \
                 mock.patch.object(common_tests, "signature_tests", no_cases), \
                 mock.patch.object(lab, "dc", return_value=SimpleNamespace(stdout="")):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertFalse(lab.run_tests(PLAN, "all"))
            payload = json.loads((root / "evidence/integrated_live_ips_expanded.json").read_text())
            self.assertEqual((payload["pass_count"], payload["total"]), (0, 1))
            self.assertFalse(payload["results"][0]["pass"])

    def test_preflight_must_fail_when_docker_dependency_fails(self):
        import contextlib
        import io
        from types import SimpleNamespace
        from unittest import mock
        fake = SimpleNamespace(returncode=1, stdout="", stderr="permission denied")
        with mock.patch.object(lab.subprocess, "run", return_value=fake), \
             mock.patch.object(lab.sys, "argv", ["lab.py", "preflight"]), \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertNotEqual(lab.main(), 0,
                                "preflight incorrectly reports success when Docker fails")

if __name__ == "__main__":
    unittest.main(verbosity=2)
