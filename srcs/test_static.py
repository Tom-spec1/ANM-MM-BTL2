"""Offline unit tests: pure Python static properties, NOT proof of live NFQUEUE."""
import ipaddress
import json
import pathlib
import re
import unittest
import lab


class UnifiedTests(unittest.TestCase):
    def setUp(self):
        self.p = lab.plan('2433220')

    def test_dynamic_dmz_mssv(self):
        for mssv in ('2433220','2400123','2312345','0000000','9999999'):
            self.assertEqual(lab.plan(mssv)['subnets']['dmz'],
                             f'10.{int(mssv)%200}.1.0/24')

    def test_mssv_validation(self):
        for invalid in ('', 'ab1', '123', '-1234567', '1234567;rm -rf /', 2433220, None):
            with self.assertRaises(ValueError):
                lab.plan(invalid)

    def test_no_subnet_overlap(self):
        nets = [ipaddress.ip_network(x) for x in self.p['subnets'].values()]
        self.assertTrue(all(not a.overlaps(b) for i, a in enumerate(nets) for b in nets[i+1:]))

    def test_unique_host_addresses(self):
        ips = list(self.p['hosts'].values()) + list(self.p['gateways'].values()) + [self.p['vpn_server'], self.p['vpn_client']]
        self.assertEqual(len(ips), len(set(ips)))

    def test_preserves_whitelist(self):
        self.assertEqual(len(lab.RULES), 4)
        self.assertEqual(lab.RULES[-1], ('vpn','internal','office',8080))
        self.assertEqual(len(lab.CASES), 11)
        for tid,src,dst,port,allow in lab.CASES:
            src_zone = 'vpn' if src == 'remote' and dst == 'office' else lab.HOSTS[src][0]
            dst_zone = lab.HOSTS[dst][0]
            self.assertEqual(allow, (src_zone,dst_zone,dst,port) in lab.RULES, tid)

    def test_firewall_default_drop(self):
        s = lab.nft_template(self.p)
        self.assertEqual(s.count('policy drop;'), 2)
        self.assertIn('ct state established,related counter accept', s)
        self.assertEqual(s.count('ct state new counter accept'), 4)
        self.assertIn('iifname "@vpn@" ip saddr != 10.20.4.2/32', s)
        self.assertIn('counter name forward_drop drop', s)
        self.assertNotIn('accept all', s)

    def test_nfqueue_before_firewall_and_fail_closed(self):
        s = lab.nft_template(self.p)
        self.assertLess(s.index('chain inspect {'), s.index('chain forward {'))
        self.assertIn('type filter hook forward priority -100; policy accept;', s)
        self.assertIn('type filter hook forward priority 0; policy drop;', s)
        self.assertIn('queue num 1', s)
        self.assertNotIn('queue num 1 bypass', s)
        self.assertIn('counter name inspect_packets queue num 1', s)

    def test_wireguard_handshake_not_queued(self):
        s = lab.nft_template(self.p)
        self.assertIn('udp dport 51820 counter accept', s)
        inspect = s.split('chain inspect {')[1].split('chain forward {')[0]
        self.assertIn('meta l4proto tcp', inspect)
        self.assertNotIn('udp', inspect)

    def test_compose_isolated_core(self):
        services = lab.compose(self.p)['services']
        for name in ('firewall','switch','web','office','outside','remote','keygen'):
            s = services[name]
            self.assertEqual(s['network_mode'], 'none')
            self.assertEqual(s['cap_drop'], ['ALL'])
            self.assertNotIn('ports', s)
            self.assertNotIn('privileged', s)
        self.assertNotIn('client_keys:/keys:ro', services['firewall']['volumes'])
        self.assertNotIn('server_keys:/keys:ro', services['remote']['volumes'])

    def test_monitoring_separation(self):
        spec = lab.compose(self.p)
        self.assertTrue(spec['networks']['monitoring']['internal'])
        self.assertEqual(spec['services']['kibana']['ports'], ['127.0.0.1:5601:5601'])
        for name in ('filebeat','elasticsearch','kibana'):
            self.assertEqual(spec['services'][name]['profiles'], ['siem'])
            self.assertEqual(spec['services'][name]['networks'], ['monitoring'])
        self.assertNotIn('ports', spec['services']['elasticsearch'])
        self.assertNotIn('ports', spec['services']['filebeat'])
        self.assertIn('suricata_logs:/var/log/suricata:ro', spec['services']['filebeat']['volumes'])

    def test_suricata_runs_inside_firewall(self):
        spec = lab.compose(self.p)
        f = spec['services']['firewall']
        self.assertIn('NET_ADMIN', f['cap_add'])
        self.assertIn('NET_RAW', f['cap_add'])
        self.assertIn('./local.rules:/lab/local.rules:ro', f['volumes'])
        self.assertIn('suricata_logs:/var/log/suricata', f['volumes'])
        self.assertNotIn('suricata', spec['services'])  # not a separate, bypassing network node

    def test_rule_quoted_fields_have_no_unescaped_semicolons(self):
        # A raw semicolon in Suricata pcre option broke SID 1000008
        # and prevented the entire Firewall from starting.
        for mode in ('ips', 'ids'):
            for n, line in enumerate(lab.render_rules(self.p, mode).splitlines(), 1):
                if not line.strip() or line.lstrip().startswith('#'):
                    continue
                quoted = False
                escaped = False
                for ch in line:
                    if escaped:
                        escaped = False
                        continue
                    if ch == '\\':
                        escaped = True
                        continue
                    if ch == '"':
                        quoted = not quoted
                    if ch == ';' and quoted:
                        self.fail(f'Unescaped ; in quoted rule (mode={mode}, line={n}): {line}')
                self.assertFalse(quoted, f'Unterminated quote: {mode}:{n}')

    def test_command_injection_pattern_is_still_reachable(self):
        import re
        source = next(line for line in lab.render_rules(self.p).splitlines()
                      if 'sid:1000008;' in line)
        expression = re.search(r'pcre:"(/.*?/i)"', source)
        self.assertIsNotNone(expression)
        pcre = expression.group(1)
        self.assertTrue(pcre.startswith('/') and pcre.endswith('/i'))
        regex = re.compile(pcre[1:-2], re.IGNORECASE)
        self.assertIsNotNone(regex.search('/execute?cmd=;cat%20/etc/passwd'))
        self.assertIsNotNone(regex.search('/execute?cmd=%3bcat%20/etc/passwd'))

    def test_six_original_signatures_retained(self):
        rules = lab.render_rules(self.p)
        for sid in range(1000001,1000007):
            self.assertIn(f'sid:{sid};', rules)
        self.assertIn('content:"|32 34 33 33 32 32 30|"', rules)
        self.assertIn('http.user_agent; content:"EvilBot-C2"', rules)

    def test_extended_signatures_and_unique_ids(self):
        rules = lab.render_rules(self.p)
        sids = re.findall(r'\bsid:(\d+);', rules)
        self.assertEqual(len(sids), 10)
        self.assertEqual(len(sids), len(set(sids)))
        for sid in range(1000007,1000011):
            self.assertIn(str(sid), sids)

    def test_ips_ids_actions(self):
        ips = lab.render_rules(self.p, 'ips')
        ids = lab.render_rules(self.p, 'ids')
        self.assertEqual(len([r for r in ips.splitlines() if r.startswith('drop ')]), 6)
        self.assertEqual(len([r for r in ids.splitlines() if r.startswith('drop ')]), 0)
        self.assertEqual(len([r for r in ids.splitlines() if r.startswith('alert ')]), 10)

    def test_no_hardcoded_2_2_vmnet(self):
        for text in (lab.render_rules(self.p), lab.render_suricata(self.p), lab.nft_template(self.p)):
            self.assertNotIn('192.168.106', text)
            self.assertNotIn('172.17.0.2', text)
        self.assertIn('10.20.1.0/24', lab.render_suricata(self.p))
        self.assertIn('10.20.2.0/24', lab.render_suricata(self.p))

    def test_attack_suite_has_cleans_and_hits(self):
        self.assertEqual(len(lab.HTTP_CASES), 8)
        self.assertEqual(len({x[0] for x in lab.HTTP_CASES}), 8)
        self.assertEqual({x[1] for x in lab.HTTP_CASES}, set(range(1000003,1000011)))
        for t in lab.HTTP_CASES:
            self.assertTrue(t[2].startswith('/'))

    def test_generator_outputs_match(self):
        p = lab.plan(json.loads(lab.CFG.read_text())['leader_mssv'])
        self.assertEqual(json.loads((lab.GEN/'plan.json').read_text()), p)
        self.assertEqual(json.loads(lab.COMPOSE.read_text()), lab.compose(p))
        self.assertEqual((lab.GEN/'firewall.nft').read_text(), lab.nft_template(p))
        mode = (lab.GEN/'mode.txt').read_text().strip()
        self.assertEqual((lab.GEN/'local.rules').read_text(), lab.render_rules(p, mode))
        self.assertEqual((lab.GEN/'suricata.yaml').read_text(), lab.render_suricata(p))
        self.assertEqual((lab.GEN/'topology.dot').read_text(), lab.render_dot(p))

    def test_suricata_version_flag_consistent_with_release(self):
        # Suricata 7 supports '-V'; '--version' caused startup failure
        # after signature validation was already successful.
        entry = (lab.ROOT / 'entry.py').read_text(encoding='utf-8')
        labsrc = (lab.ROOT / 'lab.py').read_text(encoding='utf-8')
        dockerfile = (lab.ROOT / 'Dockerfile').read_text(encoding='utf-8')
        self.assertIn("run('suricata', '-V')", entry)
        self.assertIn("['suricata', '-V']", labsrc)
        self.assertIn('RUN suricata -V >/dev/null', dockerfile)
        self.assertNotIn("'suricata', '--version'", entry + labsrc)

    def test_no_host_docker_user_iptables(self):
        for filename in ('entry.py','lab.py','topology.py'):
            source = (lab.ROOT / filename).read_text()
            self.assertNotIn('iptables -F DOCKER-USER', source)
            self.assertNotIn('sudo modprobe', source)
            self.assertNotIn('network_mode: host', source)

    def test_no_preexisting_evidence_overwrite(self):
        self.assertNotEqual((lab.ROOT/'evidence'/'live.json'),
                            (lab.ROOT/'evidence'/'integrated_live.json'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
