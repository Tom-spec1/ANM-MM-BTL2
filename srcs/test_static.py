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
        self.assertEqual(s.count('ct state new counter accept'), 4 + len(lab.SERVICE_RULES))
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
        self.assertIn('meta l4proto { tcp, udp }', inspect)
        self.assertNotIn('51820', inspect)  # VPN UDP endpoint goes through INPUT, not FORWARD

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
        self.assertEqual(len(sids), 14)
        self.assertEqual(len(sids), len(set(sids)))
        for sid in range(1000007,1000015):
            self.assertIn(str(sid), sids)

    def test_ips_ids_actions(self):
        ips = lab.render_rules(self.p, 'ips')
        ids = lab.render_rules(self.p, 'ids')
        self.assertEqual(len([r for r in ips.splitlines() if r.startswith('drop ')]), 8)
        self.assertEqual(len([r for r in ids.splitlines() if r.startswith('drop ')]), 0)
        self.assertEqual(len([r for r in ids.splitlines() if r.startswith('alert ')]), 14)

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

    def test_common_protocol_permissions_and_real_endpoints(self):
        import common_tests
        for name in ('web', 'office'):
            self.assertIn('NET_BIND_SERVICE',
                          lab.compose(self.p)['services'][name]['cap_add'])
        for name in ('outside', 'remote'):
            self.assertNotIn('NET_BIND_SERVICE',
                             lab.compose(self.p)['services'][name]['cap_add'])
        for cap in ('SETUID','SETGID','SYS_CHROOT'):
            self.assertIn(cap,lab.compose(self.p)['services']['office']['cap_add'])
            self.assertNotIn(cap,lab.compose(self.p)['services']['web']['cap_add'])
        ports = {(a, b, h, proto, port)
                 for a,b,h,proto,port in lab.SERVICE_RULES}
        self.assertEqual(len(ports), 9)
        self.assertIn(('external','dmz','web','udp',53), ports)
        self.assertIn(('external','dmz','web','tcp',53), ports)
        self.assertIn(('external','dmz','web','tcp',443), ports)
        self.assertIn(('vpn','internal','office','tcp',22), ports)
        self.assertEqual(len(common_tests.SERVICE_CASES), 13)
        for tid,src,dst,kind,port,allowed in common_tests.SERVICE_CASES:
            zone = 'vpn' if src == 'remote' and dst == 'office' else lab.HOSTS[src][0]
            target = lab.HOSTS[dst][0]
            proto = 'udp' if kind == 'dns-udp' else 'tcp'
            self.assertEqual(allowed, (zone,target,dst,proto,port) in ports, tid)
        services = (lab.ROOT / 'common_services.py').read_text()
        dockerfile = (lab.ROOT / 'Dockerfile').read_text()
        for needed in ('dnsmasq', 'openssl', '/usr/sbin/sshd'):
            self.assertIn(needed, services)
        for needed in ('bind9-dnsutils', 'netcat-openbsd',
                       'openssh-server', 'openssl', 'dnsmasq'):
            self.assertIn(needed, dockerfile)

    def test_suricata_detects_common_protocol_extensions(self):
        signatures = lab.render_rules(self.p)
        checks = {1000011:'dns.query;', 1000012:'/.env',
                  1000013:'tls.sni;', 1000014:'http.method;'}
        for sid, content in checks.items():
            line = next(v for v in signatures.splitlines()
                        if f'sid:{sid};' in v)
            self.assertIn(content, line)
        cfg = lab.render_suricata(self.p)
        self.assertIn('HTTP_PORTS: "[80,8080]"', cfg)
        self.assertIn('dp: "[80,8080]"', cfg)
        inspect = lab.nft_template(self.p).split('chain inspect {')[1].split('chain forward {')[0]
        self.assertIn('tcp, udp', inspect)
        import common_tests
        self.assertEqual(len([x for x in common_tests.SERVICE_CASES if x[5]]), 11)

    def test_preexisting_case_coverage_unchanged(self):
        self.assertEqual(len(lab.CASES), 11)
        self.assertEqual(len(lab.HTTP_CASES), 8)
        self.assertEqual(len(lab.RULES), 4)

    def test_kibana_terms_fields_match_elasticsearch(self):
        source = (lab.ROOT / 'siem/setup_dashboard.py').read_text(encoding='utf-8')
        self.assertIn('resolve_es_fields()', source)
        self.assertIn("'alert.signature'", source)
        self.assertIn("'alert.action'", source)
        self.assertNotIn('alert.signature.keyword', source)
        self.assertNotIn('alert.action.keyword', source)

    def test_siem_verifier_rejects_broken_visualization_field_names(self):
        text = (lab.ROOT / 'siem/verify_siem.py').read_text(encoding='utf-8')
        self.assertIn("Kibana data view missing field:", text)
        self.assertIn("Kibana panel", text)
        self.assertIn("'unified-alert-signature': 'alert.signature'", text)
        self.assertIn("'unified-alert-action': 'alert.action'", text)

    def test_full_acceptance_runner_never_claims_early_report(self):
        code = (lab.ROOT / 'run_full_acceptance.py').read_text(encoding='utf-8')
        self.assertIn("('IDS 44-case live tests'", code)
        self.assertIn("('IPS 44-case live tests'", code)
        self.assertIn("('SIEM independent evidence'", code)
        self.assertIn("siem_live.json", code)
        self.assertNotIn('build_docs.py', code)
        self.assertNotIn('lab.py reset', code)

    def test_build_context_contains_new_service_and_rule_validation(self):
        ignore = (lab.ROOT / '.dockerignore').read_text()
        dockerfile = (lab.ROOT / 'Dockerfile').read_text()
        self.assertIn('!common_services.py', ignore)
        self.assertIn('!generated/', ignore)
        self.assertIn('!generated/local.rules', ignore)
        self.assertIn('!generated/suricata.yaml', ignore)
        self.assertIn('COPY entry.py common_services.py /lab/', dockerfile)
        self.assertIn('RUN suricata -T -c /tmp/btl2-rulecheck/suricata.yaml', dockerfile)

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
