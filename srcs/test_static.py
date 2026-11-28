"""Offline checks, independent of Docker. They do not execute packet filters."""
import ipaddress, json, unittest, re
import lab

class ConfigTests(unittest.TestCase):
    def test_mssv_formula(self):
        for m in ['2400123','2312345','2252211','0000000','9999999']:
            p=lab.plan(m); self.assertEqual(p['subnets']['dmz'],f'10.{int(m)%200}.1.0/24')
            nets=[ipaddress.ip_network(x) for x in p['subnets'].values()]
            self.assertTrue(all(not a.overlaps(b) for i,a in enumerate(nets) for b in nets[i+1:]))
    def test_mssv_invalid(self):
        for m in ['','abc','123','1234567;','-1234567',1234567,None]:
            with self.assertRaises(ValueError): lab.plan(m)
    def test_addresses(self):
        p=lab.plan('2400123')
        addresses=list(p['gateways'].values())+list(p['hosts'].values())+[p['vpn_server'],p['vpn_client']]
        self.assertEqual(len(addresses),len(set(addresses)))
        for h,(z,_) in lab.HOSTS.items(): self.assertIn(ipaddress.ip_address(p['hosts'][h]),ipaddress.ip_network(p['subnets'][z]))
        for z,a in p['gateways'].items(): self.assertIn(ipaddress.ip_address(a),ipaddress.ip_network(p['subnets'][z]))
    def test_isolation(self):
        c=lab.compose(lab.plan('2400123')); s=c['services']
        self.assertNotIn('networks',c)
        self.assertEqual(set(s),{'switch','firewall','web','office','outside','remote','keygen'})
        for h,v in s.items():
            self.assertNotIn('ports',v); self.assertNotIn('networks',v); self.assertFalse(v.get('privileged',False)); self.assertEqual(v.get('network_mode'),'none')
            self.assertEqual(v['cap_drop'],['ALL'])
            if h in ('keygen','switch'): self.assertNotIn('cap_add',v)
            else: self.assertEqual(v['cap_add'],['NET_ADMIN'])
        self.assertNotIn('client_keys:/keys:ro',s['firewall']['volumes']); self.assertNotIn('server_keys:/keys:ro',s['remote']['volumes'])
    def test_policy_matrix(self):
        p=lab.plan('2400123'); text=lab.nft_template(p)
        # Extract actual new-flow rules from generated nft text. Validate all 12 directed zone pairs × 2 ports.
        forward=text.split(' chain forward {')[1]
        found=set(re.findall(r'iifname "@(\w+)@" oifname "@(\w+)@" ip saddr ([\d./]+) ip daddr ([\d.]+) tcp dport (\d+) ct state new counter accept',forward))
        expected={('external','dmz','10.123.3.0/24','10.123.1.10','8080'),('internal','dmz','10.123.2.0/24','10.123.1.10','8080'),('internal','external','10.123.2.0/24','10.123.3.10','8080'),('vpn','internal','10.123.4.0/24','10.123.2.10','8080')}
        self.assertEqual(found,expected)
        self.assertEqual(forward.count('ct state new counter accept'),4)
        self.assertIn('policy drop',forward); self.assertTrue(forward.strip().endswith('counter name forward_drop drop\n }\n}'))
        self.assertLess(forward.index('ct state invalid'),forward.index('ct state established,related'))
        self.assertLess(forward.index('ip saddr != 10.123.4.2/32'),forward.index('ct state established,related'))
        for a in lab.ZONES:
            for b in lab.ZONES:
                if a==b: continue
                for port in (8080,9090):
                    allowed=any(x[0]==a and x[1]==b and x[4]==str(port) for x in found)
                    self.assertEqual(allowed,port==8080 and (a,b) in {('external','dmz'),('internal','dmz'),('internal','external'),('vpn','internal')},(a,b,port))
    def test_input(self):
        t=lab.nft_template(lab.plan('2400123')).split(' chain forward {')[0]
        self.assertIn('policy drop',t); self.assertIn('iifname "@external@" ip saddr 10.123.3.0/24 ip daddr 10.123.3.254 udp dport 51820 counter accept',t)
        self.assertIn('counter name input_drop drop',t)
    def test_live_cases(self):
        p=lab.plan('2400123'); self.assertEqual(len({x[0] for x in lab.CASES}),11)
        for tid,src,dst,port,allow in lab.CASES:
            a='vpn' if src=='remote' and dst=='office' else lab.HOSTS[src][0]; b=lab.HOSTS[dst][0]
            self.assertEqual(allow,(a,b,dst,port) in lab.RULES,tid)
    def test_generated_files(self):
        p=lab.plan(json.loads(lab.CFG.read_text())['leader_mssv'])
        self.assertEqual(json.loads((lab.GEN/'plan.json').read_text()),p)
        self.assertEqual(json.loads(lab.COMPOSE.read_text()),lab.compose(p))
        self.assertEqual((lab.GEN/'firewall.nft').read_text(),lab.nft_template(p))
if __name__=='__main__': unittest.main(verbosity=2)
