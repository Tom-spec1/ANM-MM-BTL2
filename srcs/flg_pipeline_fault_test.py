"""Cross-component FLG: network ACL, mode consistency, rollback and generation."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import collections,hashlib,io,json,random,re,subprocess,sys,tempfile,unittest
import lab,common_tests,run_full_acceptance as runner

class PipelineFaultTests(unittest.TestCase):
 def setUp(self):self.p=lab.plan('2433220')
 def test_FLG19_forward_acl_exactly_matches_plan(self):
  s=lab.nft_template(self.p)
  regex=r'iifname "@(\w+)@" oifname "@(\w+)@" ip saddr ([^ ]+) ip daddr ([^ ]+) (tcp|udp) dport (\d+) ct state new counter accept'
  actual={(a,b,src,dest,proto,int(port))
          for a,b,src,dest,proto,port in re.findall(regex,s)}
  expected=set()
  for a,b,host,port in self.p['rules']:
   src=self.p['vpn_client']+'/32' if a=='vpn' else self.p['subnets'][a]
   expected.add((a,b,src,self.p['hosts'][host],'tcp',port))
  for a,b,host,proto,port in self.p['service_rules']:
   src=self.p['vpn_client']+'/32' if a=='vpn' else self.p['subnets'][a]
   expected.add((a,b,src,self.p['hosts'][host],proto,port))
  self.assertEqual(actual,expected)
  self.assertEqual(len(actual),13)
 def test_FLG20_negative_ports_and_disallowed_office_are_denied(self):
  s=lab.nft_template(self.p)
  for port in (21,25,110,123,135,139,445,587,993,1433,3306,3389,5900):
   self.assertNotRegex(s,rf'\bdport {port}\b.*ct state new counter accept')
  self.assertNotIn('oifname "@internal@" ip saddr 10.20.3.0/24 ip daddr 10.20.2.10 tcp dport 22',s)
  self.assertIn('counter name forward_drop drop',s)
 def test_FLG21_spoof_invalid_and_ipv6_before_established(self):
  s=lab.nft_template(self.p)
  forward=s.split(' chain forward {')[1]
  for z in lab.ZONES:
   self.assertIn(f'iifname "@{z}@" ip saddr !=',forward)
  self.assertLess(forward.index('ct state invalid'),forward.index('ct state established'))
  self.assertLess(forward.index('meta nfproto ipv6'),forward.index('ct state established'))
 def test_FLG22_queue_priority_before_acl_no_bypass(self):
  s=lab.nft_template(self.p)
  self.assertIn('hook forward priority -100',s)
  self.assertIn('hook forward priority 0',s)
  self.assertIn('meta l4proto { tcp, udp }',s)
  self.assertIn('queue num 1',s)
  self.assertNotIn('queue num 1 bypass',s)
 def test_FLG23_both_suricata_modes_same_signatures(self):
  ids=lab.render_rules(self.p,'ids')
  ips=lab.render_rules(self.p,'ips')
  id_signatures=re.findall(r'sid:(\d+);',ids)
  ip_signatures=re.findall(r'sid:(\d+);',ips)
  self.assertEqual(sorted(id_signatures),sorted(ip_signatures))
  self.assertEqual(len(set(ip_signatures)),14)
  self.assertEqual(sum(x.startswith('drop ') for x in ips.splitlines()),8)
  self.assertEqual(sum(x.startswith('drop ') for x in ids.splitlines()),0)
 def test_FLG24_runtime_digest_catches_stale_loaded_rules(self):
  def fake_dc(*args,**kw):
   return SimpleNamespace(returncode=0,stdout='0'*64)
  with patch.object(lab,'dc',side_effect=fake_dc):
   with self.assertRaisesRegex(RuntimeError,'Loaded Suricata rules differ'):
    lab.assert_running_rules_match_generated()
  with patch.object(lab,'dc',return_value=SimpleNamespace(returncode=0,stdout=lab.rule_digest()+'\n')):
   lab.assert_running_rules_match_generated()
 def test_FLG25_runner_does_not_advance_after_a_failed_stage(self):
  with tempfile.TemporaryDirectory() as td:
   log=Path(td)/'acceptance.log'
   calls=[]
   def fake_run(title,cmd,handle):
    calls.append(title)
    return 13 if len(calls)==2 else 0
   with patch.object(runner,'LOG',log),patch.object(runner,'STEPS',runner.STEPS[:3]),\
        patch.object(runner,'run',side_effect=fake_run),patch.object(runner.os,'geteuid',return_value=0):
    result=runner.main()
   self.assertEqual(result,13)
   self.assertEqual(len(calls),2)
   self.assertIn('INCOMPLETE',log.read_text())
 def test_FLG26_generate_random_modes_without_touching_project(self):
  rng=random.Random(561263)
  with tempfile.TemporaryDirectory() as td:
   with patch.object(lab,'GEN',Path(td)):
    for _ in range(75):
     mssv=str(rng.randrange(0,10**9)).zfill(9)
     mode='ids' if rng.randrange(2) else 'ips'
     p=lab.generate(mssv,mode)
     self.assertEqual(json.loads((Path(td)/'plan.json').read_text()),p)
     self.assertEqual((Path(td)/'firewall.nft').read_text(),lab.nft_template(p))
     self.assertEqual((Path(td)/'local.rules').read_text(),lab.render_rules(p,mode))
     self.assertEqual(json.loads((Path(td)/'compose.json').read_text()),lab.compose(p))
     self.assertEqual((Path(td)/'mode.txt').read_text().strip(),mode)
 def test_FLG27_source_revision_digest_changes_after_code_mutation(self):
  one=lab.source_digest()
  original=lab.ROOT/'siem/verify_siem.py'
  data=original.read_bytes()
  try:
   original.write_bytes(data+b'\n# temporary FLG mutation\n')
   two=lab.source_digest()
   self.assertNotEqual(one,two)
  finally:
   original.write_bytes(data)
  self.assertEqual(one,lab.source_digest())
 def test_FLG29_preflight_only_requires_host_tools(self):
  from unittest.mock import patch
  calls=[]
  def fake_run(cmd,**kwargs):
   calls.append(cmd[0])
   return SimpleNamespace(returncode=0,stdout='OK',stderr='')
  with patch.object(lab.subprocess,'run',side_effect=fake_run),       patch.object(sys,'argv',['lab.py','preflight']),       patch('sys.stdout',new_callable=io.StringIO):
   self.assertEqual(lab.main(),0)
  self.assertEqual(calls,['docker','docker','ip','nsenter'])
  self.assertNotIn('wg',calls)

 def test_FLG30_siem_preflight_low_memory_must_fail(self):
  def fake_run(cmd,**kwargs):
   return SimpleNamespace(returncode=0,stdout='OK',stderr='')
  with patch.object(lab.subprocess,'run',side_effect=fake_run),       patch.object(lab,'siem_memory_available_kib',return_value=1024),       patch.object(sys,'argv',['lab.py','preflight','--siem']),       patch('sys.stdout',new_callable=io.StringIO):
   with self.assertRaisesRegex(RuntimeError,'at least 3 GiB'):
    lab.main()

 def test_FLG28_isolated_stack_readonly_elastic_log_volume(self):
  c=lab.compose(self.p)
  for name in ('firewall','switch','web','outside','office','remote'):
   self.assertEqual(c['services'][name]['network_mode'],'none')
  self.assertIn('suricata_logs:/var/log/suricata:ro',c['services']['filebeat']['volumes'])
  self.assertNotIn('ports',c['services']['elasticsearch'])
  self.assertEqual(c['services']['kibana']['ports'],['127.0.0.1:5601:5601'])

if __name__=='__main__':unittest.main(verbosity=2)
