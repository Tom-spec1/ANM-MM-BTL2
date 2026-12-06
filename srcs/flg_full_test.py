"""FLG: full-logic-gate regression tests; run only in isolated review worktree."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import lab
import common_tests


class FullLogicGateTests(unittest.TestCase):
    def test_FLG01_preflight_must_fail_when_docker_unavailable(self):
        calls=[]
        def fake_run(cmd, **kw):
            calls.append(cmd[0])
            rc=1 if cmd[:2] == ['docker','info'] else 0
            return SimpleNamespace(returncode=rc,stdout='' if rc else 'OK',stderr='Permission denied' if rc else '')
        with patch.object(lab.subprocess,'run',side_effect=fake_run), \
             patch.object(sys,'argv',['lab.py','preflight']), \
             contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises((RuntimeError,subprocess.CalledProcessError)):
                lab.main()
        self.assertIn('docker',calls)

    def test_FLG02_eve_test_window_handles_more_than_2000_events(self):
        events=[json.dumps({'event_type':'alert','alert':{'signature_id':1000001,'action':'allowed'}})
                for _ in range(2500)]
        rows=events.copy()
        def fake_dc(*args,**kwargs):
            if 'stat' in args:
                payload=('\n'.join(rows)+'\n').encode()
                return SimpleNamespace(stdout=f'42:{len(payload)}\n',stderr='',returncode=0)
            if 'tail' in args:
                start=int(args[args.index('-c')+1][1:])-1
                payload=('\n'.join(rows)+'\n').encode()
                return SimpleNamespace(stdout=payload[start:].decode(),stderr='',returncode=0)
            raise AssertionError(args)
        with patch.object(lab,'dc',side_effect=fake_dc):
            before=lab.eve_cursor()
            rows.append(json.dumps({'event_type':'alert','alert':{'signature_id':1000003,'action':'blocked'}}))
            new=lab.eve_alerts_since(before)
        self.assertEqual(len(new),1)
        self.assertEqual(new[0]['alert']['signature_id'],1000003)

    def test_FLG02b_eve_cursor_handles_rotation_and_partial_write(self):
        state={'inode':'1','data':b''}
        def fake_dc(*args,**kwargs):
            if 'stat' in args:
                return SimpleNamespace(stdout=f"{state['inode']}:{len(state['data'])}\n",
                                       returncode=0)
            if 'tail' in args:
                offset=int(args[args.index('-c')+1][1:])-1
                return SimpleNamespace(stdout=state['data'][offset:].decode(),returncode=0)
            raise AssertionError(args)
        with patch.object(lab,'dc',side_effect=fake_dc):
            mark=lab.eve_cursor()
            state['data']=b'{"event_type":"alert"'
            self.assertEqual(lab.eve_alerts_since(mark),[])
            state['data']=b'{"event_type":"alert","alert":{"signature_id":1000004}}\n'
            self.assertEqual([x['alert']['signature_id'] for x in lab.eve_alerts_since(mark)],[1000004])
            mark=lab.eve_cursor()
            state['inode']='2'
            state['data']=b'{"event_type":"alert","alert":{"signature_id":1000007}}\n'
            self.assertEqual([x['alert']['signature_id'] for x in lab.eve_alerts_since(mark)],[1000007])

    def test_FLG03_rule_generator_must_follow_explicit_plan_not_global(self):
        p=lab.plan('2433220')
        p['service_rules']=[]
        nft=lab.nft_template(p)
        self.assertNotIn('tcp dport 443 ct state new counter accept',nft,
                         'Generator silently ignores plan[service_rules]')

    def test_FLG04_siem_sample_is_bounded_by_last_350_but_cannot_claim_global_coverage(self):
        sys.path.insert(0, str(Path('siem').resolve()))
        import verify_siem as s
        q=[]
        def fake_docker(*args):
            q.extend(args)
            return '{}'
        with patch.object(s,'docker',side_effect=fake_docker):
            try:s.elastic_search()
            except Exception:pass
        # Must use an aggregation covering ALL hits (not just a top-350 sample).
        # The current code claims all 14 SIDs based only on 350 most recent.
        source=Path(s.__file__).read_text()
        self.assertNotIn("'size': 350",source)

    def test_FLG05_each_generated_allow_has_positive_and_negative_contract(self):
        p=lab.plan('2433220')
        all_rules=set(tuple(v) for v in lab.RULES)
        service=set(tuple(v) for v in lab.SERVICE_RULES)
        self.assertEqual(len(service),9)
        self.assertEqual(len(set([x[0] for x in lab.CASES])),11)
        self.assertEqual(len(set([x[0] for x in common_tests.SERVICE_CASES])),13)
        for tid,src,dst,kind,port,allowed in common_tests.SERVICE_CASES:
            zone='vpn' if src=='remote' and dst=='office' else lab.HOSTS[src][0]
            protocol='udp' if kind=='dns-udp' else 'tcp'
            key=(zone,lab.HOSTS[dst][0],dst,protocol,port)
            self.assertEqual(allowed,key in service,(tid,key))

    def test_FLG06_address_generation_property_randomized(self):
        import ipaddress
        rng=random.Random(20261206)
        for i in range(800):
            n=str(rng.randrange(0,10**7)).zfill(7)
            plan=lab.plan(n)
            nets=[ipaddress.ip_network(s) for s in plan['subnets'].values()]
            self.assertTrue(all(not x.overlaps(y) for j,x in enumerate(nets) for y in nets[j+1:]))
            self.assertEqual(len(set(plan['hosts'].values())),len(plan['hosts']))
            self.assertTrue(ipaddress.ip_address(plan['vpn_client']) in ipaddress.ip_network(plan['subnets']['vpn']))
            self.assertEqual(plan['subnets']['dmz'],f'10.{int(n)%200}.1.0/24')

    def test_FLG07_siem_must_validate_live_sources_against_stale_report(self):
        # A report from a past run must not allow a new session to claim
        # fresh end-to-end SIEM acceptance just because old ES docs exist.
        path=Path('siem/verify_siem.py')
        source=path.read_text()
        self.assertTrue(any(token in source for token in ('started_at','run_id','acceptance_id','session_id')),
                        'SIEM verifier never relates indexed alerts to the current IDS/IPS acceptance run')

    def test_FLG08_invalid_mssv_rejected_always(self):
        for val in (None,'','000','invalid','12;touch /tmp/x','１２３４５６７'):
            with self.assertRaises(ValueError):lab.plan(val)

    def test_FLG09_isolation_compose_cannot_publish_core_ports(self):
        p=lab.plan('2433220')
        compose=lab.compose(p)
        for name in ('firewall','web','office','outside','remote','switch'):
            s=compose['services'][name]
            self.assertEqual(s['network_mode'],'none')
            self.assertNotIn('ports',s)
            self.assertNotIn('privileged',s)
        self.assertEqual(compose['services']['kibana']['ports'],['127.0.0.1:5601:5601'])

    def test_FLG10_source_test_provenance_for_every_live_case(self):
        cases=[x[0] for x in lab.CASES]+['T12']+[f'S{i:02d}' for i in range(12)]+\
               [x[0] for x in common_tests.SERVICE_CASES]+[f'Q{i:02d}' for i in range(1,8)]
        self.assertEqual(len(cases),44)
        self.assertEqual(len(set(cases)),44)
        self.assertEqual(len([r for r in lab.render_rules(lab.plan('2433220')).splitlines()
                              if r.startswith(('alert ','drop '))]),14)

    def test_FLG11_siem_filebeat_must_stay_private(self):
        p=lab.plan('2433220'); spec=lab.compose(p)
        self.assertTrue(spec['networks']['monitoring']['internal'])
        for n in ('filebeat','elasticsearch'):
            self.assertNotIn('ports',spec['services'][n])
        self.assertIn(':ro',spec['services']['filebeat']['volumes'][-1])


if __name__=='__main__':
    unittest.main(verbosity=2)
