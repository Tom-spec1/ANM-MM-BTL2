"""FLG SIEM contract/fault-injection tests. No Docker calls or network targets."""
import contextlib,datetime,io,json,os,sys,tempfile,unittest,uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent/'siem'))
import lab,verify_siem as s

class SIEMFaultTests(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root=Path(self.dir.name)
        (self.root/'evidence').mkdir()
        (self.root/'config.json').write_text(json.dumps({'leader_mssv':'2433220'}))
        self.run_id=uuid.uuid4().hex
        now=datetime.datetime.now(datetime.timezone.utc)
        before=(now-datetime.timedelta(minutes=5)).isoformat()
        after=(now-datetime.timedelta(minutes=2)).isoformat()
        self.required={f'T{i:02d}' for i in range(1,13)}|{f'S{i:02d}' for i in range(12)}|{f'P{i:02d}' for i in range(1,14)}|{f'Q{i:02d}' for i in range(1,8)}
        for mode in ('ids','ips'):
            d={'mode':mode,'mssv':'2433220','suite':'all','run_id':self.run_id,
               'started_at':before,'completed_at':after,'source_sha256':lab.source_digest(),
               'loaded_rules_sha256':lab.hashlib.sha256(lab.render_rules(lab.plan('2433220'),mode).encode()).hexdigest(),
               'total':44,'pass_count':44,'results':[{'id':ident,'pass':True} for ident in self.required]}
            (self.root/'evidence'/f'integrated_live_{mode}_expanded.json').write_text(json.dumps(d))
        self.saved={'kibana_dashboard_id':'btl2-unified'}
        self.patchers=[]
    def _kibana_read(self,url):
        if url=='/api/status':return {'version':{'number':'7.17.18'}}
        if '/dashboard/' in url:return {'id':'btl2-unified','attributes':{'panelsJSON':'[{"id":"1"}]'}}
        if '/index-pattern/' in url:return {'attributes':{'fields':json.dumps([{'name':n} for n in ('@timestamp','alert.signature','alert.action')])}}
        if '/visualization/' in url:
            field='alert.signature' if url.endswith('unified-alert-signature') else 'alert.action'
            if self.saved.get('bad_panel') and url.endswith('unified-alert-action'):
                field='alert.action.keyword'
            return {'attributes':{'visState':json.dumps({'aggs':[{'type':'terms','params':{'field':field}}]})}}
        raise AssertionError(url)
    def _es(self,started_at):
        self.assertTrue(started_at.startswith('20'))
        if self.saved.get('no_fresh_alerts'):return {'hits':{'total':{'value':0}},'aggregations':{}}
        return {'hits':{'total':{'value':175}},'aggregations':{
            'signature_ids':{'buckets':[{'key':sid} for sid in range(1000001,1000015)]},
            'actions':{'buckets':[{'key':'allowed'},{'key':'blocked'}]}}}
    def _run(self):
        with patch.object(s,'ROOT',self.root),patch.object(s,'EVIDENCE',self.root/'evidence'),\
             patch.object(s,'resolve_kibana',return_value='http://127.0.0.1:5601'),\
             patch.object(s,'kibana_read',side_effect=self._kibana_read),\
             patch.object(s,'docker',return_value='fake_filebeat_id'),\
             patch.object(s.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='true')),\
             patch.object(s,'elastic_search',side_effect=self._es),\
             patch.object(s.time,'sleep',return_value=None):
            return s.verify()
    def test_FLG12_valid_bound_session_and_all_14_sids(self):
        result=self._run()
        self.assertTrue(result['siem_verified'])
        self.assertEqual(result['run_id'],self.run_id)
        self.assertEqual(len(result['observed_signature_ids']),14)
        self.assertTrue((self.root/'evidence'/'siem_live.json').exists())
    def test_FLG13_reject_mixed_run_ids(self):
        path=self.root/'evidence'/'integrated_live_ids_expanded.json'
        data=json.loads(path.read_text());data['run_id']=uuid.uuid4().hex
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(RuntimeError,'different acceptance runs'):self._run()
        self.assertFalse((self.root/'evidence'/'siem_live.json').exists())
    def test_FLG14_reject_stale_older_than_24h(self):
        path=self.root/'evidence'/'integrated_live_ips_expanded.json'
        data=json.loads(path.read_text())
        date=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=5)).isoformat()
        data['started_at']=date;data['completed_at']=date
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(RuntimeError,'Stale or invalid'):self._run()
    def test_FLG15_reject_bad_kibana_panel_field(self):
        self.saved['bad_panel']=True
        with self.assertRaisesRegex(RuntimeError,'invalid field'):self._run()
    def test_FLG16_reject_no_fresh_ES_alerts(self):
        self.saved['no_fresh_alerts']=True
        with self.assertRaisesRegex(RuntimeError,'No fresh'):self._run()
    def test_FLG17_reject_source_mismatch(self):
        path=self.root/'evidence'/'integrated_live_ids_expanded.json'
        data=json.loads(path.read_text());data['source_sha256']='0'*64
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(RuntimeError,'source revision mismatch'):self._run()
    def test_FLG18_aggregation_query_not_limited_350(self):
        import urllib.request
        captured={}
        class DummyResponse:
            def __enter__(self):return self
            def __exit__(self,*args):return False
            def read(self):return b'{"hits":{"total":{"value":0}},"aggregations":{}}'
        def fake_open(req,timeout):
            captured['query']=json.loads(req.data)
            return DummyResponse()
        with patch.dict(os.environ,{'BTL2_ELASTIC_URL':'http://172.18.0.2:9200'}),\
             patch.object(urllib.request,'urlopen',side_effect=fake_open):
            s.elastic_search('2026-12-06T00:00:00+00:00')
        q=captured['query']
        self.assertEqual(q['size'],0)
        self.assertTrue(q['track_total_hits'])
        self.assertEqual(q['query']['bool']['filter'][1]['range']['@timestamp']['gte'],
                         '2026-12-06T00:00:00+00:00')
        self.assertEqual(q['aggs']['signature_ids']['terms']['size'],100)

if __name__=='__main__':unittest.main(verbosity=2)
