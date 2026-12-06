"""FLG read-only active-service probe. Never starts/stops Docker or mutates ES."""
from pathlib import Path
import datetime,json,subprocess,urllib.request,urllib.error,sys
ROOT=Path(__file__).resolve().parent
def get(base,path):
 with urllib.request.urlopen(base+path,timeout=7) as response:
  if response.status!=200:raise RuntimeError(f'HTTP {response.status} at {path}')
  return json.load(response)
status={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'read_only':True,'live_deploy_generation':'prior accepted Docker stack',
        'checks':{}}
try:
 k='http://172.18.0.4:5601'
 e='http://172.18.0.2:9200'
 api=get(k,'/api/status')
 status['checks']['kibana_api_healthy']=api.get('status',{}).get('overall',{}).get('state') in ('green','available')
 dashboard=get(k,'/api/saved_objects/dashboard/btl2-unified')
 panels=json.loads(dashboard['attributes']['panelsJSON'])
 status['checks']['dashboard_panels_present']=len(panels)==2
 for vid,field in [('unified-alert-signature','alert.signature'),('unified-alert-action','alert.action')]:
  saved=get(k,'/api/saved_objects/visualization/'+vid)
  state=json.loads(saved['attributes']['visState'])
  terms={a.get('params',{}).get('field') for a in state['aggs'] if a.get('type')=='terms'}
  status['checks']['viz_'+vid]=field in terms
 sys.path.insert(0,str(ROOT/'siem'))
 import verify_siem as s
 import os
 os.environ['BTL2_ELASTIC_URL']=e
 es=s.elastic_search('2026-12-05T00:00:00+00:00')
 aggs=es['aggregations']
 signature_ids={str(b['key']) for b in aggs['signature_ids']['buckets']}
 actions={b['key']:b['doc_count'] for b in aggs['actions']['buckets']}
 status['checks']['es_all_14_sids']=set(map(str,range(1000001,1000015)))<=signature_ids
 status['checks']['es_allowed_and_blocked']={'allowed','blocked'}<=set(actions)
 status['es_alerts']=es['hits']['total']['value']
 status['es_actions']=actions
 status['es_signature_count']=len(signature_ids)
 proc=subprocess.run(['ps','-eo','comm=,args='],capture_output=True,text=True,check=True)
 rows=proc.stdout.splitlines()
 status['checks']['suricata_process_running']=any('suricata -c /lab/suricata.yaml' in x and '-q 1' in x for x in rows)
 status['checks']['filebeat_process_running']=any(x.strip().startswith('filebeat ') for x in rows)
except Exception as ex:
 status['error']=type(ex).__name__+': '+str(ex)[:350]
status['read_only_status']='PASS' if status['checks'] and all(status['checks'].values()) else 'INCOMPLETE'
output=ROOT/'evidence/flg_readonly_live.json'
output.parent.mkdir(parents=True,exist_ok=True)
output.write_text(json.dumps(status,indent=2,ensure_ascii=False)+'\n')
print(json.dumps(status,indent=2))
print('EVIDENCE_FILE',output)
sys.exit(0 if status['read_only_status']=='PASS' else 1)
