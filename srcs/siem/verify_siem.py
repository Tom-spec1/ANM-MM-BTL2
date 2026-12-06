"""Evidence-grade SIEM acceptance: check Filebeat, Elastic alert documents and Kibana.

Run *after* starting with --siem and generating real Suricata alerts:
    sudo python3 siem/setup_dashboard.py
    sudo python3 siem/verify_siem.py
Writes a passing evidence/siem_live.json only when all checks pass.
Never fabricates alert counts, action types or a Kibana screenshot.
"""
import datetime
import hashlib
import re
import json
import os
import pathlib
import subprocess
import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'generated' / 'compose.json'
EVIDENCE = ROOT / 'evidence'
from kibana_endpoint import resolve_kibana

KIBANA = None


def docker(*args):
    cmd = ['docker', 'compose', '-f', str(COMPOSE), '--profile', 'siem', *args]
    out = subprocess.run(cmd, text=True, capture_output=True, check=False, timeout=35)
    if out.returncode:
        raise RuntimeError(f'Docker rc={out.returncode}: {(out.stderr + out.stdout)[-750:]}')
    return out.stdout.strip()


def kibana_read(path):
    req = urllib.request.Request(KIBANA + path,
                                 headers={'kbn-xsrf': 'btl2-verification',
                                          'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=8) as response:
        if response.status != 200:
            raise RuntimeError(f'Kibana HTTP {response.status} for {path}')
        return json.load(response)


def elastic_search(started_at):
    query = {
        'size': 0, 'track_total_hits': True,
        'query': {'bool': {'filter': [
            {'term': {'event_type': 'alert'}},
            {'range': {'@timestamp': {'gte': started_at}}}
        ]}},
        'aggs': {
            'signature_ids': {'terms': {'field': 'alert.signature_id', 'size': 100}},
            'actions': {'terms': {'field': 'alert.action', 'size': 20}}
        }
    }
    # Prefer docker exec when permitted. On WSL2, a rootless verifier can
    # use the explicitly supplied private Docker bridge endpoint instead.
    endpoint = os.getenv('BTL2_ELASTIC_URL', '').strip().rstrip('/')
    if endpoint:
        if not endpoint.startswith('http://'):
            raise RuntimeError('BTL2_ELASTIC_URL must be an http:// local lab endpoint')
        req = urllib.request.Request(
            endpoint + '/suricata-*/_search',
            data=json.dumps(query, separators=(',', ':')).encode('utf-8'),
            headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=12) as response:
            data = json.load(response)
    else:
        raw = docker('exec', '-T', 'elasticsearch', 'curl', '-fsS',
                     '-X', 'POST', '-H', 'Content-Type: application/json',
                     '-d', json.dumps(query, separators=(',', ':')),
                     'http://127.0.0.1:9200/suricata-*/_search')
        data = json.loads(raw)
    if data.get('error'):
        raise RuntimeError('Elasticsearch query failed: ' + str(data['error'])[:500])
    return data


def verify():
    global KIBANA
    KIBANA = resolve_kibana(max_wait_seconds=240)
    required = ({f'T{i:02d}' for i in range(1,13)}
                | {f'S{i:02d}' for i in range(12)}
                | {f'P{i:02d}' for i in range(1,14)}
                | {f'Q{i:02d}' for i in range(1,8)})
    ids = {'ips':ROOT/'evidence'/'integrated_live_ips_expanded.json',
           'ids':ROOT/'evidence'/'integrated_live_ids_expanded.json'}
    runs={}
    for name,path in ids.items():
        if not path.exists():
            raise RuntimeError('Missing live evidence for '+name)
        report=json.loads(path.read_text())
        rows=report.get('results',[])
        if not (report.get('mode')==name and report.get('suite')=='all'
                and len(rows)==len(required)==44
                and {x.get('id') for x in rows}==required
                and report.get('total')==len(required)
                and report.get('pass_count')==len(required)
                and all(x.get('pass') is True for x in rows)):
            raise RuntimeError('Incomplete 44-case evidence for '+name)
        run_id=report.get('run_id')
        if not isinstance(run_id,str) or not re.fullmatch(r'[0-9a-f]{32}',run_id):
            raise RuntimeError('Missing current acceptance run_id for '+name)
        try:
            started=datetime.datetime.fromisoformat(report['started_at'])
            finished=datetime.datetime.fromisoformat(report['completed_at'])
        except (ValueError,KeyError,TypeError) as error:
            raise RuntimeError('Invalid timestamp evidence for '+name) from error
        now=datetime.datetime.now(datetime.timezone.utc)
        if not (started.tzinfo and finished.tzinfo
                and 0 <= (finished-started).total_seconds() < 14400
                and 0 <= (now-finished).total_seconds() < 86400):
            raise RuntimeError('Stale or invalid execution evidence for '+name)
        import lab
        cfg=json.loads((ROOT/'config.json').read_text())['leader_mssv']
        hash_expected=hashlib.sha256(lab.render_rules(lab.plan(cfg),name).encode()).hexdigest()
        if report.get('mssv')!=cfg or report.get('loaded_rules_sha256')!=hash_expected:
            raise RuntimeError('Source/rules mismatch for '+name)
        if report.get('source_sha256')!=lab.source_digest():
            raise RuntimeError('Tester/source revision mismatch for '+name)
        runs[name]={'run_id':run_id,'started':started,'finished':finished}
    if runs['ids']['run_id']!=runs['ips']['run_id']:
        raise RuntimeError('IDS and IPS reports are from different acceptance runs')
    active=os.getenv('BTL2_ACCEPTANCE_RUN_ID')
    if active and active!=runs['ids']['run_id']:
        raise RuntimeError('Report does not belong to current acceptance run')
    window_start=min(x['started'] for x in runs.values()).isoformat()
    kibana = kibana_read('/api/status')
    dashboard = kibana_read('/api/saved_objects/dashboard/btl2-unified')
    if dashboard.get('id') != 'btl2-unified':
        raise RuntimeError('Kibana dashboard ID mismatch')
    if not dashboard.get('attributes',{}).get('panelsJSON'):
        raise RuntimeError('Kibana dashboard has no visualization panels')
    # An existing dashboard can still contain broken panels. Validate
    # both saved aggregations against the actual keyword fields discovered
    # by the setup script before writing an independent SIEM PASS.
    index = kibana_read('/api/saved_objects/index-pattern/suricata-unified')
    kibana_fields = json.loads(index.get('attributes',{}).get('fields','[]'))
    known = {f.get('name') for f in kibana_fields}
    for needed in ('@timestamp','alert.signature','alert.action'):
        if needed not in known:
            raise RuntimeError('Kibana data view missing field: ' + needed)
    expected_panels = {
        'unified-alert-signature': 'alert.signature',
        'unified-alert-action': 'alert.action',
    }
    for visual_id, field in expected_panels.items():
        saved = kibana_read('/api/saved_objects/visualization/' + visual_id)
        state = json.loads(saved.get('attributes',{}).get('visState','{}'))
        terms = [a.get('params',{}).get('field') for a in state.get('aggs',[])
                 if a.get('type') == 'terms']
        if field not in terms:
            raise RuntimeError(f'Kibana panel {visual_id} uses invalid field {terms}; expected {field}')
    # Docker is authoritative when the current terminal has permission.
    # Otherwise, allow a read-only corroboration from the actual process
    # list together with live indexed Suricata documents (record method).
    filebeat_method = 'docker-compose'
    try:
        filebeat_cid = docker('ps', '-q', 'filebeat')
        if not filebeat_cid:
            raise RuntimeError('Filebeat is not running in btl2unified')
        state = subprocess.run(['docker','inspect','-f','{{.State.Running}}',filebeat_cid],
                               capture_output=True,text=True,check=False)
        if state.returncode or state.stdout.strip() != 'true':
            raise RuntimeError('Filebeat container is not running')
    except RuntimeError as err:
        if not os.getenv('BTL2_ELASTIC_URL'):
            raise
        proc = subprocess.run(['ps', '-eo', 'comm=,args='], text=True,
                              capture_output=True, check=True, timeout=5)
        running = [
            row for row in proc.stdout.splitlines()
            if row.strip().startswith('filebeat ') and
            'filebeat -e --strict.perms=false' in row
        ]
        if not running:
            raise RuntimeError('Filebeat process not observed after Docker access failure') from err
        filebeat_method = 'WSL process observation + indexed data'
    # Read full aggregation over THIS acceptance window, not 350 recent hits.
    expected_sids={str(sid) for sid in range(1000001,1000015)}
    for _ in range(12):
        es=elastic_search(window_start)
        total=es.get('hits',{}).get('total',{})
        count=total.get('value',0) if isinstance(total,dict) else int(total or 0)
        aggregates=es.get('aggregations',{})
        alert_actions={str(v['key']) for v in aggregates.get('actions',{}).get('buckets',[])}
        sids={str(v['key']) for v in aggregates.get('signature_ids',{}).get('buckets',[])}
        if count>0 and {'allowed','blocked'} <= alert_actions and expected_sids <= sids:
            break
        time.sleep(3)
    if count<=0:
        raise RuntimeError('No fresh Suricata alert documents for the acceptance window')
    if not {'allowed','blocked'} <= alert_actions:
        raise RuntimeError('Current run does not have allowed+blocked events')
    if not expected_sids <= sids:
        raise RuntimeError('Current run missing SID(s): '+','.join(sorted(expected_sids-sids)))
    result = {
        'verified_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'run_id': runs['ids']['run_id'],
        'window_start': window_start,
        'siem_verified': True,
        'kibana_dashboard_id':'btl2-unified',
        'kibana_visualization_fields_verified':True,
        'kibana_version':kibana.get('version',{}).get('number'),
        'filebeat_running':True,
        'filebeat_check_method':filebeat_method,
        'es_alert_count':count,
        'observed_actions':sorted(str(v) for v in alert_actions if v),
        'observed_signature_ids':sorted(sids),
        'proof':'Kibana dashboard + running Filebeat + actual Elasticsearch alert documents',
    }
    EVIDENCE.mkdir(parents=True,exist_ok=True)
    (EVIDENCE/'siem_live.json').write_text(
        json.dumps(result,indent=2,ensure_ascii=False)+'\n', encoding='utf-8')
    return result


if __name__ == '__main__':
    try:
        print(json.dumps(verify(),indent=2,ensure_ascii=False))
    except Exception as exc:
        sys.exit('SIEM NOT VERIFIED: ' + str(exc))
