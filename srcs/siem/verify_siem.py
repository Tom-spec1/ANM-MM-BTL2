"""Evidence-grade SIEM acceptance: check Filebeat, Elastic alert documents and Kibana.

Run *after* starting with --siem and generating real Suricata alerts:
    sudo python3 siem/setup_dashboard.py
    sudo python3 siem/verify_siem.py
Writes a passing evidence/siem_live.json only when all checks pass.
Never fabricates alert counts, action types or a Kibana screenshot.
"""
import datetime
import json
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'generated' / 'compose.json'
EVIDENCE = ROOT / 'evidence'
KIBANA = 'http://127.0.0.1:5601'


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


def elastic_search():
    query = {'size': 350,
             'query': {'query_string': {'query': 'event_type:alert'}},
             'sort': [{'@timestamp': {'order':'desc','unmapped_type':'date'}}],
             '_source': ['@timestamp', 'event_type', 'alert.signature_id',
                         'alert.signature', 'alert.action']}
    raw = docker('exec', '-T', 'elasticsearch', 'curl', '-fsS',
                 '-X', 'POST', '-H', 'Content-Type: application/json',
                 '-d', json.dumps(query, separators=(',', ':')),
                 'http://127.0.0.1:9200/suricata-*/_search')
    data = json.loads(raw)
    if data.get('error'):
        raise RuntimeError('Elasticsearch query failed: ' + str(data['error'])[:500])
    return data


def verify():
    required = ({f'T{i:02d}' for i in range(1,13)}
                | {f'S{i:02d}' for i in range(12)}
                | {f'P{i:02d}' for i in range(1,14)}
                | {f'Q{i:02d}' for i in range(1,8)})
    ids = {'ips':ROOT/'evidence'/'integrated_live_ips_expanded.json',
           'ids':ROOT/'evidence'/'integrated_live_ids_expanded.json'}
    for name, path in ids.items():
        if not path.exists():
            raise RuntimeError('Missing complete '+name.upper()+' live evidence: '+str(path))
        result = json.loads(path.read_text(encoding='utf-8'))
        rows = result.get('results', [])
        if not (result.get('mode') == name
                and result.get('suite') == 'all'
                and len(rows) == len(required) == 44
                and {x.get('id') for x in rows} == required
                and result.get('total') == len(required)
                and result.get('pass_count') == len(required)
                and all(x.get('pass') is True for x in rows)):
            raise RuntimeError('Expanded 44-case live evidence incomplete for ' + name)
    kibana = kibana_read('/api/status')
    dashboard = kibana_read('/api/saved_objects/dashboard/btl2-unified')
    if dashboard.get('id') != 'btl2-unified':
        raise RuntimeError('Kibana dashboard ID mismatch')
    if not dashboard.get('attributes',{}).get('panelsJSON'):
        raise RuntimeError('Kibana dashboard has no visualization panels')
    filebeat_cid = docker('ps', '-q', 'filebeat')
    if not filebeat_cid:
        raise RuntimeError('Filebeat is not running in btl2unified')
    state = subprocess.run(['docker','inspect','-f','{{.State.Running}}',filebeat_cid],
                           capture_output=True,text=True,check=False)
    if state.returncode or state.stdout.strip() != 'true':
        raise RuntimeError('Filebeat container is not running')
    # Filebeat indexing is asynchronous; bounded retry before any PASS claim.
    for _ in range(12):
        hits = elastic_search().get('hits', {})
        total = hits.get('total', {})
        count = total.get('value', 0) if isinstance(total, dict) else int(total or 0)
        samples = [x.get('_source', {}) for x in hits.get('hits', [])]
        alert_actions = {x.get('alert',{}).get('action') for x in samples}
        sids = {str(x.get('alert',{}).get('signature_id')) for x in samples}
        if count > 0 and {'blocked','allowed'}.issubset(alert_actions):
            break
        time.sleep(3)
    if count <= 0:
        raise RuntimeError('No live Suricata alerts indexed by Elasticsearch')
    if not {'blocked','allowed'}.issubset(alert_actions):
        raise RuntimeError(f'Elasticsearch alert actions incomplete: {sorted(map(str,alert_actions))}')
    if not any(sid in sids for sid in ('1000003','1000004','1000005','1000006')):
        raise RuntimeError('Indexed samples have no original BTL Suricata SID')
    if not any(sid in sids for sid in ('1000011','1000012','1000013','1000014')):
        raise RuntimeError('Indexed samples have no expanded common-protocol Suricata SID')
    result = {
        'verified_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'siem_verified': True,
        'kibana_dashboard_id':'btl2-unified',
        'kibana_version':kibana.get('version',{}).get('number'),
        'filebeat_running':True,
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
