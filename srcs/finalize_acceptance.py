"""Summarize the verified *actual* expanded lab evidence, never invent PASS.

Run after the full live test and SIEM verifier. Unlike acceptance_run.log,
this summary can record successful recovery from a later SIEM setup fix.
"""
from pathlib import Path
import hashlib
import json
import datetime

ROOT=Path(__file__).resolve().parent
EV=ROOT/'evidence'

def validated(name):
    p=EV/name
    if not p.is_file():
        raise RuntimeError('Missing evidence: '+name)
    return json.loads(p.read_text(encoding='utf-8')), hashlib.sha256(p.read_bytes()).hexdigest()

def main():
    required={f'T{i:02d}' for i in range(1,13)}
    required|={f'P{i:02d}' for i in range(1,14)}
    required|={f'S{i:02d}' for i in range(12)}
    required|={f'Q{i:02d}' for i in range(1,8)}
    reports={}
    hashes={}
    run_ids=set()
    for mode in ('ids','ips'):
        fn=f'integrated_live_{mode}_expanded.json'
        x,h=validated(fn)
        rows=x.get('results', [])
        if (x.get('mode')!=mode or x.get('suite')!='all'
                or x.get('pass_count')!=44 or x.get('total')!=44
                or len(rows)!=44 or {a.get('id') for a in rows}!=required
                or not all(a.get('pass') is True for a in rows)):
            raise RuntimeError('Failed acceptance: '+mode)
        import lab
        if not x.get('run_id') or x.get('source_sha256') != lab.source_digest():
            raise RuntimeError('FLG source/session provenance missing: '+mode)
        run_ids.add(x['run_id'])
        hashes[fn]=h
        reports[mode]={'pass':44,'total':44}
    if len(run_ids)!=1:raise RuntimeError('IDS/IPS run ID mismatch')
    s,h=validated('siem_live.json')
    hashes['siem_live.json']=h
    required_sids={str(i) for i in range(1000001,1000015)}
    if not (s.get('run_id') and
            s.get('run_id') == next(iter(run_ids)) and
            s.get('kibana_visualization_fields_verified') is True and
            s.get('siem_verified') is True and
            s.get('filebeat_running') is True and
            s.get('kibana_visualization_fields_verified') is True and
            s.get('es_alert_count',0)>0 and
            {'allowed','blocked'}.issubset(set(s.get('observed_actions',[]))) and
            required_sids.issubset(set(s.get('observed_signature_ids',[]))) and
            s.get('kibana_dashboard_id')=='btl2-unified'):
        raise RuntimeError('SIEM evidence is not independently complete')
    results={
        'status':'COMPLETE_AFTER_SIEM_CONNECTIVITY_RECOVERY',
        'verified_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'live_results':reports,
        'siem_verified':True,
        'kibana_dashboard_id':s['kibana_dashboard_id'],
        'elasticsearch_alert_count':s['es_alert_count'],
        'actions':s['observed_actions'],
        'signature_ids':sorted(required_sids),
        'evidence_sha256':hashes,
        'note':'Initial unified runner stopped at Kibana localhost timeout. Dashboard was created and verified later via an isolated Docker bridge endpoint; all 44/44 IDS and IPS evidence was retained without rerun.'
    }
    out=EV/'final_acceptance_summary.json'
    out.write_text(json.dumps(results,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    check=json.loads(out.read_text(encoding='utf-8'))
    assert check['status']==results['status']
    print('FINAL ACCEPTANCE VERIFIED: IDS 44/44 + IPS 44/44 + SIEM real data')
    print('SUMMARY',out)
    print('EVIDENCE_SHA256',hashes)

if __name__=='__main__':
    main()
