"""Create a basic Kibana 7.17 data view, two charts and one BTL dashboard.
Run after: sudo python3 lab.py start --siem; this script uses only localhost:5601.
It does not use the Internet or modify source/repository files.
"""
import json
import sys
import time
import urllib.error
import urllib.request

BASE = 'http://127.0.0.1:5601'


def put_object(kind, ident, attrs, references=None):
    payload = json.dumps({'attributes': attrs, 'references': references or []}).encode()
    req = urllib.request.Request(
        f'{BASE}/api/saved_objects/{kind}/{ident}?overwrite=true', data=payload,
        headers={'Content-Type': 'application/json', 'kbn-xsrf': 'btl2-unified'}, method='POST')
    with urllib.request.urlopen(req, timeout=12) as r:
        response = json.load(r)
    if response.get('error'):
        raise RuntimeError(str(response))
    print('Saved', kind, ident)


def visualization(ident, title, chart_type, field):
    if chart_type == 'pie':
        params = {'type': 'pie', 'addLegend': True, 'addTooltip': True,
                  'legendPosition': 'right', 'isDonut': True}
        schema = 'segment'
    else:
        params = {'perPage': 10, 'showPartialRows': False,
                  'showMetricsAtAllLevels': False}
        schema = 'bucket'
    agg = [
        {'id':'1','enabled':True,'type':'count','schema':'metric','params':{}},
        {'id':'2','enabled':True,'type':'terms','schema':schema,
         'params':{'field':field,'order':'desc','orderBy':'1','size':10}}
    ]
    state = {'title':title,'type':chart_type,'params':params,'aggs':agg}
    source = {'indexRefName':'kibanaSavedObjectMeta.searchSourceJSON.index',
              'query':{'language':'kuery','query':'event_type: alert'}, 'filter':[]}
    put_object('visualization', ident, {
        'title': title,
        'visState': json.dumps(state),
        'uiStateJSON': '{}',
        'description': 'Unified Suricata NFQUEUE alerts from BTL 2.1 + 2.2',
        'version': 1,
        'kibanaSavedObjectMeta': {'searchSourceJSON':json.dumps(source)}
    }, [{'name':'kibanaSavedObjectMeta.searchSourceJSON.index',
         'type':'index-pattern','id':'suricata-unified'}])


def main():
    for attempt in range(30):
        try:
            with urllib.request.urlopen(f'{BASE}/api/status',timeout=5) as r:
                if r.status == 200:
                    break
        except (OSError, TimeoutError):
            pass
        time.sleep(2)
    else:
        raise RuntimeError('Kibana did not answer at 127.0.0.1:5601')
    put_object('index-pattern', 'suricata-unified', {
        'title':'suricata-*', 'timeFieldName':'@timestamp',
        'fields':'[]', 'fieldAttrs':'{}', 'typeMeta':'{}'})
    visualization('unified-alert-signature', 'BTL2 - Alerts by signature',
                  'pie', 'alert.signature.keyword')
    visualization('unified-alert-action', 'BTL2 - Action allow vs block',
                  'table', 'alert.action.keyword')
    panels = []
    for idx, (visual, w) in enumerate([('unified-alert-signature',24),
                                       ('unified-alert-action',24)]):
        panels.append({'version':'7.17.18','type':'visualization',
                       'panelIndex':str(idx),
                       'gridData':{'x':idx*24,'y':0,'w':w,'h':16,'i':str(idx)},
                       'embeddableConfig':{}, 'panelRefName':'panel_'+str(idx)})
    put_object('dashboard', 'btl2-unified', {
        'title':'BTL 2 Unified — Firewall VPN IDS/IPS',
        'description':'Suricata alerts for isolated BTL2 firewall lab',
        'panelsJSON':json.dumps(panels),
        'optionsJSON':json.dumps({'useMargins':True,'syncColors':False,
                                  'hidePanelTitles':False}),
        'timeRestore':False,
        'kibanaSavedObjectMeta':{'searchSourceJSON':'{"query":{"language":"kuery","query":""},"filter":[]}'},
    }, [{'name':'panel_'+str(idx),'type':'visualization','id':visual}
        for idx,(visual,_) in enumerate([('unified-alert-signature',24),
                                         ('unified-alert-action',24)])])
    print('Dashboard: http://localhost:5601/app/dashboards#/view/btl2-unified')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        sys.exit(f'SIEM setup failed: {exc}')
