"""Single isolated lab for BTL 2.1 firewall+WireGuard and BTL 2.2 Suricata IPS+SIEM.

Run on Linux / Ubuntu WSL2 where Docker Engine and the nft/NFQUEUE kernel
features are available. No host bridge, host firewall, WAN gateway, or Internet
facing port is configured. See README.md for the acceptance contract.
"""
import argparse
import collections
import datetime
import hashlib
import os
import ipaddress
import json
import pathlib
import re
import subprocess
import sys
import time
from typing import Optional

import topology
import common_tests

ROOT = pathlib.Path(__file__).resolve().parent
CFG = ROOT / 'config.json'
GEN = ROOT / 'generated'
COMPOSE = GEN / 'compose.json'
ZONES = {'dmz': 1, 'internal': 2, 'external': 3, 'vpn': 4}
HOSTS = {'web': ('dmz', 10), 'office': ('internal', 10),
         'outside': ('external', 10), 'remote': ('external', 20)}
RULES = [('external', 'dmz', 'web', 8080),
         ('internal', 'dmz', 'web', 8080),
         ('internal', 'external', 'outside', 8080),
         ('vpn', 'internal', 'office', 8080)]
# New live services with explicit protocol; preserve original baseline RULES.
SERVICE_RULES = [
    ('external', 'dmz', 'web', 'tcp', 80),
    ('external', 'dmz', 'web', 'tcp', 443),
    ('external', 'dmz', 'web', 'udp', 53),
    ('external', 'dmz', 'web', 'tcp', 53),
    ('internal', 'dmz', 'web', 'tcp', 80),
    ('internal', 'dmz', 'web', 'tcp', 443),
    ('internal', 'dmz', 'web', 'udp', 53),
    ('internal', 'dmz', 'web', 'tcp', 53),
    ('vpn', 'internal', 'office', 'tcp', 22),
]

# The original twelve firewall and WireGuard acceptance cases are preserved.
CASES = [('T01','outside','web',8080,True), ('T02','outside','office',8080,False),
         ('T03','outside','web',9090,False), ('T04','office','web',8080,True),
         ('T05','office','outside',8080,True), ('T06','web','office',8080,False),
         ('T07','web','outside',8080,False), ('T08','remote','office',8080,True),
         ('T09','remote','office',9090,False), ('T10','remote','web',8080,True),
         ('T11','office','web',9090,False)]

# Limited, reproducible educational HTTP requests; no Internet targets.
HTTP_CASES = [
    ('S01', 1000003, '/vulnerabilities/sqli/?id=1%27%20OR%201=1--', None, None),
    ('S02', 1000004, '/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E', None, None),
    ('S03', 1000005, '/', 'EvilBot-C2/1.0', None),
    ('S04', 1000006, '/', None, 'payload=@MSSV@'),
    ('S05', 1000007, '/download?file=../../etc/passwd', None, None),
    ('S06', 1000008, '/execute?cmd=;cat%20/etc/passwd', None, None),
    ('S07', 1000009, '/admin/login', None, None),
    ('S08', 1000010, '/', 'sqlmap/1.0', None),
]


def plan(mssv):
    if not isinstance(mssv, str) or not re.fullmatch(r'[0-9]{7,12}', mssv):
        raise ValueError('leader_mssv must contain 7-12 ASCII decimal digits')
    prefix = f'10.{int(mssv)%200}'
    return {'mssv': mssv,
            'subnets': {z: f'{prefix}.{i}.0/24' for z, i in ZONES.items()},
            'gateways': {z: f'{prefix}.{i}.254' for z, i in ZONES.items() if z != 'vpn'},
            'hosts': {h: f'{prefix}.{ZONES[z]}.{i}' for h, (z, i) in HOSTS.items()},
            'vpn_server': f'{prefix}.4.1', 'vpn_client': f'{prefix}.4.2',
            'vpn_port': 51820, 'rules': [list(r) for r in RULES],
            'service_rules': [list(r) for r in SERVICE_RULES]}


def siem_memory_available_kib():
    contents = pathlib.Path('/proc/meminfo').read_text()
    match = re.search(r'^MemAvailable:\s+(\d+)\s+kB$',contents,re.MULTILINE)
    if not match:
        raise RuntimeError('Cannot determine WSL available RAM for SIEM')
    return int(match.group(1))


def nft_template(p):
    """Queue all *forwarded* TCP at priority -100 for IDS/IPS before filtering.

    A distinct later base chain at priority 0 applies the same default-DROP
    2.1 policy EVEN IF Suricata accepts an earlier NFQUEUE verdict.
    No bypass flag: when IPS is down, traffic fails closed.
    """
    lines = ['table inet lab {',
             ' counter forward_drop {}', ' counter input_drop {}',
             ' counter inspect_packets {}',
             ' chain input {', '  type filter hook input priority 0; policy drop;',
             '  iifname "lo" accept', '  ct state invalid counter drop',
             '  ct state established,related accept',
             f'  iifname "@external@" ip saddr {p["subnets"]["external"]} ip daddr {p["gateways"]["external"]} udp dport {p["vpn_port"]} counter accept',
             '  counter name input_drop drop', ' }',
             ' chain inspect {',
             '  type filter hook forward priority -100; policy accept;',
             '  meta nfproto ipv4 meta l4proto { tcp, udp } counter name inspect_packets queue num 1',
             ' }',
             ' chain forward {', '  type filter hook forward priority 0; policy drop;',
             '  ct state invalid counter drop']
    for z in ZONES:
        allowed_src = p['vpn_client'] + '/32' if z == 'vpn' else p['subnets'][z]
        lines.append(f'  iifname "@{z}@" ip saddr != {allowed_src} counter name forward_drop drop')
    lines += ['  meta nfproto ipv6 counter name forward_drop drop',
              '  ct state established,related counter accept']
    for a, b, h, port in p['rules']:
        src = p['vpn_client'] + '/32' if a == 'vpn' else p['subnets'][a]
        lines.append(f'  iifname "@{a}@" oifname "@{b}@" ip saddr {src} ip daddr {p["hosts"][h]} tcp dport {port} ct state new counter accept')
    for a, b, h, proto, port in p['service_rules']:
        src = p['vpn_client'] + '/32' if a == 'vpn' else p['subnets'][a]
        lines.append(f'  iifname "@{a}@" oifname "@{b}@" ip saddr {src} ip daddr {p["hosts"][h]} {proto} dport {port} ct state new counter accept')
    lines += ['  counter name forward_drop drop', ' }', '}']
    return '\n'.join(lines) + '\n'


def render_rules(p, mode='ips'):
    if mode not in ('ips', 'ids'):
        raise ValueError('mode must be ips or ids')
    raw = (ROOT / 'ids' / 'local.rules.tpl').read_text(encoding='utf-8')
    hex_id = ' '.join(f'{b:02x}' for b in p['mssv'].encode('ascii'))
    result = raw.replace('@MSSV_HEX@', hex_id)
    if mode == 'ids':
        # Inline NFQUEUE still carries the packet; Suricata just logs it.
        result = re.sub(r'^drop ', 'alert ', result, flags=re.MULTILINE)
    return result


def render_suricata(p):
    raw = (ROOT / 'ids' / 'suricata.yaml.tpl').read_text(encoding='utf-8')
    return (raw.replace('@DMZ@', p['subnets']['dmz'])
               .replace('@INTERNAL@', p['subnets']['internal'])
               .replace('@VPN@', p['subnets']['vpn']))


def compose(p):
    def base(role):
        return {'image': 'btl2-unified:local', 'build': {'context': '..'},
                'command': [role], 'network_mode': 'none',
                'cap_drop': ['ALL'],
                'security_opt': ['no-new-privileges:true'],
                'volumes': ['./plan.json:/lab/plan.json:ro']}
    def health(cmd):
        return {'test': ['CMD-SHELL', cmd], 'interval': '3s', 'timeout': '3s',
                'retries': 30, 'start_period': '4s'}
    s = {}
    f = base('firewall')
    f.update(cap_add=['NET_ADMIN', 'NET_RAW'],
             sysctls={'net.ipv4.ip_forward': '1'},
             healthcheck=health('test -f /tmp/ready && nft list table inet lab >/dev/null && wg show wg0 >/dev/null && pgrep -f "suricata.*-q 1" >/dev/null'))
    f['volumes'] += ['./firewall.nft:/lab/firewall.nft:ro',
                     './suricata.yaml:/lab/suricata.yaml:ro',
                     './local.rules:/lab/local.rules:ro',
                     'server_keys:/keys:ro', 'suricata_logs:/var/log/suricata']
    s['firewall'] = f
    for h, (z, _) in HOSTS.items():
        v = base(h)
        extra = ['NET_BIND_SERVICE'] if h in ('web', 'office') else []
        # OpenSSH's pre-auth privilege separation uses setuid/gid + chroot.
        if h == 'office':
            extra += ['SETUID', 'SETGID', 'SYS_CHROOT']
        v.update(cap_add=['NET_ADMIN', 'NET_RAW'] + extra)
        if h == 'remote':
            v['volumes'] += ['client_keys:/keys:ro']
            v['healthcheck'] = health('test -f /tmp/ready && wg show wg0 >/dev/null')
        else:
            readiness = ('test -f /tmp/ready && curl --noproxy "*" -fsS --max-time 2 http://127.0.0.1:8080/ >/dev/null && curl --noproxy "*" -fsS --max-time 2 http://127.0.0.1:9090/ >/dev/null')
            if h == 'web':
                readiness += (' && curl --noproxy "*" -fsS --max-time 2 http://127.0.0.1:80/ >/dev/null && curl -k --noproxy "*" -fsS --max-time 2 https://127.0.0.1:443/ >/dev/null && dig @' + p['hosts']['web'] + ' web.lab.test +short +time=2 +tries=1 | grep -qx ' + p['hosts']['web'])
            if h == 'office':
                readiness += ' && nc -z -w 2 127.0.0.1 22'
            v['healthcheck'] = health(readiness)
        s[h] = v
    k = base('keygen')
    k.update(network_mode='none', profiles=['tools'])
    k['volumes'] += ['server_keys:/server', 'client_keys:/client']
    s['keygen'] = k
    sw = base('switch')
    sw['healthcheck'] = health('test -f /tmp/ready')
    s['switch'] = sw
    # Monitoring has its own Docker bridge, no direct access to lab namespaces.
    # Only Kibana is reachable from the Windows host, bound to loopback.
    s['elasticsearch'] = {
        'image': 'docker.elastic.co/elasticsearch/elasticsearch:7.17.18',
        'profiles': ['siem'], 'environment': {'discovery.type': 'single-node',
        'xpack.security.enabled': 'false', 'ES_JAVA_OPTS': '-Xms256m -Xmx256m'},
        'networks': ['monitoring'],
        'volumes': ['elastic_data:/usr/share/elasticsearch/data'],
        'healthcheck': health('curl -fsS http://127.0.0.1:9200/_cluster/health >/dev/null')}
    s['kibana'] = {
        'image': 'docker.elastic.co/kibana/kibana:7.17.18',
        'profiles': ['siem'],
        'environment': {'ELASTICSEARCH_HOSTS': 'http://elasticsearch:9200'},
        'networks': ['monitoring'], 'ports': ['127.0.0.1:5601:5601'],
        'depends_on': {'elasticsearch': {'condition': 'service_healthy'}}}
    s['filebeat'] = {
        'image': 'docker.elastic.co/beats/filebeat:7.17.18',
        'profiles': ['siem'], 'user': 'root',
        'command': ['filebeat', '-e', '--strict.perms=false'],
        'networks': ['monitoring'], 'volumes': [
            '../siem/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro',
            'suricata_logs:/var/log/suricata:ro'],
        'depends_on': {'elasticsearch': {'condition': 'service_healthy'}}}
    return {'name': 'btl2unified', 'services': s,
            'networks': {'monitoring': {'internal': True}},
            'volumes': {'server_keys': {}, 'client_keys': {},
                        'suricata_logs': {}, 'elastic_data': {}}}


def render_dot(p):
    """Generate the integrated diagram from the same MSSV address plan."""
    z = p['subnets']; h = p['hosts']; g = p['gateways']
    return (
        'digraph unified {\n'
        ' graph [rankdir=LR, bgcolor="white", fontname="Arial", pad=0.2];\n'
        ' node [shape=box, style="rounded,filled", fillcolor="#edf5fb", fontname="Arial", color="#35637c"];\n'
        f' subgraph cluster_ext {{label="EXTERNAL {z["external"]}"; outside [label="Outside\\n{h["outside"]}"]; remote [label="Remote + WG Client\\n{h["remote"]} / {p["vpn_client"]}"];}}\n'
        f' firewall [label="Firewall: nftables + WireGuard + Suricata NFQUEUE\\nEXTERNAL {g["external"]}\\nDMZ {g["dmz"]}\\nINTERNAL {g["internal"]}\\nVPN {p["vpn_server"]}", fillcolor="#fff2e4", color="#cf7d20"];\n'
        f' web [label="DMZ web 80 HTTP / 443 HTTPS / DNS 53 / 8080 / 9090\\n{h["web"]}", fillcolor="#e6f8ec"];\n'
        f' office [label="Office INTERNAL\\n{h["office"]}", fillcolor="#e6f8ec"];\n'
        ' siem [label="Filebeat -> Elasticsearch -> Kibana\\nLog EVE + 127.0.0.1:5601", fillcolor="#eeeafe", color="#7352ad"];\n'
        ' outside -> firewall [label="TCP via bridge external"];\n'
        ' remote -> firewall [label="WG UDP 51820"];\n'
        ' firewall -> web [label="DMZ bridge"];\n'
        ' firewall -> office [label="INTERNAL bridge"];\n'
        ' firewall -> siem [style=dashed, label="Shared read-only EVE volume"];\n'
        '}\n'
    )


def generate(mssv, mode='ips'):
    p = plan(mssv)
    if mode not in ('ips', 'ids'):
        raise ValueError('mode must be ips or ids')
    GEN.mkdir(exist_ok=True)
    for n, data in [('plan.json', p), ('compose.json', compose(p))]:
        (GEN / n).write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    for n, data in [('firewall.nft', nft_template(p)),
                    ('suricata.yaml', render_suricata(p)),
                    ('local.rules', render_rules(p, mode)),
                    ('mode.txt', mode + '\n'),
                    ('topology.dot', render_dot(p))]:
        (GEN / n).write_text(data, encoding='utf-8')
    return p


def dc(*args, check=True, capture=False):
    return subprocess.run(['docker', 'compose', '-f', str(COMPOSE), *args],
                          check=check, text=True, capture_output=capture, cwd=ROOT)


def counter(name):
    r = dc('exec', '-T', 'firewall', 'nft', '-j', 'list', 'counter', 'inet', 'lab', name, capture=True)
    rows = json.loads(r.stdout)['nftables']
    return next(x['counter']['packets'] for x in rows if 'counter' in x)


def curl_from(src, target, path='/', port=8080, user_agent=None, data=None):
    cmd = ['curl', '--noproxy', '*', '-fsS', '--connect-timeout', '2', '--max-time', '4']
    if user_agent:
        cmd += ['-A', user_agent]
    if data is not None:
        cmd += ['-X', 'POST', '--data', data]
    cmd.append(f'http://{target}:{port}{path}')
    return dc('exec', '-T', src, *cmd, check=False, capture=True)


EVE_PATH = '/var/log/suricata/eve.json'


def eve_cursor():
    # A byte cursor is absolute, whereas len(tail -n 2000) is a sliding
    # window and stops advancing once the EVE log contains >2000 entries.
    r = dc('exec','-T','firewall','stat','-c','%i:%s',EVE_PATH,
           capture=True,check=False)
    if r.returncode:
        return {'inode': None, 'bytes': 0}
    inode, size = r.stdout.strip().split(':', 1)
    return {'inode': inode, 'bytes': int(size)}


def eve_alerts_since(bookmark):
    current = eve_cursor()
    if current['inode'] == bookmark['inode'] and current['bytes'] >= bookmark['bytes']:
        start = bookmark['bytes']
    else:
        # Handle rotation/truncation rather than silently skipping new data.
        start = 0
    remaining = current['bytes'] - start
    if remaining <= 0:
        return []
    if remaining > 8 * 1024 * 1024:
        raise RuntimeError('EVE alert window exceeds 8 MiB: narrow test scope')
    # GNU tail -c +N uses a 1-based byte offset, unlike a line count.
    r = dc('exec','-T','firewall','tail','-c',f'+{start+1}',EVE_PATH,
           capture=True,check=False)
    if r.returncode:
        raise RuntimeError('Cannot read new Suricata EVE data')
    results = []
    for line in r.stdout.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if data.get('event_type') == 'alert':
            results.append(data)
    return results


def eve_alerts():
    # Historical/debug view only. Test freshness MUST use eve_cursor().
    r = dc('exec','-T','firewall','tail','-n','2000',EVE_PATH,
           capture=True,check=False)
    results = []
    for line in r.stdout.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if data.get('event_type') == 'alert':
            results.append(data)
    return results


def source_digest():
    # Bind every 44-case acceptance record to the exact tester, topology,
    # service and SIEM code revision, not just the generated rule file.
    names = ('lab.py','entry.py','topology.py','common_services.py',
             'common_tests.py','test_static.py','siem/setup_dashboard.py',
             'siem/verify_siem.py','ids/suricata.yaml.tpl',
             'ids/local.rules.tpl','config.json')
    h = hashlib.sha256()
    for name in names:
        h.update(name.encode()+b'\x00')
        h.update((ROOT/name).read_bytes())
        h.update(b'\x00')
    return h.hexdigest()


def rule_digest():
    return hashlib.sha256((GEN/'local.rules').read_bytes()).hexdigest()


def assert_running_rules_match_generated():
    # Suricata loaded its rules at startup. A later 'generate --mode ids'
    # changes the bind-mounted file, but does NOT reload the running engine.
    r = dc('exec','-T','firewall','cat','/tmp/rules_loaded_sha256',
           capture=True,check=False)
    if r.returncode or r.stdout.strip() != rule_digest():
        raise RuntimeError('Loaded Suricata rules differ from generated local.rules; '
                           'start the requested IDS/IPS mode before testing')


def record(results, name, passed, **kwargs):
    results.append({'id': name, 'pass': bool(passed), **kwargs})
    print(f'{name}: {"PASS" if passed else "FAIL"} {kwargs}', flush=True)


def base_tests(p, results):
    # Prove both ports have a real listener. Timeouts alone do NOT prove filtering.
    for src in ('web', 'office', 'outside'):
        for port in (8080, 9090):
            got = curl_from(src, '127.0.0.1', port=port)
            if got.returncode or got.stdout.strip() != src:
                # A failed readiness check must explain *why* it failed:
                # no container, refused connection, unexpected HTTP body, etc.
                state = dc('ps', '-a', check=False, capture=True)
                logs = dc('logs', '--tail', '30', src, check=False, capture=True)
                raise RuntimeError(
                    f'Listener preflight failed at {src}:{port}\n'
                    f'curl_rc={got.returncode}; stdout={got.stdout.strip()[:200]!r}; '
                    f'stderr={got.stderr.strip()[:400]!r}\n'
                    f'Compose status:\n{(state.stdout + state.stderr)[-1800:]}\n'
                    f'{src} logs:\n{(logs.stdout + logs.stderr)[-2400:]}')
    for ident, src, dst, port, expected in CASES:
        before = counter('forward_drop')
        got = curl_from(src, p['hosts'][dst], port=port)
        delta = counter('forward_drop') - before
        passed = (got.returncode == 0 and got.stdout.strip() == dst) if expected else (got.returncode == 28 and delta > 0)
        record(results, ident, passed, expected='ALLOW' if expected else 'DROP',
               src=src, dst=dst, port=port, curl_rc=got.returncode, nft_drop_delta=delta)
    hs = dc('exec', '-T', 'remote', 'wg', 'show', 'wg0', 'latest-handshakes', capture=True).stdout.split()
    passed = len(hs) == 2 and hs[1].isdigit() and 0 <= time.time() - int(hs[1]) < 180 and int(hs[1]) != 0
    record(results, 'T12', passed, expected='recent WireGuard handshake')


def attack_tests(p, results, mode):
    ip = p['hosts']['web']
    start_inspected = counter('inspect_packets')
    # A clean, unusual, but safe URL should be forwarded and NOT generate a
    # blocked alert. The wildcard HTTP service returns 'web' for all GETs.
    before_alerts = eve_cursor()
    clean = curl_from('outside', ip, '/hello?name=alice')
    time.sleep(1)
    clean_alerts = eve_alerts_since(before_alerts)
    clean_ok = clean.returncode == 0 and clean.stdout.strip() == 'web' and not any(x.get('alert', {}).get('action') == 'blocked' for x in clean_alerts)
    record(results, 'S00', clean_ok, expected='ALLOW_clean', curl_rc=clean.returncode)
    for ident, sid, raw_path, user_agent, data in HTTP_CASES:
        path = raw_path.replace('@MSSV@', p['mssv'])
        body = data.replace('@MSSV@', p['mssv']) if data is not None else None
        before = eve_cursor()
        got = curl_from('outside', ip, path=path, user_agent=user_agent, data=body)
        # EVE may flush asynchronously.
        matched = []
        for _ in range(12):
            matched = [x for x in eve_alerts_since(before) if int(x.get('alert', {}).get('signature_id', -1)) == sid]
            if matched:
                break
            time.sleep(0.25)
        is_drop_rule = sid in range(1000003, 1000009)
        should_block = mode == 'ips' and is_drop_rule
        action_ok = any(x.get('alert', {}).get('action') == ('blocked' if should_block else 'allowed') for x in matched)
        http_ok = (got.returncode != 0) if should_block else (got.returncode == 0 and got.stdout.strip() == 'web')
        record(results, ident, action_ok and http_ok, signature_id=sid,
               expected='BLOCKED' if should_block else 'ALERT_ALLOWED',
               curl_rc=got.returncode, observed_actions=[x.get('alert', {}).get('action') for x in matched])
    record(results, 'S09', counter('inspect_packets') > start_inspected,
           expected='nftables NFQUEUE inspection counter advanced')

    # Safe bounded scanner/flood *inside* the private lab. Only the internal
    # DMZ test IP is targeted; no public IP, DNS or host networking involved.
    before = eve_cursor()
    scan = dc('exec', '-T', 'outside', 'nmap', '-sS', '-Pn',
              '-p', '8001-8030', '--max-retries', '0', '--max-rtt-timeout',
              '500ms', '-T4', ip, check=False, capture=True)
    matched = []
    for _ in range(12):
        matched = [x for x in eve_alerts_since(before)
                   if x.get('alert', {}).get('signature_id') == 1000001]
        if matched:
            break
        time.sleep(0.25)
    record(results, 'S10', scan.returncode == 0 and bool(matched),
           expected='ALERT bounded SYN port scan', scan_rc=scan.returncode,
           alert_count=len(matched))

    before = eve_cursor()
    syn = dc('exec', '-T', 'outside', 'hping3', '-S', '-p', '8080',
             '-c', '70', '-i', 'u10000', ip, check=False, capture=True)
    matched = []
    for _ in range(12):
        matched = [x for x in eve_alerts_since(before)
                   if x.get('alert', {}).get('signature_id') == 1000002]
        if matched:
            break
        time.sleep(0.25)
    record(results, 'S11', syn.returncode == 0 and bool(matched),
           expected='ALERT 70 rate-limited SYN probes', probe_rc=syn.returncode,
           alert_count=len(matched))


def run_tests(p, suite):
    mode = (GEN / 'mode.txt').read_text().strip()
    assert_running_rules_match_generated()
    started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    run_id = os.environ.get('BTL2_ACCEPTANCE_RUN_ID')
    results = []
    if suite in ('base', 'all'):
        base_tests(p, results)
        common_tests.service_tests(p, results)
    if suite in ('attacks', 'all'):
        attack_tests(p, results, mode)
        common_tests.signature_tests(p, results, mode)
    evidence = {}
    for name, service, command in [
        ('firewall', 'firewall', ['nft', 'list', 'table', 'inet', 'lab']),
        ('route', 'remote', ['ip', 'route', 'get', p['hosts']['office']]),
        ('vpn', 'remote', ['wg', 'show', 'wg0']),
        ('suricata_version', 'firewall', ['suricata', '-V'])]:
        data = dc('exec', '-T', service, *command, capture=True, check=False)
        evidence[name] = data.stdout[:12000]
    out = ROOT / 'evidence'
    out.mkdir(exist_ok=True)
    report = {'mssv': p['mssv'], 'mode': mode, 'suite': suite,
              'run_id': run_id, 'started_at': started_at,
              'completed_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'loaded_rules_sha256': rule_digest(),
              'source_sha256': source_digest(),
              'pass_count': sum(x['pass'] for x in results),
              'total': len(results), 'results': results,
              'evidence': evidence}
    serialized = json.dumps(report, indent=2, ensure_ascii=False) + '\n'
    (out / 'integrated_live.json').write_text(serialized, encoding='utf-8')
    if suite == 'all':
        # Mode-specific evidence is NEVER overwritten by switching IDS/IPS.
        (out / f'integrated_live_{mode}_expanded.json').write_text(serialized, encoding='utf-8')
    print(f"INTEGRATED TOTAL: {report['pass_count']}/{report['total']} PASS", flush=True)
    return all(x['pass'] for x in results)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=['generate','start','test','stop','reset','status','preflight'])
    ap.add_argument('--mssv', help='Only with generate; write new leader MSSV')
    ap.add_argument('--mode', choices=['ips', 'ids'], default='ips',
                    help='start/generate; IPS blocks, IDS only alerts on Suricata signatures')
    ap.add_argument('--suite', choices=['all','base','attacks'], default='all', help='test suite')
    ap.add_argument('--siem', action='store_true', help='start optional Filebeat/ELK/Kibana stack')
    args = ap.parse_args()
    if args.mssv and args.action != 'generate':
        ap.error('--mssv is only supported by generate')
    mssv = json.loads(CFG.read_text(encoding='utf-8'))['leader_mssv']
    if args.action == 'generate':
        if args.mssv:
            plan(args.mssv)
            CFG.write_text(json.dumps({'leader_mssv': args.mssv}, indent=2) + '\n')
            mssv = args.mssv
        print(json.dumps(generate(mssv, args.mode), indent=2))
        return 0
    if args.action == 'preflight':
        print('Required: Docker Engine in THIS WSL distro, Compose v2, kernel nftables+NFQUEUE+WireGuard checked when containers start; >=3 GiB free for SIEM.')
        failures = []
        # Only host tooling is checked here: nft/WireGuard/Suricata are
        # installed and checked INSIDE the Docker image during build/start.
        for cmd in [['docker','info','--format','{{.ServerVersion}}'],
                    ['docker','compose','version'], ['ip','-V'],
                    ['nsenter','--version']]:
            try:
                r = subprocess.run(cmd, check=False, text=True, capture_output=True)
                rc,output = r.returncode,(r.stdout or r.stderr).strip()[:160]
            except OSError as err:
                rc,output = 127,str(err)[:160]
            print(' '.join(cmd), 'rc=', rc, output)
            if rc:
                failures.append(' '.join(cmd) + ': ' + output)
        if args.siem:
            try:
                available=siem_memory_available_kib()
                print('SIEM MemAvailable:', available//1024, 'MiB')
                if available < 3*1024*1024:
                    failures.append('SIEM requires at least 3 GiB available in WSL')
            except (OSError,RuntimeError) as err:
                failures.append(str(err))
        if failures:
            raise RuntimeError('Preflight failed: ' + '; '.join(failures))
        return 0
    if not COMPOSE.exists():
        raise RuntimeError('Run generate first')
    p = json.loads((GEN / 'plan.json').read_text())
    if p != plan(mssv):
        raise RuntimeError('MSSV changed. Stop and regenerate before starting')
    if args.action == 'start':
        # Shut down the previous instance before regenerating mode-specific rules.
        dc('--profile', 'siem', 'down', '--remove-orphans')
        generate(mssv, args.mode)
        dc('config', '--quiet')
        dc('build', 'firewall')
        dc('run', '--rm', '--no-deps', 'keygen')
        dc('up', '-d', '--no-build')
        try:
            topology.attach(dc, p, HOSTS)
            topology.wait_healthy(dc, ['switch', 'firewall', *HOSTS], timeout=120)
            if args.siem:
                dc('--profile', 'siem', 'up', '-d', '--no-build', 'elasticsearch', 'filebeat', 'kibana')
            print(f'Unified Firewall + WireGuard + Suricata {args.mode.upper()} ready. SIEM: {args.siem}', flush=True)
        except BaseException:
            # Capture the failing service logs BEFORE tearing down this lab.
            failed = dc('logs', '--tail', '40', 'firewall', 'web', 'remote',
                        'office', check=False, capture=True)
            print('Unified startup diagnostics:\n' +
                  (failed.stdout + failed.stderr)[-5000:], file=sys.stderr)
            # Roll back only our own Compose stack (never host firewall).
            dc('--profile', 'siem', 'down', '--remove-orphans', check=False)
            raise
    elif args.action == 'test':
        return 0 if run_tests(p, args.suite) else 1
    elif args.action == 'stop':
        dc('--profile', 'siem', 'down', '--remove-orphans')
    elif args.action == 'reset':
        dc('--profile', 'siem', 'down', '--volumes', '--remove-orphans')
    else:
        dc('--profile', 'siem', 'ps', '-a')
        dc('logs', '--tail', '15', 'firewall', 'remote')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, StopIteration) as exc:
        print('ERROR:', exc, file=sys.stderr)
        sys.exit(1)
