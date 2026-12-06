"""Live verification for real common ports + additional Suricata signatures.

These probes run ONLY between isolated lab containers; no external DNS,
public targets, or unbounded load tests. An explicit allow proves a listening
service responded. An explicit deny requires the nft drop counter to advance.
"""
import time

SERVICE_CASES = [
    ('P01', 'outside', 'web', 'http', 80, True),
    ('P02', 'outside', 'web', 'https', 443, True),
    ('P03', 'office', 'web', 'http', 80, True),
    ('P04', 'office', 'web', 'https', 443, True),
    ('P05', 'outside', 'web', 'dns-udp', 53, True),
    ('P06', 'outside', 'web', 'dns-tcp', 53, True),
    ('P07', 'office', 'web', 'dns-udp', 53, True),
    ('P08', 'office', 'web', 'dns-tcp', 53, True),
    ('P09', 'remote', 'office', 'ssh', 22, True),
    ('P10', 'outside', 'office', 'ssh', 22, False),
    ('P11', 'web', 'office', 'ssh', 22, False),
    ('P12', 'remote', 'web', 'dns-udp', 53, True),
    ('P13', 'remote', 'web', 'https', 443, True),
]


def _call(service, cmd):
    import lab
    return lab.dc('exec', '-T', service, *cmd, check=False, capture=True)


def _curl(service, url, method=None, resolve=None):
    cmd = ['curl', '--noproxy', '*', '-k', '-fsS',
           '--connect-timeout', '2', '--max-time', '4']
    if resolve:
        cmd += ['--resolve', resolve]
    if method:
        cmd += ['-X', method]
    return _call(service, cmd + [url])


def _dig(service, host, name, tcp=False):
    cmd = ['dig', '@' + host, name, 'A', '+short', '+time=2', '+tries=1']
    if tcp:
        cmd.append('+tcp')
    return _call(service, cmd)


def _expect_live_ports(p):
    web_ip = p['hosts']['web']
    for url in ['http://127.0.0.1:80/', 'https://127.0.0.1:443/']:
        got = _curl('web', url)
        if got.returncode or got.stdout.strip() != 'web':
            raise RuntimeError(f'Common-port listener failed at web {url}: '
                               f'rc={got.returncode} stderr={got.stderr[:350]!r}')
    for proto in (False, True):
        got = _dig('web', web_ip, 'web.lab.test', tcp=proto)
        if got.returncode or web_ip not in got.stdout.splitlines():
            raise RuntimeError(f'DNS {("TCP" if proto else "UDP")} 53 listener failed: '
                               f'rc={got.returncode} out={got.stdout!r} err={got.stderr!r}')
    ssh = _call('office', ['nc', '-z', '-w', '3', '127.0.0.1', '22'])
    if ssh.returncode:
        raise RuntimeError(f'SSH 22 listener failed at Office: {ssh.stderr[:350]!r}')


def service_tests(p, results):
    import lab
    _expect_live_ports(p)
    for ident, source, dest, kind, port, allowed in SERVICE_CASES:
        ip = p['hosts'][dest]
        before = lab.counter('forward_drop')
        if kind in ('http', 'https'):
            got = _curl(source, f'{kind}://{ip}:{port}/')
            ok = got.returncode == 0 and got.stdout.strip() == dest
        elif kind.startswith('dns-'):
            got = _dig(source, ip, 'web.lab.test', tcp=kind == 'dns-tcp')
            ok = got.returncode == 0 and p['hosts']['web'] in got.stdout.splitlines()
        elif kind == 'ssh':
            got = _call(source, ['nc', '-z', '-w', '3', ip, '22'])
            ok = got.returncode == 0
        else:
            raise RuntimeError(f'Unknown service probe {kind}')
        delta = lab.counter('forward_drop') - before
        passed = (ok and delta == 0) if allowed else (got.returncode != 0 and delta > 0)
        lab.record(results, ident, passed, protocol=kind, src=source, dst=dest,
                   port=port, expected='ALLOW' if allowed else 'DROP',
                   probe_rc=got.returncode, nft_drop_delta=delta,
                   output=got.stdout.strip()[:120], stderr=got.stderr.strip()[:120])


def _match_signature(sid, before):
    import lab
    matched = []
    for _ in range(18):
        matched = [v for v in lab.eve_alerts(before)
                   if int(v.get('alert', {}).get('signature_id', -1)) == sid]
        if matched:
            break
        time.sleep(0.25)
    return matched


def signature_tests(p, results, mode):
    import lab
    ip = p['hosts']['web']
    # Three benign controls prove normal HTTP, HTTPS and DNS remain available.
    # Near-neighbor controls: these look like malicious indicators but aren't.
    # S01's benign apostrophe is covered by S00 in lab.attack_tests().
    clean_cases = [
        ('Q01', lambda: _curl('outside', f'http://{ip}:80/.environment')),
        ('Q02', lambda: _curl('outside', 'https://notbeacon.lab.test:443/hello',
                             resolve=f'notbeacon.lab.test:443:{ip}')),
        ('Q03', lambda: _call('outside', ['dig', '@' + ip, 'notexfil.lab.test',
                                        'A', '+time=2', '+tries=1', '+noall', '+comments'])),
    ]
    for ident, send in clean_cases:
        before = time.time()
        got = send()
        time.sleep(0.75)  # EVE is asynchronous; inspect both blocked and allowed alerts.
        new_alerts = lab.eve_alerts(before)
        # A SYN flood threshold can legitimately alert on the next innocent
        # packet, even on this exact port. Here we measure the *targeted*
        # app-layer signature only (dot-env, SNI or DNS exfil), not DoS volume.
        port = {'Q01': 80, 'Q02': 443, 'Q03': 53}[ident]
        target_sid = {'Q01': 1000012, 'Q02': 1000013, 'Q03': 1000011}[ident]
        relevant_alerts = [
            x for x in new_alerts
            if x.get('src_ip') == p['hosts']['outside']
            and x.get('dest_ip') == ip
            and x.get('dest_port') == port
            and x.get('alert', {}).get('signature_id') == target_sid
        ]
        normal = ('status: NXDOMAIN' in got.stdout) if ident == 'Q03' else (got.stdout.strip() == 'web')
        lab.record(results, ident, got.returncode == 0 and normal and not relevant_alerts,
                   expected='ALLOW_COMMON_PROTOCOL_NEAR_NEIGHBOR_NO_ALERT',
                   probe_rc=got.returncode, checked_port=port, checked_signature_id=target_sid,
                   observed_alert_sids=[x.get('alert', {}).get('signature_id') for x in relevant_alerts],
                   other_port_alerts=[x.get('alert', {}).get('signature_id')
                                      for x in new_alerts if x not in relevant_alerts],
                   output=got.stdout.strip()[:120])

    cases = [
        ('Q04', 1000011, False,
         lambda: _call('outside', ['dig', '@' + ip, 'secret.exfil.lab.test',
                                  'A', '+time=2', '+tries=1', '+noall', '+comments'])),
        ('Q05', 1000012, True,
         lambda: _curl('outside', f'http://{ip}:80/.env')),
        ('Q06', 1000013, False,
         lambda: _curl('outside', 'https://beacon.lab.test:443/',
                       resolve=f'beacon.lab.test:443:{ip}')),
        ('Q07', 1000014, True,
         lambda: _curl('outside', f'http://{ip}:80/hello', method='TRACE')),
    ]
    for ident, sid, blockable, send in cases:
        before = time.time()
        got = send()
        matches = _match_signature(sid, before)
        should_block = mode == 'ips' and blockable
        action = 'blocked' if should_block else 'allowed'
        action_ok = any(x.get('alert', {}).get('action') == action for x in matches)
        # A blocked HTTP request times out; a permitted HTTP/TLS request
        # must return a real response. DNS NXDOMAIN is still a valid reply.
        response_ok = got.returncode != 0 if should_block else (
            got.returncode == 0 and
            (got.stdout.strip() == 'web' if ident in ('Q05','Q06','Q07')
             else 'status:' in got.stdout))
        lab.record(results, ident, action_ok and response_ok,
                   signature_id=sid, expected=action.upper(), probe_rc=got.returncode,
                   observed_actions=[x.get('alert',{}).get('action') for x in matches],
                   output=got.stdout[:110], stderr=got.stderr[:110])
