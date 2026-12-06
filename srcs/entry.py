"""Entrypoint for each isolated lab network namespace.

The firewall process owns nftables, WireGuard and inline Suricata. Nothing
modifies the Windows or WSL host firewall; no lab container has host networking.
"""
import html
import http.server
import json
import hashlib
import os
import pathlib
import signal
import subprocess
import sys
import threading
from common_services import start_common_services
import time
from urllib.parse import parse_qs, urlsplit

P = json.loads(pathlib.Path('/lab/plan.json').read_text())
CHILD = None


def run(*args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, check=True,
                          capture_output=True).stdout.strip()


def iface(addr):
    rows = json.loads(run('ip', '-j', '-4', 'addr', 'show'))
    matches = [r['ifname'] for r in rows if any(a['local'] == addr for a in r.get('addr_info', []))]
    if len(matches) != 1:
        raise RuntimeError(f'Expected one interface with {addr}: {matches}')
    return matches[0]


def private(path):
    path.write_text(run('wg', 'genkey') + '\n')
    path.chmod(0o600)


def keygen():
    os.umask(0o077)
    server = pathlib.Path('/server/private')
    client = pathlib.Path('/client/private')
    private(server)
    private(client)
    pathlib.Path('/server/peer').write_text(run('wg', 'pubkey', stdin=client.read_text()) + '\n')
    pathlib.Path('/client/peer').write_text(run('wg', 'pubkey', stdin=server.read_text()) + '\n')


def wg(server):
    run('ip', 'link', 'add', 'dev', 'wg0', 'type', 'wireguard')
    addr = P['vpn_server' if server else 'vpn_client']
    run('ip', 'address', 'add', addr + '/24', 'dev', 'wg0')
    peer = pathlib.Path('/keys/peer').read_text().strip()
    args = ['wg', 'set', 'wg0', 'private-key', '/keys/private']
    if server:
        args += ['listen-port', str(P['vpn_port']), 'peer', peer,
                 'allowed-ips', P['vpn_client'] + '/32']
    else:
        args += ['peer', peer, 'allowed-ips',
                 P['subnets']['internal'] + ',' + P['vpn_server'] + '/32',
                 'endpoint', P['gateways']['external'] + ':' + str(P['vpn_port']),
                 'persistent-keepalive', '25']
    run(*args)
    run('ip', 'link', 'set', 'dev', 'wg0', 'up')
    if not server:
        run('ip', 'route', 'replace', P['subnets']['internal'], 'dev', 'wg0')


def no_default():
    while run('ip', '-4', 'route', 'show', 'default'):
        run('ip', '-4', 'route', 'del', 'default')
    if run('ip', '-6', 'route', 'show', 'default'):
        raise RuntimeError('Unexpected IPv6 default route')


def wait_wired():
    deadline = time.monotonic() + 70
    while not pathlib.Path('/tmp/wired').exists():
        if time.monotonic() > deadline:
            raise RuntimeError('Private veth wiring timed out')
        time.sleep(0.1)


def queue_bound():
    """Check that queue 1 has a userspace Suricata listener before readiness."""
    f = pathlib.Path('/proc/net/netfilter/nfnetlink_queue')
    if not f.exists():
        return False
    try:
        return any(line.split() and line.split()[0].isdigit()
                   and int(line.split()[0]) == 1 for line in f.read_text().splitlines())
    except OSError:
        return False


def firewall():
    global CHILD
    wait_wired()
    no_default()
    txt = pathlib.Path('/lab/firewall.nft').read_text()
    for zone, addr in P['gateways'].items():
        txt = txt.replace('@' + zone + '@', iface(addr))
    txt = txt.replace('@vpn@', 'wg0')
    if '@' in txt:
        raise RuntimeError('Unresolved nftables interface marker')
    pathlib.Path('/tmp/active.nft').write_text(txt)
    # The queue is fail-closed, but no client traffic is needed during startup.
    run('nft', '-f', '/tmp/active.nft')
    wg(True)
    if pathlib.Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
        raise RuntimeError('IPv4 forwarding is off')
    logs = pathlib.Path('/var/log/suricata')
    logs.mkdir(parents=True, exist_ok=True)
    cfg = '/lab/suricata.yaml'
    rules = '/lab/local.rules'
    run('suricata', '-T', '-c', cfg, '-S', rules, '-l', str(logs))
    # Pin loaded-rule identity; changing the host bind file later cannot
    # make a prior Suricata process silently become IDS instead of IPS.
    pathlib.Path('/tmp/rules_loaded_sha256').write_text(
        hashlib.sha256(pathlib.Path(rules).read_bytes()).hexdigest()+'\n')
    version = run('suricata', '-V')
    print('Using ' + version, flush=True)
    # No host-level DOCKER-USER/iptables modifications. Suricata is a child of
    # the firewall PID1 and handles the NFQUEUE for forwarded TCP packets.
    handle = open('/var/log/suricata/daemon.log', 'a', buffering=1)
    CHILD = subprocess.Popen(['suricata', '-c', cfg, '-S', rules,
                              '-l', str(logs), '-q', '1',
                              '--init-errors-fatal'],
                             stdout=handle, stderr=subprocess.STDOUT)
    start = time.monotonic()
    while time.monotonic() - start < 45:
        if CHILD.poll() is not None:
            raise RuntimeError(f'Suricata exited rc={CHILD.returncode}; see daemon.log')
        if queue_bound():
            # Ensure the kernel and the listener both report queue readiness.
            pathlib.Path('/tmp/ready').touch()
            print('Firewall + WireGuard + Suricata NFQUEUE(1) active', flush=True)
            break
        time.sleep(0.25)
    else:
        raise RuntimeError('Suricata did not bind NFQUEUE 1: check WSL kernel support')
    while True:
        if CHILD.poll() is not None:
            raise RuntimeError('Suricata stopped; refusing to report healthy')
        time.sleep(1)


def endpoint(role):
    wait_wired()
    zone = next(zone for zone, net in P['subnets'].items()
                if P['hosts'][role].rsplit('.', 1)[0] == net.split('/')[0].rsplit('.', 1)[0])
    dev = iface(P['hosts'][role])
    no_default()
    for dst, subnet in P['subnets'].items():
        if dst == zone or (role == 'remote' and dst == 'vpn'):
            continue
        run('ip', '-4', 'route', 'replace', subnet,
            'via', P['gateways'][zone], 'dev', dev)
    if role == 'remote':
        wg(False)
        pathlib.Path('/tmp/ready').touch()
        signal.pause()
        return

    class Handler(http.server.BaseHTTPRequestHandler):
        def _respond(self, body=b'', mime='text/plain'):
            self.send_response(200)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # Keep the original BTL2.1 compatibility: every path returns its
            # role text. Suricata detects SQLi/XSS in HTTP headers/URI itself.
            # The victim is a private test endpoint, NOT a full DVWA install.
            self._respond((role + '\n').encode())

        def do_TRACE(self):
            # TRACE is intentionally observable for the IPS demonstration;
            # the Suricata layer, not this handler, decides whether to block.
            self._respond((role + '\n').encode())

        def do_POST(self):
            length = min(int(self.headers.get('Content-Length', '0')), 4096)
            if length:
                self.rfile.read(length)
            self._respond((role + '\n').encode())

        def log_message(self, fmt, *args):
            return  # avoid dumping intentionally malicious requests into stdout

    servers = [http.server.ThreadingHTTPServer(('0.0.0.0', port), Handler)
               for port in (8080, 9090)]
    # Real common protocol endpoints run only in the isolated lab namespace.
    servers.extend(start_common_services(role, P, Handler))
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    pathlib.Path('/tmp/ready').touch()
    signal.pause()


def shutdown(*_args):
    global CHILD
    if CHILD is not None and CHILD.poll() is None:
        CHILD.terminate()
        try:
            CHILD.wait(timeout=6)
        except subprocess.TimeoutExpired:
            CHILD.kill()
    sys.exit(0)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    pathlib.Path('/tmp/ready').unlink(missing_ok=True)
    try:
        role = sys.argv[1]
        if role == 'keygen':
            keygen()
        elif role == 'switch':
            wait_wired()
            pathlib.Path('/tmp/ready').touch()
            signal.pause()
        elif role == 'firewall':
            firewall()
        else:
            endpoint(role)
    except subprocess.CalledProcessError as ex:
        print(f'Command failed: {ex.cmd[0]}: {ex.stderr}', file=sys.stderr)
        sys.exit(1)
    except (RuntimeError, OSError, ValueError) as ex:
        print(f'ERROR: {ex}', file=sys.stderr)
        sys.exit(1)
