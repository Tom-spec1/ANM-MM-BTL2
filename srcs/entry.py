"""Container-only entrypoint. No host network access or published ports."""
import json, pathlib, subprocess, os, sys, http.server, threading, signal, time
P=json.loads(pathlib.Path('/lab/plan.json').read_text())

def run(*a,stdin=None):
    return subprocess.run(a,input=stdin,text=True,check=True,capture_output=True).stdout.strip()
def iface(addr):
    rows=json.loads(run('ip','-j','-4','addr','show'))
    matches=[r['ifname'] for r in rows if any(x['local']==addr for x in r.get('addr_info',[]))]
    if len(matches)!=1: raise RuntimeError(f'Expected one interface for {addr}: {matches}')
    return matches[0]
def private(path):
    path.write_text(run('wg','genkey')+'\n'); path.chmod(0o600)
def keygen():
    os.umask(0o077)
    a=pathlib.Path('/server/private'); b=pathlib.Path('/client/private'); private(a); private(b)
    pathlib.Path('/server/peer').write_text(run('wg','pubkey',stdin=b.read_text())+'\n')
    pathlib.Path('/client/peer').write_text(run('wg','pubkey',stdin=a.read_text())+'\n')
def wg(server):
    run('ip','link','add','dev','wg0','type','wireguard')
    addr=P['vpn_server' if server else 'vpn_client']; run('ip','address','add',addr+'/24','dev','wg0')
    peer=pathlib.Path('/keys/peer').read_text().strip()
    args=['wg','set','wg0','private-key','/keys/private']
    if server: args+=['listen-port',str(P['vpn_port']),'peer',peer,'allowed-ips',P['vpn_client']+'/32']
    else: args+=['peer',peer,'allowed-ips',P['subnets']['internal']+','+P['vpn_server']+'/32','endpoint',P['gateways']['external']+':'+str(P['vpn_port']),'persistent-keepalive','25']
    run(*args); run('ip','link','set','dev','wg0','up')
    if not server: run('ip','route','replace',P['subnets']['internal'],'dev','wg0')
def no_default():
    while run('ip','-4','route','show','default'):
        run('ip','-4','route','del','default')
    if run('ip','-6','route','show','default'):
        raise RuntimeError('Unexpected IPv6 default route')

def wait_wired():
    deadline=time.monotonic()+60
    while not pathlib.Path('/tmp/wired').exists():
        if time.monotonic()>deadline: raise RuntimeError('Private link setup timed out')
        time.sleep(0.1)

def firewall():
    wait_wired()
    no_default()
    txt=pathlib.Path('/lab/firewall.nft').read_text()
    for z,addr in P['gateways'].items(): txt=txt.replace('@'+z+'@',iface(addr))
    txt=txt.replace('@vpn@','wg0')
    if '@' in txt: raise RuntimeError('Unresolved interface placeholder')
    pathlib.Path('/tmp/active.nft').write_text(txt)
    run('nft','-f','/tmp/active.nft'); wg(True)
    if pathlib.Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()!='1': raise RuntimeError('IPv4 forwarding is disabled')
    pathlib.Path('/tmp/ready').touch(); signal.pause()

def endpoint(role):
    wait_wired()
    z=next(z for z,sub in P['subnets'].items() if P['hosts'][role].rsplit('.',1)[0]==sub.split('/')[0].rsplit('.',1)[0])
    dev=iface(P['hosts'][role]); no_default()
    for dest,subnet in P['subnets'].items():
        if dest==z or (role=='remote' and dest=='vpn'): continue
        run('ip','-4','route','replace',subnet,'via',P['gateways'][z],'dev',dev)
    if role=='remote': wg(False); pathlib.Path('/tmp/ready').touch(); signal.pause(); return
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body=(role+'\n').encode(); self.send_response(200); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    servers=[http.server.ThreadingHTTPServer(('0.0.0.0',port),Handler) for port in (8080,9090)]
    for s in servers: threading.Thread(target=s.serve_forever,daemon=True).start()
    pathlib.Path('/tmp/ready').touch(); signal.pause()
if __name__=='__main__':
    role=sys.argv[1]
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    pathlib.Path('/tmp/ready').unlink(missing_ok=True)
    try:
        if role=='keygen': keygen()
        elif role=='switch':
            wait_wired(); pathlib.Path('/tmp/ready').touch(); signal.pause()
        elif role=='firewall': firewall()
        else: endpoint(role)
    except subprocess.CalledProcessError as e:
        print(f'Command failed: {e.cmd[0]}: {e.stderr}',file=sys.stderr); sys.exit(1)
