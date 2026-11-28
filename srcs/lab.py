"""Generate and operate an isolated educational firewall/VPN lab. Python 3.9+."""
import argparse, ipaddress, json, pathlib, subprocess, sys, re, time
import topology
ROOT=pathlib.Path(__file__).resolve().parent
CFG=ROOT/'config.json'; GEN=ROOT/'generated'; COMPOSE=GEN/'compose.json'
ZONES={'dmz':1,'internal':2,'external':3,'vpn':4}
# Only new TCP connections permitted through the firewall. Everything else is denied.
RULES=[('external','dmz','web',8080),('internal','dmz','web',8080),('internal','external','outside',8080),('vpn','internal','office',8080)]
HOSTS={'web':('dmz',10),'office':('internal',10),'outside':('external',10),'remote':('external',20)}

def plan(mssv):
    if not isinstance(mssv,str) or not re.fullmatch(r'[0-9]{7,12}',mssv): raise ValueError('MSSV must contain 7–12 digits')
    p=f'10.{int(mssv)%200}'
    return {'mssv':mssv,'subnets':{z:f'{p}.{n}.0/24' for z,n in ZONES.items()},'gateways':{z:f'{p}.{n}.254' for z,n in ZONES.items() if z!='vpn'},'hosts':{h:f'{p}.{ZONES[z]}.{i}' for h,(z,i) in HOSTS.items()},'vpn_server':f'{p}.4.1','vpn_client':f'{p}.4.2','vpn_port':51820,'rules':[list(r) for r in RULES]}

def nft_template(p):
    lines=['table inet lab {',' counter forward_drop {}',' counter input_drop {}',' chain input {','  type filter hook input priority 0; policy drop;','  iifname "lo" accept','  ct state invalid counter drop','  ct state established,related accept',f'  iifname "@external@" ip saddr {p["subnets"]["external"]} ip daddr {p["gateways"]["external"]} udp dport {p["vpn_port"]} counter accept','  counter name input_drop drop',' }',' chain forward {','  type filter hook forward priority 0; policy drop;','  ct state invalid counter drop']
    for z in ZONES:
        src=p['vpn_client']+'/32' if z=='vpn' else p['subnets'][z]
        lines.append(f'  iifname "@{z}@" ip saddr != {src} counter name forward_drop drop')
    lines += ['  meta nfproto ipv6 counter name forward_drop drop','  ct state established,related counter accept']
    for a,b,h,port in p['rules']:
        lines.append(f'  iifname "@{a}@" oifname "@{b}@" ip saddr {p["subnets"][a]} ip daddr {p["hosts"][h]} tcp dport {port} ct state new counter accept')
    lines += ['  counter name forward_drop drop',' }','}']
    return '\n'.join(lines)+'\n'

def compose(p):
    def base(role):
        return {'image':'btl21-lab:local','build':{'context':'..'},'command':[role], 'network_mode':'none', 'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],'volumes':['./plan.json:/lab/plan.json:ro']}
    def health(cmd): return {'test':['CMD-SHELL',cmd],'interval':'2s','timeout':'2s','retries':20,'start_period':'2s'}
    s={}; f=base('firewall'); f.update(cap_add=['NET_ADMIN'],sysctls={'net.ipv4.ip_forward':'1'},healthcheck=health('test -f /tmp/ready && nft list table inet lab >/dev/null && wg show wg0 >/dev/null')); f['volumes']+=['./firewall.nft:/lab/firewall.nft:ro','server_keys:/keys:ro']; s['firewall']=f
    for h,(z,_) in HOSTS.items():
        v=base(h); v.update(cap_add=['NET_ADMIN'],)
        if h=='remote':
            v['volumes']+=['client_keys:/keys:ro']; v['healthcheck']=health('test -f /tmp/ready && wg show wg0 >/dev/null')
        else: v['healthcheck']=health('test -f /tmp/ready && curl -fsS --max-time 1 http://127.0.0.1:8080/ >/dev/null && curl -fsS --max-time 1 http://127.0.0.1:9090/ >/dev/null')
        s[h]=v
    k=base('keygen'); k.update(network_mode='none',profiles=['tools']); k['volumes']+=['server_keys:/server','client_keys:/client']; s['keygen']=k
    sw=base('switch'); sw['healthcheck']=health('test -f /tmp/ready'); s['switch']=sw
    return {'name':'btl21','services':s,'volumes':{'server_keys':{},'client_keys':{}}}

def generate(mssv):
    p=plan(mssv); GEN.mkdir(exist_ok=True)
    for n,data in [('plan.json',p),('compose.json',compose(p))]: (GEN/n).write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8')
    (GEN/'firewall.nft').write_text(nft_template(p),encoding='utf-8'); return p

def dc(*args,check=True,capture=False):
    return subprocess.run(['docker','compose','-f',str(COMPOSE),*args],check=check,text=True,capture_output=capture,cwd=ROOT)

def drop_count():
    r=dc('exec','-T','firewall','nft','-j','list','counter','inet','lab','forward_drop',capture=True)
    return next(x['counter']['packets'] for x in json.loads(r.stdout)['nftables'] if 'counter' in x)

CASES=[('T01','outside','web',8080,True),('T02','outside','office',8080,False),('T03','outside','web',9090,False),('T04','office','web',8080,True),('T05','office','outside',8080,True),('T06','web','office',8080,False),('T07','web','outside',8080,False),('T08','remote','office',8080,True),('T09','remote','office',9090,False),('T10','remote','web',8080,True),('T11','office','web',9090,False)]

def live(p):
    out=ROOT/'evidence'; out.mkdir(exist_ok=True); (out/'live.json').unlink(missing_ok=True)
    results=[]
    for h in ('web','office','outside'):
        for port in (8080,9090):
            r=dc('exec','-T',h,'curl','--noproxy','*','-fsS','--max-time','3',f'http://127.0.0.1:{port}/',capture=True,check=False)
            if r.returncode!=0 or r.stdout.strip()!=h: raise RuntimeError(f'Listener preflight failed: {h}:{port}')
    for tid,src,dst,port,allow in CASES:
        before=drop_count()
        r=dc('exec','-T',src,'curl','--noproxy','*','-fsS','--connect-timeout','2','--max-time','4',f'http://{p["hosts"][dst]}:{port}/',capture=True,check=False)
        after=drop_count(); delta=after-before
        ok=(r.returncode==0 and r.stdout.strip()==dst) if allow else (r.returncode==28 and delta>0)
        results.append({'id':tid,'src':src,'dst':dst,'port':port,'expected':'ALLOW' if allow else 'DROP','curl_rc':r.returncode,'drop_delta':delta,'pass':ok})
        print(tid,'PASS' if ok else 'FAIL',f'rc={r.returncode}, drops={delta}',flush=True)
    hs=dc('exec','-T','remote','wg','show','wg0','latest-handshakes',capture=True).stdout.split()
    handshake=len(hs)==2 and int(hs[1])>0 and 0<=time.time()-int(hs[1])<180
    results.append({'id':'T12','description':'recent WireGuard handshake','pass':handshake})
    # Read-only evidence of the actual route, firewall and tunnel; no private keys.
    evidence={k:dc('exec','-T',svc,*cmd,capture=True).stdout for k,svc,cmd in [('firewall','firewall',['nft','list','table','inet','lab']),('route','remote',['ip','route','get',p['hosts']['office']]),('vpn','remote',['wg','show','wg0'])]}
    (out/'live.json').write_text(json.dumps({'mssv':p['mssv'],'results':results,'evidence':evidence},indent=2),encoding='utf-8')
    return all(r['pass'] for r in results)

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('action',choices=['generate','start','test','stop','reset','status']); ap.add_argument('--mssv'); a=ap.parse_args()
    if a.mssv and a.action!='generate': ap.error('--mssv is only supported with generate; stop the old lab first')
    if a.action=='generate':
        if a.mssv: plan(a.mssv); CFG.write_text(json.dumps({'leader_mssv':a.mssv},indent=2)+'\n',encoding='utf-8')
        p=generate(json.loads(CFG.read_text())['leader_mssv']); print(json.dumps(p,indent=2)); return 0
    if not COMPOSE.exists(): raise RuntimeError('Run generate first')
    p=json.loads((GEN/'plan.json').read_text())
    if p!=plan(json.loads(CFG.read_text())['leader_mssv']): raise RuntimeError('Config changed; stop old lab and regenerate')
    if a.action=='start':
        dc('config','--quiet'); dc('build','firewall'); dc('down','--remove-orphans'); dc('run','--rm','--no-deps','keygen'); dc('up','-d','--no-build'); topology.attach(dc,p,HOSTS); topology.wait_healthy(dc,['switch','firewall',*HOSTS])
    elif a.action=='test': return 0 if live(p) else 1
    elif a.action=='stop': dc('down','--remove-orphans')
    elif a.action=='reset': dc('down','--volumes','--remove-orphans')
    else: dc('ps'); dc('logs','--tail','15','firewall','remote')
    return 0
if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError,subprocess.CalledProcessError) as e: print(f'ERROR: {e}',file=sys.stderr); sys.exit(1)
