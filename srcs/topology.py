"""Private Ethernet topology for the classroom Docker lab (Linux/WSL only).
All veth ends are moved into lab-owned network namespaces before activation.
No root namespace IPs, bridges, routes, NAT or firewall rules are configured.
"""
import json, os, secrets, subprocess, time

def run(*args):
    return subprocess.run(args,check=True,text=True,capture_output=True).stdout.strip()

def attach(dc,p,hosts):
    if os.geteuid()!=0:
        raise RuntimeError("Topology wiring requires root in the Linux Docker host")
    services=['switch','firewall',*hosts]
    pids={}
    for svc in services:
        cid=dc('ps','-q',svc,capture=True).stdout.strip()
        if not cid or len(cid.splitlines())!=1:
            raise RuntimeError(f"Missing unique lab service: {svc}")
        item=json.loads(run('docker','inspect',cid))[0]
        labels=item['Config']['Labels']
        if (labels.get('com.docker.compose.project')!='btl2unified' or
            labels.get('com.docker.compose.service')!=svc or
            item['HostConfig']['NetworkMode']!='none' or
            not item['State']['Running'] or item['State']['Pid']<=0):
            raise RuntimeError(f"Not an isolated lab service: {svc}")
        pids[svc]=item['State']['Pid']
    if len(set(pids.values()))!=len(pids):
        raise RuntimeError("Lab PID collision")
    def ip(svc,*args):
        return run('nsenter','--target',str(pids[svc]),'--net','ip',*args)
    for svc in services:
        rows=json.loads(ip(svc,'-j','link','show'))
        if [x['ifname'] for x in rows]!=['lo']:
            raise RuntimeError(f"Expected loopback-only namespace: {svc}")
    for zone in p['gateways']:
        bridge='br-'+zone
        ip('switch','link','add',bridge,'type','bridge')
        ip('switch','link','set',bridge,'up')
    links=[('firewall',z,a) for z,a in p['gateways'].items()]
    links += [(h,z,p['hosts'][h]) for h,(z,_) in hosts.items()]
    for idx,(svc,zone,addr) in enumerate(links):
        tag=secrets.token_hex(4)
        left,right='bl'+tag,'br'+tag
        run('ip','link','add',left,'type','veth','peer','name',right)
        try:
            run('ip','link','set',left,'netns',str(pids['switch']))
            run('ip','link','set',right,'netns',str(pids[svc]))
            port='port'+str(idx); iface='eth-'+zone
            ip('switch','link','set',left,'name',port)
            ip('switch','link','set',port,'master','br-'+zone)
            ip('switch','link','set',port,'up')
            ip(svc,'link','set',right,'name',iface)
            ip(svc,'link','set',iface,'up')
            ip(svc,'address','add',addr+'/24','dev',iface)
        except BaseException:
            for name in (left,right):
                subprocess.run(['ip','link','del',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            raise
    for svc in services:
        dc('exec','-T',svc,'touch','/tmp/wired')
    print("Unified private switch and seven Ethernet links ready",flush=True)

def wait_healthy(dc,services,timeout=90):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        ready=[]
        for svc in services:
            cid=dc('ps','-a','-q',svc,capture=True).stdout.strip()
            if not cid:
                raise RuntimeError(f"Service disappeared: {svc}")
            state=json.loads(run('docker','inspect',cid))[0]['State']
            if not state['Running'] or state.get('Health',{}).get('Status')=='unhealthy':
                raise RuntimeError(f"Service failed readiness: {svc}")
            ready.append(state.get('Health',{}).get('Status')=='healthy')
        if all(ready): return
        time.sleep(1)
    raise RuntimeError("Lab health timeout")
