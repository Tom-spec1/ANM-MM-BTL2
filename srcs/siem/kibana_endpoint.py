"""Find the Kibana endpoint without weakening the isolated Docker network.

WSL2 Docker may report a published 127.0.0.1:5601 port that is not reachable
from the WSL host. The Kibana container can still be healthy on the private
monitoring bridge. Inspect its Compose-managed IP as a read-only fallback.
No host firewall or Docker daemon configuration is modified.
"""
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'generated' / 'compose.json'


def _docker_kibana_ips():
    """Return active private addresses for the *named* Kibana service."""
    try:
        args = ['docker', 'compose', '-f', str(COMPOSE), '--profile', 'siem', 'ps', '-q', 'kibana']
        r = subprocess.run(args, text=True, capture_output=True, timeout=5, check=False)
        if r.returncode != 0 or not r.stdout.strip():
            return []
        ids = r.stdout.splitlines()
        ips = []
        for cid in ids[:2]:
            inspect = subprocess.run(
                ['docker', 'inspect', '-f',
                 '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}', cid],
                text=True, capture_output=True, timeout=5, check=False)
            if inspect.returncode != 0:
                continue
            for ip in inspect.stdout.split():
                if ip.count('.') == 3 and ip not in ('127.0.0.1', '0.0.0.0'):
                    ips.append(ip)
        return ips
    except (OSError, subprocess.TimeoutExpired):
        return []


def _candidates():
    candidates = []
    supplied = os.environ.get('BTL2_KIBANA_URL', '').strip().rstrip('/')
    if supplied:
        if not supplied.startswith('http://'):
            raise RuntimeError('BTL2_KIBANA_URL must be an http:// address of the isolated lab')
        candidates.append(supplied)
    candidates.append('http://127.0.0.1:5601')
    candidates.extend('http://' + ip + ':5601' for ip in _docker_kibana_ips())
    return list(dict.fromkeys(candidates))


def resolve_kibana(max_wait_seconds=180):
    """Return only an actual HTTP 200 Kibana API endpoint; never invent readiness."""
    deadline = time.monotonic() + max_wait_seconds
    failures = []
    while time.monotonic() < deadline:
        for base in _candidates():
            try:
                with urllib.request.urlopen(base + '/api/status', timeout=3) as response:
                    if response.status == 200:
                        print('Verified Kibana endpoint:', base, flush=True)
                        return base
                    failures.append(base + ': HTTP ' + str(response.status))
            except (OSError, urllib.error.HTTPError) as ex:
                failures.append(base + ': ' + str(ex)[:110])
        time.sleep(2)
    raise RuntimeError('Kibana unavailable after endpoint checks. Last observations: ' +
                       '; '.join(failures[-5:]) +
                       '. Inspect: docker compose -f generated/compose.json --profile siem logs --tail 100 kibana')
