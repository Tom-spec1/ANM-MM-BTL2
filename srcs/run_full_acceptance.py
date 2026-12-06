"""Run complete extended BTL2 acceptance without faking a result.

Usage in the user's Ubuntu WSL terminal (root authorization required):
    sudo python3 run_full_acceptance.py
This script never generates a report, changes host firewall, or resets volumes.
It sequentially verifies expanded IDS (44), expanded IPS (44) and SIEM.
"""
from pathlib import Path
import datetime
import os
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent
LOG = ROOT / 'evidence' / 'acceptance_run.log'
STEPS = [
    ('IDS startup', [sys.executable, 'lab.py', 'start', '--mode', 'ids']),
    ('IDS 44-case live tests', [sys.executable, 'lab.py', 'test', '--suite', 'all']),
    ('IPS + SIEM startup', [sys.executable, 'lab.py', 'start', '--mode', 'ips', '--siem']),
    ('IPS 44-case live tests', [sys.executable, 'lab.py', 'test', '--suite', 'all']),
    ('Kibana dashboard setup', [sys.executable, 'siem/setup_dashboard.py']),
    ('SIEM independent evidence', [sys.executable, 'siem/verify_siem.py']),
]


def run(step, args, log):
    banner = f'\n===== {step} =====\n'
    print(banner, flush=True)
    log.write(banner)
    log.flush()
    proc = subprocess.Popen(args, cwd=ROOT, text=True, errors='replace',
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            bufsize=1)
    for line in proc.stdout:
        print(line, end='', flush=True)
        log.write(line)
        log.flush()
    code = proc.wait()
    result = f'\n[{step}] EXIT_CODE={code}\n'
    print(result, flush=True)
    log.write(result)
    log.flush()
    return code


def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run in Ubuntu using: sudo python3 run_full_acceptance.py')
    LOG.parent.mkdir(exist_ok=True)
    os.environ['BTL2_ACCEPTANCE_RUN_ID'] = uuid.uuid4().hex
    with LOG.open('w',encoding='utf-8',buffering=1) as log:
        header = 'EXTENDED BTL2 acceptance started at ' + datetime.datetime.now(datetime.timezone.utc).isoformat() + '\n'
        header += 'ACCEPTANCE_RUN_ID='+os.environ['BTL2_ACCEPTANCE_RUN_ID']+'\n'
        print(header, flush=True)
        log.write(header)
        for title, command in STEPS:
            code = run(title, command, log)
            if code != 0:
                summary = f'ACCEPTANCE INCOMPLETE: failed at {title}. Diagnostics saved in {LOG}.\n'
                print(summary, file=sys.stderr, flush=True)
                log.write(summary)
                return code
        # Independently re-read the final evidence; the verifier is the source
        # of SIEM truth, and both mode-specific live files are required.
        import json
        expected = ['integrated_live_ids_expanded.json',
                    'integrated_live_ips_expanded.json']
        for name in expected:
            item = json.loads((LOG.parent/name).read_text(encoding='utf-8'))
            if item.get('pass_count') != 44 or item.get('total') != 44:
                raise RuntimeError(f'Post-check failed for {name}')
        siem = json.loads((LOG.parent/'siem_live.json').read_text(encoding='utf-8'))
        if siem.get('siem_verified') is not True:
            raise RuntimeError('Independent SIEM post-check failed')
        result = 'ALL ACCEPTANCE PASSED: IDS 44/44 + IPS 44/44 + SIEM real data. Report may now be drafted.\n'
        print(result, flush=True)
        log.write(result)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        print('ACCEPTANCE ERROR:', error, file=sys.stderr)
        sys.exit(1)
