"""Real common-port services strictly inside the lab namespaces.

HTTP/80 and HTTPS/443: small Python servers (HTTPS uses an ephemeral self-signed
certificate, never a public endpoint). DNS/53 UDP+TCP: dnsmasq authoritative
for the synthetic .lab.test domain only. SSH/22: OpenSSH with password and
root logins disabled; the exercise validates port policy, not SSH credentials.
"""
import http.server
import pathlib
import ssl
import subprocess

CHILDREN = []


def spawn(command):
    # Inherit Docker PID1 stdout so startup failures appear in lab.py diagnostics.
    process = subprocess.Popen(command, stdout=None,
                               stderr=subprocess.STDOUT)
    CHILDREN.append(process)
    return process


def start_common_services(role, plan, handler):
    servers = []
    if role == 'web':
        ip = plan['hosts']['web']
        # No DNS recursor or upstream Internet servers. This is an isolated
        # lab-only authoritative responder, not a public DNS resolver.
        spawn([
            'dnsmasq', '--no-daemon', '--no-resolv', '--no-hosts',
            '--user=root', '--group=root',
            '--bind-interfaces', '--listen-address=' + ip,
            '--local=/lab.test/',
            '--address=/web.lab.test/' + ip,
            '--address=/office.lab.test/' + plan['hosts']['office'],
            '--port=53',
        ])
        cert = pathlib.Path('/tmp/btl2-web.crt')
        key = pathlib.Path('/tmp/btl2-web.key')
        subprocess.run([
            'openssl', 'req', '-newkey', 'rsa:2048', '-x509',
            '-nodes', '-days', '2', '-keyout', str(key),
            '-out', str(cert), '-subj', '/CN=web.lab.test'
        ], check=True, stdout=subprocess.DEVNULL,
           stderr=subprocess.DEVNULL)
        key.chmod(0o600)
        servers.append(http.server.ThreadingHTTPServer(('0.0.0.0', 80), handler))
        tls = http.server.ThreadingHTTPServer(('0.0.0.0', 443), handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        tls.socket = context.wrap_socket(tls.socket, server_side=True)
        servers.append(tls)
    elif role == 'office':
        subprocess.run(['ssh-keygen', '-A'], check=True, capture_output=True)
        pathlib.Path('/run/sshd').mkdir(exist_ok=True, parents=True)
        cfg = pathlib.Path('/tmp/btl2_sshd_config')
        cfg.write_text(
            'Port 22\nListenAddress 0.0.0.0\n'
            'HostKey /etc/ssh/ssh_host_ed25519_key\n'
            'PasswordAuthentication no\nKbdInteractiveAuthentication no\n'
            'PermitRootLogin no\nUsePAM no\n'
            'PermitEmptyPasswords no\n'
            'PidFile /tmp/btl2-sshd.pid\n'
            'LogLevel ERROR\n'
        )
        spawn(['/usr/sbin/sshd', '-D', '-e', '-f', str(cfg)])
    return servers
