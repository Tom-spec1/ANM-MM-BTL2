# Ubuntu Noble ships Suricata 7.0.3 with NFQUEUE support.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 nftables wireguard-tools curl python3 ca-certificates \
    suricata jq nmap hping3 dnsmasq bind9-dnsutils openssl openssh-server netcat-openbsd && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /lab /var/log/suricata /run/sshd
# Validate the Suricata CLI used by the runtime before any lab is started.
RUN suricata -V >/dev/null
WORKDIR /lab
COPY entry.py common_services.py /lab/
ENTRYPOINT ["python3", "/lab/entry.py"]
