%YAML 1.1
---
# Generated for this isolated Docker network. Suricata 7.0.3 (Ubuntu 24.04).
vars:
  address-groups:
    HOME_NET: "[@DMZ@,@INTERNAL@,@VPN@]"
    EXTERNAL_NET: "!$HOME_NET"
  port-groups:
    HTTP_PORTS: "[80,8080]"

default-log-dir: /var/log/suricata
rule-files:
  - /lab/local.rules

# EVE logs are shared read-only with Filebeat via an isolated Docker volume.
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            tagged-packets: no
        - http
        - flow
        - stats

# An NFQUEUE verdict is a second, content-aware gate. The nftables FORWARD
# base chain still runs after this earlier inspection hook.
nfq:
  mode: accept
  fail-open: no
  batchcount: 1

stream:
  inline: auto

app-layer:
  protocols:
    http:
      enabled: yes
      detection-ports:
        dp: "[80,8080]"
