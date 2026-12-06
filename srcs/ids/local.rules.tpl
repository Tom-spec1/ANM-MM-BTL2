# Unified 2.1 + 2.2 educational signatures. Selected 2.2 SID meanings retained.
# ACTION_INJECTION: in IDS mode 'drop' is rendered as 'alert', in IPS mode as 'drop'.
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"BTL - TCP SYN port scan"; flags:S; threshold:type threshold, track by_src, count 20, seconds 5; classtype:attempted-recon; sid:1000001; rev:2;)
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"BTL - SYN flood threshold"; flags:S; detection_filter:track by_dst, count 50, seconds 2; classtype:attempted-dos; sid:1000002; rev:2;)
drop http any any -> $HOME_NET 8080 (msg:"BTL - SQL injection in HTTP URI"; flow:established,to_server; http.uri; pcre:"/(?:(?:\b|%20|\+)(?:or|and)(?:\s|\+|%20)+[0-9]+(?:\s|\+|%20)*=(?:\s|\+|%20)*[0-9]+\b|(?:\b|%20|\+)union(?:\s|\+|%20)+(?:all(?:\s|\+|%20)+)?select\b)/i"; classtype:web-application-attack; sid:1000003; rev:3;)
drop http any any -> $HOME_NET 8080 (msg:"BTL - XSS in HTTP URI"; flow:established,to_server; http.uri; pcre:"/(<script|%3cscript|onerror=|onload=|alert\()/i"; classtype:web-application-attack; sid:1000004; rev:2;)
drop http any any -> $HOME_NET 8080 (msg:"BTL - Malware C2 user-agent"; flow:established,to_server; http.user_agent; content:"EvilBot-C2"; nocase; classtype:trojan-activity; sid:1000005; rev:2;)
drop tcp any any -> $HOME_NET any (msg:"BTL - leader student ID hex payload"; content:"|@MSSV_HEX@|"; classtype:policy-violation; sid:1000006; rev:2;)
# More general signatures; narrow patterns to limit false positives.
drop http any any -> $HOME_NET 8080 (msg:"BTL - directory traversal in HTTP URI"; flow:established,to_server; http.uri.raw; pcre:"/(\.\.\/|%2e%2e%2f|%252e%252e%252f)/i"; classtype:web-application-attack; sid:1000007; rev:1;)
drop http any any -> $HOME_NET 8080 (msg:"BTL - command injection in URI"; flow:established,to_server; http.uri; pcre:"/(\x3b|%3b|%26%26|&&)(?:\s|%20|\+)*(?:cat|id|whoami|wget|curl)(?:\s|%20|\+)/i"; classtype:web-application-attack; sid:1000008; rev:1;)
alert http any any -> $HOME_NET 8080 (msg:"BTL - sensitive admin path probe"; flow:established,to_server; http.uri; pcre:"/^\/(?:admin|wp-admin|phpmyadmin)(?:\/|\?|$)/i"; classtype:attempted-recon; sid:1000009; rev:1;)
alert http any any -> $HOME_NET 8080 (msg:"BTL - suspicious HTTP tooling signature"; flow:established,to_server; http.user_agent; content:"sqlmap"; nocase; classtype:attempted-recon; sid:1000010; rev:1;)

# Practical extension: DNS query, exposed dot-env, TLS SNI, HTTP TRACE.
# Every signature must have a clean near-neighbor control in common_tests.py.
alert dns any any -> $HOME_NET 53 (msg:"BTL - suspicious lab DNS exfil name"; dns.query; dotprefix; content:".exfil.lab.test"; nocase; endswith; classtype:policy-violation; sid:1000011; rev:2;)
drop http any any -> $HOME_NET 80 (msg:"BTL - sensitive dot-env request"; flow:established,to_server; http.uri; content:"/.env"; nocase; startswith; pcre:"/^\x2f\.env(?:$|\?|\x2f)/i"; classtype:web-application-attack; sid:1000012; rev:2;)
alert tls any any -> $HOME_NET 443 (msg:"BTL - suspicious lab TLS SNI"; tls.sni; content:"beacon.lab.test"; nocase; bsize:15; classtype:trojan-activity; sid:1000013; rev:2;)
drop http any any -> $HOME_NET 80 (msg:"BTL - HTTP TRACE method"; flow:established,to_server; http.method; content:"TRACE"; classtype:attempted-recon; sid:1000014; rev:1;)
