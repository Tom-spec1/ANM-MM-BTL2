# BTL 2 — Hệ thống chung Firewall, WireGuard, Suricata IDS/IPS và SIEM

**Mô hình hợp nhất 2.1 + 2.2** • MSSV nhóm trưởng: `2433220` • DMZ: `10.20.1.0/24`

> **TRẠNG THÁI NGHIỆM THU 06/12/2026:** Bản mở rộng đã đạt **44/44 live IDS** và **44/44 live IPS**. SIEM đã lập chỉ mục 175 cảnh báo từ đủ 14 SID, trong đó 155 allowed và 20 blocked; dashboard Kibana btl2-unified có 2 biểu đồ, và evidence/siem_live.json ghi siem_verified=true. Filebeat được xác nhận từ tiến trình WSL cùng dữ liệu lập chỉ mục. Do Docker trên WSL không chuyển tiếp được localhost:5601, công cụ SIEM có chế độ kết nối qua Docker bridge nội bộ, không mở public host port.

## 1. Kiến trúc — một hệ thống thay vì hai lab

```
EXTERNAL 10.20.3.0/24
  outside 10.20.3.10       remote 10.20.3.20 (VPN 10.20.4.2)
            \                 /
          br-external (container switch)
                    |
           FIREWALL 10.20.3.254
         nftables stateful default DROP
         + WireGuard 10.20.4.1 / UDP 51820
         + Suricata 7.0.3 / NFQUEUE 1
           /                      \
    br-dmz                        br-internal
     |                                 |
  web 10.20.1.10:8080/9090     office 10.20.2.10:8080/9090

 Suricata eve.json (named volume) --[read-only]--> Filebeat
                       --> Elasticsearch 7.17 --> Kibana 7.17 (localhost:5601)
```

- **Phần 2.1 vẫn là core:** 3 bridge riêng, 7 cặp veth, 6 container chính và 4 luật kết nối mới được phép; Firewall chặn mặc định; WireGuard truy cập Office qua `wg0`.
- **Phần 2.2 chạy ngay trong namespace Firewall:** Suricata kiểm tra TCP chuyển tiếp bằng NFQUEUE tại hook `forward priority -100`. Sau khi Suricata cho qua, `nftables forward priority 0` tiếp tục kiểm tra IP/cổng/state. Suricata **không thay thế** chính sách Firewall.
- **IDS và IPS:** IDS dùng `alert` trên các chữ ký; IPS dùng `drop` cho 6 chữ ký nguy hại. Cả hai đều dùng NFQUEUE; phân biệt ở hành động luật. Log JSON dùng chung cho Filebeat.
- **Giám sát SIEM tùy chọn do RAM:** Elasticsearch, Kibana, Filebeat thuộc cùng Compose `btl2unified` dưới profile `siem`, không có mạng trực tiếp vào External/DMZ/Internal. Chỉ Kibana được công bố trên `127.0.0.1:5601`, không mở cổng trên LAN.
- **Máy Web thử nghiệm:** HTTP service Python thật, lắng nghe 8080 và 9090, cho phép kiểm thử nội dung SQLi/XSS qua URL/header/body. **Đây không phải DVWA gốc**; DVWA ở repo 2.2 ban đầu chưa được nhúng vào bản tích hợp. Không được giới thiệu là DVWA khi demo.

## 2. Yêu cầu máy chạy

- Ubuntu Linux hoặc Ubuntu WSL2 chạy Docker Engine trong cùng Linux; Python 3.9+, Docker Compose v2, `ip`, `nsenter` và quyền root để tạo veth trong namespace riêng.
- Docker lần đầu cần Internet để tải Ubuntu 24.04 + gói `suricata` 7.0.3 và Elastic images.
- **Kernel phải hỗ trợ Netfilter NFQUEUE (`nfnetlink_queue`), nftables, conntrack và WireGuard.** Nếu WSL2 không có NFQUEUE, **không dùng `queue ... bypass` để giả PASS**; nên chạy bằng Linux VM có module hỗ trợ.
- Với SIEM nên có ít nhất 3–4 GiB RAM rảnh; không thêm `--siem` nếu máy thiếu RAM.
- Không có port public cho lab hoặc Elasticsearch. Máy host chỉ có Kibana loopback nếu bật SIEM.

## 3. Khởi động (Ubuntu terminal; không chạy bằng Python Windows)

```bash
cd ~/BTL2_UNIFIED/srcs
sudo python3 lab.py preflight
sudo python3 lab.py generate
python3 -m unittest -v test_static
sudo env COMPOSE_BAKE=false python3 lab.py start --mode ips
sudo python3 lab.py status
sudo python3 lab.py test --suite all
```

`start` khởi động và nối mạng đủ 6 container, kiểm tra Suricata đã bind queue số 1; nếu lỗi sẽ hạ **chỉ stack riêng `btl2unified`**. Không đụng `DOCKER-USER` hay Firewall trên host. Script tự kiểm tra `nft list`, WireGuard và process Suricata trước khi container được coi là healthy.

Chạy cả ELK:

```bash
sudo env COMPOSE_BAKE=false python3 lab.py start --mode ips --siem
sudo python3 siem/setup_dashboard.py
```

Mở `http://localhost:5601/app/dashboards#/view/btl2-unified` trên Windows. Nếu vừa khởi động Elasticsearch/Kibana, kiểm tra `sudo docker compose -f generated/compose.json --profile siem ps` và truy cập lại khi các dịch vụ đã sẵn sàng. `setup_dashboard.py` tạo data view và dashboard mới trực tiếp qua API Kibana nội bộ; chưa có kết quả xác minh live.

Chạy chế độ IDS chỉ ghi cảnh báo (luật chặn chuyển thành luật báo động):

```bash
sudo env COMPOSE_BAKE=false python3 lab.py start --mode ids
sudo python3 lab.py test --suite all
```

Lưu ý: `start` dừng instance cũ trước khi dựng lại, không chạy IDS và IPS như hai hệ thống tách biệt đồng thời.

Dọn lab (giữ volume khóa, EVE, Elasticsearch):

```bash
sudo python3 lab.py stop
```

Chỉ khi **thật sự muốn xóa** volume khóa VPN, EVE và dữ liệu SIEM:

```bash
sudo python3 lab.py reset
```

## 4. Kiểm thử và bằng chứng

- **T01–T11:** kết nối 2.1 theo ma trận 5 ALLOW / 6 DROP, xác nhận listener tồn tại trước khi test.
- **T12:** `latest handshake` WireGuard mới và hợp lệ.
- **S00:** HTTP bình thường tới Web; không được IPS chặn nhầm.
- **S01–S06:** thử SQLi, XSS, C2 User-Agent, payload Hex MSSV, traversal, command-injection-pattern; IPS phải chặn, IDS chỉ cảnh báo.
- **S07–S08:** đường dẫn admin và User-Agent sqlmap; chỉ cảnh báo, HTTP vẫn được phép.
- **S09:** bộ đếm NFQUEUE `inspect_packets` thực sự tăng.
- **S10:** quét 30 cổng SYN bằng Nmap trong mạng mô phỏng, yêu cầu cảnh báo Port Scan.
- **S11:** 70 SYN giới hạn tốc độ gửi tới Web, yêu cầu cảnh báo SYN Flood. Đây không phải stress test DDoS.

**24 ca T/S là bộ hồi quy cũ; bản mở rộng thêm 13 ca P và 7 ca Q, tổng 44 ca live.** `evidence/integrated_live.json` mới được tạo sau khi test thực sự. Trạng thái PASS của test code **không thay thế** PASS của kiểm thử live.

Khi kiểm chứng IPS, nhìn đồng thời `curl` thất bại **và** EVE `alert.action=blocked`. Với Firewall thuần, nhìn `curl` timeout **và** `forward_drop` tăng. Nếu chỉ timeout mà không có log/counter phù hợp thì test FAIL.

Kiểm tra thủ công:

```bash
sudo docker compose -f generated/compose.json exec -T firewall nft list table inet lab
sudo docker compose -f generated/compose.json exec -T firewall tail -n 30 /var/log/suricata/eve.json
sudo docker compose -f generated/compose.json exec -T remote wg show wg0
sudo docker compose -f generated/compose.json exec -T remote ip route get 10.20.2.10
```

## 5. Giới hạn, sự cố và mức độ tin cậy

1. Bộ luật chỉ nhận diện chữ ký và các mẫu cụ thể, **không** chặn mọi SQLi, XSS, DDoS hoặc mã độc. HTTPS chưa được giải mã nên URI bên trong TLS không phân tích được.
2. Web demo là endpoint thử nghiệm HTTP, chưa cài DVWA chính thức; SIEM dashboard mới cần xác nhận việc import và mapping `suricata-*` trên môi trường Docker thật.
3. Khi không có kernel NFQUEUE, Suricata không khởi động inline. **Không đổi sang `queue bypass` để làm test xanh**, vì như vậy gói độc có thể đi qua không kiểm tra.
4. Chạy Suricata chung container Firewall là chủ ý của bài học. Trong triển khai thực tế cần giám sát tiến trình, theo dõi tài nguyên và cập nhật luật thường xuyên.
5. `nft` mặc định chặn, `no-new-privileges`, container dùng `network_mode: none`, không có WAN uplink. Tuy nhiên bản này vẫn là **lab mô phỏng**, không phải tường lửa triển khai cho doanh nghiệp.
6. Nhóm chỉ được nộp kết quả live sau khi chạy thành công trên WSL/Linux và kiểm tra ảnh chụp thật. Mã nguồn đã kiểm thử tĩnh nhưng **chưa nghiệm thu tích hợp live** trong môi trường tạo gói này.

## 6. Cây file và vai trò

- `srcs/lab.py`: cấu hình, Compose, NFT rules, chế độ IDS/IPS, chạy toàn bộ test.
- `srcs/topology.py`: 3 bridge, 7 veth trong network namespace mô phỏng.
- `srcs/entry.py`: cấu hình IP, WireGuard, nạp nftables, khởi động và giám sát Suricata.
- `srcs/ids/local.rules.tpl`: 10 signature Suricata, giữ 6 SID của nhóm 2.2.
- `srcs/ids/suricata.yaml.tpl`: cấu hình HOME_NET và EVE, NFQUEUE.
- `srcs/siem/filebeat.yml`: đọc EVE qua volume read-only, gửi Elasticsearch.
- `srcs/siem/setup_dashboard.py`: tạo data view và dashboard Kibana qua API localhost.
- `srcs/test_static.py`: 19 kiểm tra độc lập với Docker.
- `srcs/generated/`: đầu ra tạo tự động, không sửa thủ công.
- `srcs/evidence/live.json`: **chỉ là bằng chứng lịch sử của 2.1 cũ**; file `integrated_live.json` mới có thể chứng minh bản tích hợp.
- `refs/`: nguồn tham khảo và tài liệu đề bài.

## 7. Đối chiếu nguồn gốc

- [Core 2.1 gốc](https://github.com/Tom-spec1/ANM-MM-BTL2.1)
- [Suricata/ELK 2.2 gốc](https://github.com/thuongng22/ANM-MM-BTL2.2)
- [Suricata 7 NFQUEUE](https://docs.suricata.io/en/suricata-7.0.3/setting-up-ipsinline-for-linux.html)
- [Netfilter nftables](https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace)
- [Ubuntu 24.04 Suricata 7.0.3](https://packages.ubuntu.com/noble/suricata)
- [Elastic Stack 7.17](https://www.elastic.co/guide/en/elastic-stack/7.17/index.html)

## 8. Báo cáo tích hợp

**Báo cáo nghiệm thu cuối đã được tạo riêng** sau khi có đủ 44/44 IDS, 44/44 IPS và siem_live.json verified. Báo cáo cuối có tên BTL2_Bao_Cao_Tich_Hop_FINAL.docx; không dùng báo cáo DRAFT hoặc script build_docs.py cũ để thay thế. Trước khi nộp, nhóm có thể bổ sung danh sách thành viên và ảnh chụp màn hình giao diện Kibana nếu giảng viên yêu cầu. README.doc (Word 97) là tệp hướng dẫn legacy, không phải bằng chứng nghiệm thu.

## 9. MỞ RỘNG CỔNG PHỔ BIẾN VÀ NGHIỆM THU SIEM (ĐÃ PASS LIVE)

Bản mở rộng thêm dịch vụ thật trên các container của cùng mạng lab, không mở cổng công khai:

| Dịch vụ | Container và cổng | Phân quyền |
|---|---|---|
| DNS nội bộ UDP/TCP | DMZ Web 10.20.1.10:53 | External và Internal được hỏi web.lab.test; không có resolver Internet |
| HTTP | DMZ Web 10.20.1.10:80 | External/Internal truy cập và IPS kiểm tra URI |
| HTTPS tự ký | DMZ Web 10.20.1.10:443 | External/Internal truy cập; Suricata nhìn SNI, không giải mã HTTPS |
| SSH thật, không mật khẩu | Office 10.20.2.10:22 | Remote qua WireGuard được kết nối; Outside và DMZ bị DROP |
| HTTP cũ | 8080 và 9090 | Ma trận 2.1 giữ nguyên |

Chữ ký Suricata bổ sung SID 1000011–1000014: DNS giả lập có tên gợi ý truyền dữ liệu bất thường, yêu cầu truy cập file .env, tên TLS SNI beacon.lab.test và HTTP TRACE. Tất cả tên .lab.test nằm trong mô phỏng; không có kết nối Internet thật. Có test âm/dương tương ứng. Không tuyên bố phát hiện mọi hình thức tấn công.

**Nghiệm thu ngày 06/12/2026:** Bản mở rộng đã đạt **44/44 live IDS** và **44/44 live IPS**. File siem_live.json ghi siem_verified=true sau khi dashboard có 2 panel, Filebeat chạy và Elasticsearch lập chỉ mục 175 alert với đầy đủ 14 SID; hành động allowed=155 và blocked=20. Không lấy 24/24 của bản cũ thay kết quả này.

Cách gọn nhất: mở Ubuntu sau khi Docker Engine đã bật và chạy một lệnh. Nó tự dừng ở lỗi đầu tiên và ghi log, không viết báo cáo:

~~~bash
cd ~/BTL2_UNIFIED/srcs
sudo python3 run_full_acceptance.py
~~~

Nếu cần chạy riêng từng giai đoạn:

~~~bash
cd ~/BTL2_UNIFIED/srcs
python3 -m unittest -v test_static
sudo python3 lab.py start --mode ids
sudo python3 lab.py test --suite all
sudo python3 lab.py start --mode ips --siem
sudo python3 lab.py test --suite all
sudo python3 siem/setup_dashboard.py
sudo python3 siem/verify_siem.py
~~~

Bằng chứng tách riêng: srcs/evidence/integrated_live_ids_expanded.json, integrated_live_ips_expanded.json và siem_live.json. **SIEM chỉ PASS khi** Filebeat đang chạy, Elasticsearch có alert thật với SID cũ và SID mới, có allowed/blocked và dashboard Kibana có panel. Nếu bất kỳ lệnh nào báo lỗi thì chưa viết báo cáo cuối; dùng log và sửa nguyên nhân gốc.

Không dùng lab.py reset khi còn cần dữ liệu EVE/Elasticsearch; reset xóa volume. Web là endpoint học tập, chưa phải DVWA gốc. SSH chỉ kiểm chứng quyền kết nối đến cổng 22, không chứng minh đăng nhập thành công.

**Xem Kibana trên Windows/WSL khi Docker localhost không được chuyển tiếp:** giữ thêm một terminal Ubuntu chạy `sudo python3 siem/loopback_proxy.py` trong thư mục `srcs`, sau đó mở `http://localhost:5601/app/dashboards#/view/btl2-unified`. Proxy chỉ bind 127.0.0.1 trên WSL. Ngày 06/12/2026, Windows curl.exe -I tới localhost:5601/api/status đã trả HTTP/1.1 200 OK sau khi bật proxy. Nhấn Ctrl+C để dừng proxy khi kết thúc demo.

## 11. MINH CHỨNG GIAO DIỆN KIBANA ĐÃ HOẠT ĐỘNG

Ảnh chụp trực tiếp bằng Edge/Playwright tại refs/screenshots/Kibana_Dashboard_24h_REAL.png, khung Last 24 hours. Dashboard hiển thị hai panel thực: phân bố SID và bảng hành động 155 allowed / 20 blocked. Đã sửa trường từ sai tên có hậu tố .keyword sang alert.signature và alert.action, đúng Elasticsearch mapping. Trình xác minh siem/verify_siem.py hiện kiểm tra cả saved object / data view và hai aggregation field để không báo PASS giả khi panel lỗi.
