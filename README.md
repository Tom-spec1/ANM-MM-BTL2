# BÀI TẬP LỚN 2 – XÂY DỰNG HỆ THỐNG BẢO MẬT MẠNG

Dự án Bài tập lớn 2 môn An toàn mạng triển khai một hệ thống bảo mật mạng nhiều lớp trên Docker Linux. Hệ thống bao gồm phân vùng mạng External/DMZ/Internal, tường lửa stateful nftables, VPN WireGuard, phát hiện và ngăn chặn bằng Suricata IDS/IPS, cùng giám sát tập trung qua Filebeat, Elasticsearch và Kibana. Kiến trúc, mã nguồn, bộ kiểm thử, chứng cứ thực nghiệm và báo cáo được trình bày như một dự án thống nhất.

## Kiến trúc

| Vùng | Mạng | Thiết bị |
| --- | --- | --- |
| External | 10.20.3.0/24 | Outside 10.20.3.10; Remote 10.20.3.20 |
| DMZ | 10.20.1.0/24 | Web 10.20.1.10 |
| Internal | 10.20.2.0/24 | Office 10.20.2.10 |
| VPN | 10.20.4.0/24 | WireGuard server 10.20.4.1; Remote 10.20.4.2 |

Firewall sử dụng nftables stateful với mặc định DROP. Suricata 7.0.3 nhận gói chuyển tiếp qua NFQUEUE 1 trước khi nftables xét chính sách truy cập. IDS ghi cảnh báo; IPS có thêm hành động chặn cho các chữ ký đã cấu hình. Các dịch vụ kiểm thử gồm HTTP 80/8080/9090, HTTPS 443, DNS UDP/TCP 53 và SSH 22.

Filebeat đọc EVE JSON từ Docker volume và chuyển vào Elasticsearch 7.17.18; Kibana hiển thị phân bố cảnh báo theo `alert.signature` và `alert.action`.

![Sơ đồ mạng](srcs/generated/topology.png)

## Yêu cầu

- Ubuntu Linux hoặc Ubuntu WSL2 với Docker Engine, Compose v2 và Python 3.
- Kernel hỗ trợ nftables, NFQUEUE và WireGuard.
- Quyền quản trị Linux để khởi tạo bridge, veth và network namespace.
- Bộ nhớ đủ cho Elasticsearch, Kibana và Filebeat khi bật SIEM.

## Khởi động và kiểm thử

Trong Ubuntu, từ thư mục gốc của repository:

```bash
cd srcs
python3 -m unittest discover -q
sudo python3 lab.py preflight
sudo python3 run_full_acceptance.py
```

`run_full_acceptance.py` chạy lần lượt IDS, IPS, bộ thử lưu lượng, thiết lập dashboard và xác minh SIEM. Nếu có lỗi, chương trình trả mã lỗi và ghi log vào `srcs/evidence/`.

Chạy riêng chế độ IPS và SIEM:

```bash
cd srcs
sudo python3 lab.py start --mode ips --siem
sudo python3 lab.py status
sudo python3 lab.py test --suite all
python3 siem/setup_dashboard.py
python3 siem/verify_siem.py
```

Dashboard: `http://localhost:5601/app/dashboards#/view/btl2-unified` (khi ánh xạ loopback khả dụng). Dừng lab: `sudo python3 lab.py stop`. Lệnh `lab.py reset` xóa volume của dự án, không dùng nếu còn cần chứng cứ.

## Kết quả nghiệm thu

| Nhóm | Nội dung | Số ca mỗi chế độ |
| --- | --- | ---: |
| T01–T12 | Firewall và WireGuard | 12 |
| P01–P13 | HTTP/HTTPS, DNS và SSH | 13 |
| S00–S11 | Chữ ký, NFQUEUE và kiểm tra SYN giới hạn | 12 |
| Q01–Q07 | Kiểm thử âm/dương của DNS, TLS và HTTP bổ sung | 7 |

Bộ nghiệm thu ngày 06/12/2026 trên topology Docker đang hoạt động: **51/51 offline, 44/44 IDS live, 44/44 IPS live**. Suricata nạp đủ 14 chữ ký. SIEM xác minh được **336 cảnh báo**, bao gồm đủ 14 signature ID và hai hành động `allowed` / `blocked`.

Chứng cứ sau sửa nằm tại `srcs/evidence/live_verified_v2_20261206/`:

- `integrated_live_ids_expanded.json`
- `integrated_live_ips_expanded.json`
- `siem_live.json`
- `postrepair_acceptance_summary.json`

Ảnh dashboard: `refs/screenshots/Kibana_Dashboard_24h_REAL.png`. Ảnh chụp ở thời điểm khác với kết quả truy vấn SIEM cuối nên số lượng cảnh báo có thể khác.

**Báo cáo:** `Bao_cao_BTL2_FINAL.docx`.

## Mã nguồn

- `srcs/lab.py`: sinh cấu hình, điều phối và kiểm thử.
- `srcs/topology.py`: dựng bridge và veth trong network namespace.
- `srcs/entry.py`, `srcs/common_services.py`: dịch vụ Firewall, WireGuard và endpoint.
- `srcs/ids/`: tập luật và cấu hình Suricata.
- `srcs/siem/`: Filebeat, dashboard và xác minh dữ liệu SIEM.
- `srcs/test_static.py`, `srcs/test_flg_offline.py`: kiểm thử hồi quy.
- `srcs/generated/`: kết quả tạo tự động từ `srcs/config.json`.

Web là endpoint phục vụ thực nghiệm, không phải DVWA đầy đủ. Bộ chữ ký chỉ phát hiện các mẫu định nghĩa trong bài lab, không đại diện cho giải pháp bảo mật dùng trong môi trường sản xuất.

Tài liệu mã nguồn tham khảo: [Suricata và giám sát ELK](https://github.com/thuongng22/ANM-MM-BTL2.2).
