# BTL 2.1 — Tường lửa và VPN

Mô hình mạng doanh nghiệp gồm Internal, DMZ, External, tường lửa Stateful (nftables) và VPN WireGuard. Hệ thống được triển khai trong Docker trên Linux/Ubuntu WSL2.

**Kết quả nghiệm thu:** 8/8 kiểm thử tĩnh, 12/12 kiểm thử mạng thực tế; 6/6 container healthy.

MSSV cấu hình mẫu: `2400123`. Dải DMZ: `10.123.1.0/24`.

![Sơ đồ mạng](srcs/generated/topology.png)

## Chuẩn bị

- Linux hoặc Ubuntu WSL2, Python 3.9+, Docker Engine và Docker Compose v2.
- iproute2, nsenter; kernel hỗ trợ nftables, conntrack, WireGuard.
- Quyền root Linux để nối các namespace riêng của lab.
- Internet khi build image lần đầu.

## Chạy hệ thống

Bảo đảm Docker daemon đang chạy trong Linux. Trong Ubuntu WSL2 không dùng systemd, mở terminal root chạy `dockerd` và giữ terminal đó trong phiên demo. Mở terminal root khác, chuyển tới thư mục `srcs` và chạy:

```sh
python3 lab.py generate
python3 -m unittest -v test_static
python3 lab.py start
python3 lab.py test
python3 lab.py status
python3 lab.py stop
```

Mạng mô phỏng không có uplink Internet, không công bố cổng và không dùng host network. Các container có namespace riêng, nối vào ba bridge trong container Switch. Không chạy đồng thời hai bản dùng cùng project name `btl21`.

## Đổi MSSV

Dừng lab, chạy `python3 lab.py generate --mssv 1234567` (thay bằng MSSV nhóm trưởng), sau đó chạy lại kiểm thử tĩnh và live. Từ thư mục gốc, chạy `python3 build_docs.py` (cần python-docx và Pillow) để cập nhật sơ đồ và báo cáo theo cấu hình và kết quả hiện tại.

## Tài liệu

- [Báo cáo kỹ thuật](Bao_cao_2.1.docx)
- [Hướng dẫn sử dụng](README.doc)
- [Kết quả nghiệm thu](srcs/evidence/live.json)
- [Tài liệu tham khảo](refs/REFERENCES.md)

`lab.py reset` dọn cả volume khóa VPN của project. Khóa riêng được sinh tại runtime, không lưu trong repository.
