# Nguồn gốc tích hợp và ghi chú tính tương thích

- Core gốc 2.1: https://github.com/Tom-spec1/ANM-MM-BTL2.1 (nftables, WireGuard, 3 bridges, 7 veth, 12 tests).
- Hệ thống gốc 2.2: https://github.com/thuongng22/ANM-MM-BTL2.2 (`local.rules` với SID 1000001..1000006, Suricata 7.0.3, `ips_control.sh`, ELK 7.17.18, Filebeat).
- Script `ips_control.sh` cũ chứa `iptables -F DOCKER-USER` trên host, **không** được tái sử dụng trong bản hợp nhất. Thay bằng NFT NFQUEUE bên trong namespace firewall container.
- Test 2.2 ở mạng VMware `192.168.106.0/24` không được tái sử dụng nguyên IP. Bản hợp nhất tạo mạng 10.20.x.0/24 theo MSSV 2433220.
- Các luật 2.2 ban đầu được diễn giải lại và bổ sung SID 1000007..1000010. Đây là bộ chữ ký cho bài tập, không phải bộ bảo vệ production.
- Lưu lượng HTTP thử nghiệm sử dụng Web Python gốc 2.1, chưa chứa bản DVWA upstream. Bản gốc 2.2 dùng image `vulnerables/web-dvwa`, xem README gốc nếu cần dựng lại DVWA riêng.
- Mọi kiểm chứng tích hợp live cần chạy trên kernel Linux có NFQUEUE và Docker; không được lấy lại các số liệu 2.1/2.2 riêng để khẳng định bản ghép pass.
