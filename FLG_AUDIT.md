# FLG — Kiểm toán logic toàn dự án BTL 2

Ngày: 06/12/2026. Branch: audit/flg-full-stack (từ commit 962db89).

## Kết quả kiểm tra

- 60/60 test offline PASS: 29 test nền, 31 test FLG gồm property, stress, fault injection.
- Docker Compose SIEM profile config --quiet PASS; Python compile, git diff --check PASS.
- Kiểm tra runtime chỉ-đọc 8/8 PASS trên stack cũ: Suricata -q 1, Filebeat, Kibana hai panel, Elasticsearch 175 alert / đủ 14 SID / 155 allowed + 20 blocked.
- Không chạy lại Docker bằng root: user WSL không có quyền vào Docker API trong phiên công cụ hiện tại.

## Lỗi logic được tái hiện và sửa trên branch audit

| ID | Lỗi trước sửa | Kiểm tra |
|---|---|---|
| F01 | Preflight trả mã 0 dù docker info trả mã 1 | FLG01 tái hiện; sửa trả lỗi đúng |
| F02 | EVE tail 2000 dòng khiến alert mới bị bỏ sót sau nhiều vòng | FLG02 tái hiện; sửa cursor inode/byte offset, rotation và partial line |
| F03 | nft generator bỏ qua plan.service_rules, dùng biến toàn cục | FLG03 tái hiện; sửa nguồn duy nhất là plan |
| F04 | SIEM chỉ nhìn 350 alert cuối, bỏ sót SID ít gặp | FLG04 tái hiện; sửa ES aggregation đủ toàn cửa sổ thời gian |
| F05 | SIEM có thể ghép bằng chứng IDS/IPS từ lần chạy cũ | FLG07 tái hiện; sửa run_id chung, timestamp và hash nguồn |
| F06 | Chạy test với mode trên đĩa khác bộ rule đã nạp | Thêm checksum rules_loaded trên container; test từ chối mismatch |
| F07 | Preflight kiểm tra wg trên host dù binary nằm trong Docker | Sửa kiểm tra host Docker/ip/nsenter; check RAM SIEM riêng |

Fault injection đã xác nhận bị từ chối đúng khi: mismatch run ID, timestamp cũ, ES thiếu alert mới, Kibana panel sai field, source bị sửa, pipeline dừng giữa chừng, rule đã nạp khác rule trên đĩa.

## Tiêu chí nghiệm thu còn thiếu

Bản audit code mới CHƯA được Docker build và chạy lại IDS 44/44, IPS 44/44 và SIEM với run ID mới. Vì thế không kết luận bản sửa đã đạt full live; chưa merge vào nhánh nộp và chưa thay Assigment2.zip.

## Lệnh kiểm tra offline (không root)

cd ~/BTL2_FLG_REVIEW/srcs
python3 -m unittest -v test_static flg_full_test flg_siem_fault_test flg_pipeline_fault_test
docker compose -f generated/compose.json --profile siem config --quiet
python3 flg_runtime_readonly.py

## Lệnh nghiệm thu full live (cần Docker root)

cd ~/BTL2_FLG_REVIEW/srcs
sudo python3 lab.py preflight --siem
sudo python3 run_full_acceptance.py
sudo python3 finalize_acceptance.py

Full live sẽ khởi động lại các container BTL2, nên phải chạy trong cửa sổ vận hành thích hợp. Bộ nghiệm thu mới chỉ PASS khi hai JSON 44/44 cùng run_id và source_sha256, Elasticsearch chứa 14 SID trong cửa sổ thời gian vừa thử, SIEM xác nhận dữ liệu mới và hai panel Kibana đúng field.

## Giới hạn

FLG offline mô phỏng đường logic và các trạng thái lỗi, không thay thế kiểm chứng kernel nft, NFQUEUE, WireGuard trên Docker root. Runtime read-only kiểm tra stack đã nghiệm thu trước sửa, không phải code audit mới.