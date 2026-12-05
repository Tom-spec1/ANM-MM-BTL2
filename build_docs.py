"""Generate an evidence-aware Vietnamese BTL2 design/implementation report.

The report MUST NOT claim integration PASS unless evidence/integrated_live.json
exists with all 24 actual test cases passing. Requires python-docx; optionally
Graphviz 'dot' and LibreOffice for the legacy README.doc format.
"""
from pathlib import Path
import json
import subprocess
import textwrap

from docx import Document
from docx.shared import Cm, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parent
SRC = ROOT / 'srcs'
PLAN = json.loads((SRC / 'generated/plan.json').read_text())
MODE = (SRC / 'generated/mode.txt').read_text().strip()
EVIDENCE = SRC / 'evidence/integrated_live.json'
LIVE = json.loads(EVIDENCE.read_text()) if EVIDENCE.exists() else None
IDS_EXPECTED = {'T' + str(i).zfill(2) for i in range(1, 13)} | {'S' + str(i).zfill(2) for i in range(12)}
LIVE_OK = bool(LIVE and LIVE.get('mssv') == PLAN['mssv'] and
               len(LIVE.get('results', [])) == 24 and
               {x['id'] for x in LIVE['results']} == IDS_EXPECTED and
               all(x['pass'] for x in LIVE['results']))
STATE = 'ĐẠT KIỂM THỬ LIVE (cần đối chiếu log và ảnh)' if LIVE_OK else 'BẢN THIẾT KẾ / CHƯA NGHIỆM THU TÍCH HỢP LIVE'


def shade(cell, hex_color):
    tcPr = cell._tc.get_or_add_tcPr()
    x = OxmlElement('w:shd')
    x.set(qn('w:fill'), hex_color)
    tcPr.append(x)


def field(paragraph, code):
    x = OxmlElement('w:fldSimple')
    x.set(qn('w:instr'), code)
    paragraph._p.append(x)


def configure(doc):
    s = doc.sections[0]
    s.top_margin = Cm(2.1); s.bottom_margin = Cm(1.9)
    s.left_margin = Cm(2.6); s.right_margin = Cm(2.25)
    st = doc.styles['Normal']
    st.font.name = 'Calibri'; st.font.size = Pt(10.5)
    st.paragraph_format.space_after = Pt(6)
    st.paragraph_format.line_spacing = 1.18
    for i, size in [('Title',24), ('Heading 1',17), ('Heading 2',13), ('Heading 3',11)]:
        st2=doc.styles[i];st2.font.name='Calibri';st2.font.size=Pt(size)
        st2.font.color.rgb=RGBColor(24,56,86)
        st2.font.bold=True
    h=s.header.paragraphs[0]
    h.text='CO3017  |  BTL 2 – TÍCH HỢP FIREWALL, VPN, IDS/IPS'
    h.style='Caption'
    ft=s.footer.paragraphs[0]
    ft.alignment=WD_ALIGN_PARAGRAPH.RIGHT
    ft.add_run('Nhóm triển khai  |  Trang ')
    field(ft,'PAGE')


def para(doc, txt, bold_prefix=None):
    p=doc.add_paragraph()
    if bold_prefix and txt.startswith(bold_prefix):
        p.add_run(bold_prefix).bold=True
        p.add_run(txt[len(bold_prefix):])
    else:p.add_run(txt)
    return p


def bullets(doc, items):
    for s in items:
        p=doc.add_paragraph(style='List Bullet')
        p.add_run(s)


def numbered(doc, items):
    for s in items:
        p=doc.add_paragraph(style='List Number')
        p.add_run(s)


def table(doc, headers, rows, widths=None):
    t=doc.add_table(rows=1,cols=len(headers))
    t.alignment=WD_TABLE_ALIGNMENT.CENTER
    t.style='Table Grid'
    for i,val in enumerate(headers):
        c=t.rows[0].cells[i]
        c.text=str(val)
        shade(c,'DDEAF2')
        for run in c.paragraphs[0].runs:run.bold=True
    for j, row in enumerate(rows):
        c=t.add_row().cells
        for i,val in enumerate(row):
            c[i].text=str(val)
            c[i].vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
            if j%2==1:shade(c[i],'F4F7F9')
    doc.add_paragraph()
    return t


def new_page(doc, heading):
    doc.add_page_break()
    doc.add_heading(heading,1)


def code(doc, lines):
    p=doc.add_paragraph()
    for i,line in enumerate(lines.strip().splitlines()):
        r=p.add_run(line+'\n')
        r.font.name='Consolas';r.font.size=Pt(8.5)
        r.font.color.rgb=RGBColor(20,50,70)
    p.paragraph_format.left_indent=Cm(.5)
    return p


def report():
    d=Document();configure(d)
    cover=d.add_paragraph();cover.alignment=WD_ALIGN_PARAGRAPH.CENTER
    cover.add_run('ĐẠI HỌC QUỐC GIA TP. HỒ CHÍ MINH\nTRƯỜNG ĐẠI HỌC BÁCH KHOA\nMÔN MẬT MÃ VÀ AN NINH MẠNG').bold=True
    d.add_paragraph('\n\n')
    t=d.add_paragraph();t.alignment=WD_ALIGN_PARAGRAPH.CENTER
    z=t.add_run('BÁO CÁO BÀI TẬP LỚN 2\nHỆ THỐNG TƯỜNG LỬA, VPN VÀ IDS/IPS THỐNG NHẤT')
    z.bold=True;z.font.size=Pt(20);z.font.color.rgb=RGBColor(24,56,86)
    d.add_paragraph('\n')
    p=d.add_paragraph('Docker Linux namespaces • nftables • WireGuard • Suricata 7.0.3 • ELK 7.17')
    p.alignment=WD_ALIGN_PARAGRAPH.CENTER
    p=d.add_paragraph('MSSV nhóm trưởng: 2433220  |  DMZ: 10.20.1.0/24')
    p.alignment=WD_ALIGN_PARAGRAPH.CENTER
    d.add_paragraph('\n')
    p=d.add_paragraph(STATE);p.alignment=WD_ALIGN_PARAGRAPH.CENTER
    for r in p.runs:r.font.color.rgb=RGBColor(160,50,28);r.bold=True
    d.add_paragraph('\n')
    d.add_paragraph('Tài liệu được dựng từ mã nguồn tích hợp. Kết quả 2.1 và 2.2 cũ không được xem là bằng chứng bản ghép; cần chụp hình và lưu nhật ký thực tế sau khi chạy kiểm thử trên WSL2/Linux.')

    new_page(d,'Mục lục nội dung')
    numbered(d,['Chương 1. Giới thiệu và phân tích yêu cầu',
                'Chương 2. Thiết kế mạng, tường lửa, VPN và IDS/IPS',
                'Chương 3. Hiện thực Docker, cấu hình, tập luật và SIEM',
                'Chương 4. Phương pháp kiểm thử và bằng chứng',
                'Chương 5. Đánh giá, giới hạn và hướng phát triển',
                'Phụ lục. Hướng dẫn tái lập và nguồn tham khảo'])
    para(d,'Tình trạng kiểm thử hiện tại: 19/19 test tĩnh Python PASS. Kiểm thử hệ thống live: '+STATE+'.')

    new_page(d,'CHƯƠNG 1 – GIỚI THIỆU VÀ YÊU CẦU')
    d.add_heading('1.1. Vấn đề',2)
    para(d,'Một doanh nghiệp có dịch vụ công khai trong DMZ, tài nguyên riêng ở Internal và nhân viên truy cập từ xa qua External. Tường lửa truyền thống kiểm soát IP/cổng và trạng thái kết nối, nhưng những yêu cầu HTTP có nội dung SQLi/XSS vẫn có thể đi qua cổng 8080 đã được cho phép. Vì vậy cần ghép bộ lọc trạng thái với bộ cảm biến phân tích lớp ứng dụng và nhật ký tập trung.')
    para(d,'Bản gốc 2.1 mô phỏng Firewall + WireGuard trong Docker, bản gốc 2.2 triển khai Suricata/ELK trên VMware có địa chỉ 192.168.106.x. Đây là hai môi trường độc lập; kết quả thử nghiệm riêng của mỗi bản không chứng minh tính tương tác. Bản tích hợp đặt Suricata đúng trong network namespace của Firewall 2.1, còn Filebeat/Elasticsearch/Kibana xử lý log từ cùng điểm kiểm soát.')
    d.add_heading('1.2. Phạm vi và sản phẩm',2)
    bullets(d,['Mạng mô phỏng tách biệt External/DMZ/Internal, không cấu hình host gateway Internet.',
               'Tường lửa nftables có mặc định DROP, danh sách quyền rõ ràng và conntrack.',
               'WireGuard kết nối nhân viên Remote tới Office qua mạng VPN 10.20.4.0/24.',
               'Suricata NFQUEUE phát hiện/chặn payload HTTP ngay tại luồng chuyển tiếp.',
               'Bộ luật tự viết có tối thiểu một rule Hex MSSV nhóm trưởng 2433220.',
               'Filebeat → Elasticsearch → Kibana lưu và trực quan hóa cảnh báo.',
               'Bộ kiểm thử tĩnh và 24 case live dự kiến, có bằng chứng có thể kiểm tra lại.'])

    new_page(d,'1.3. Tiêu chí nghiệm thu')
    table(d,['Mã','Tiêu chí','Bằng chứng tối thiểu'],[
        ('A1','Sáu container lõi healthy','docker compose ps, không có container restart'),
        ('A2','3 bridge và 7 veth','ip link trong namespace Switch'),
        ('A3','4 đường kết nối NEW cho phép, các đường khác DROP','nft list table, counter + curl'),
        ('A4','WireGuard handshake và tuyến Remote → Office qua wg0','wg show, ip route get, curl Office'),
        ('A5','Suricata bind NFQUEUE 1, nhìn thấy gói tin qua Firewall','/proc/net/netfilter/nfnetlink_queue, counter inspect'),
        ('A6','SQLi/XSS/C2/Hex/traversal/command injection bị chặn trong IPS','alert.action=blocked và request fail'),
        ('A7','Port Scan, SYN Flood giới hạn phát cảnh báo','EVE có SID tương ứng và src_ip'),
        ('A8','HTTP sạch không bị chặn nhầm','curl thành công và không có blocked alert'),
        ('A9','SIEM nhận EVE và hiển thị trên Kibana','filebeat, index suricata-*, dashboard'),
    ])
    para(d,'Không được công bố “100% bảo vệ” chỉ từ vài chữ ký. Kết quả từng case được đo trong phạm vi dữ liệu tấn công và cấu hình mô phỏng.')

    new_page(d,'CHƯƠNG 2 – THIẾT KẾ KIẾN TRÚC')
    d.add_heading('2.1. Sơ đồ triển khai',2)
    png=SRC/'generated/topology.png'
    if png.exists():
        d.add_picture(str(png), width=Cm(15.8))
    para(d,'Sơ đồ được dựng từ cùng bảng địa chỉ do lab.py tạo. Các vùng vật lý được mô phỏng bằng Linux bridge trong network namespace của container Switch; chỉ Firewall có giao diện kết nối sang cả ba mạng.')
    d.add_heading('2.2. Nguyên tắc cô lập',2)
    bullets(d,['Các thiết bị core dùng network_mode:none, không dùng network host của Docker.',
               'topology.py xác minh nhãn Compose project, PID riêng và giao diện loopback-only trước khi nối veth.',
               'Switch chỉ chuyển frame trong mỗi bridge; không định tuyến giữa External, DMZ và Internal.',
               'Chuyển vùng đi qua Firewall, qua NFQUEUE để phân tích nội dung, rồi qua chain forward để quyết định cuối.'])

    new_page(d,'2.3. Quy hoạch địa chỉ IP')
    table(d,['Vùng','Subnet','Thiết bị','Gateway'],[
        ('DMZ',PLAN['subnets']['dmz'],PLAN['hosts']['web'],PLAN['gateways']['dmz']),
        ('Internal',PLAN['subnets']['internal'],PLAN['hosts']['office'],PLAN['gateways']['internal']),
        ('External',PLAN['subnets']['external'],f"Outside {PLAN['hosts']['outside']}; Remote {PLAN['hosts']['remote']}",PLAN['gateways']['external']),
        ('VPN',PLAN['subnets']['vpn'],f"Server {PLAN['vpn_server']}; Client {PLAN['vpn_client']}",'WireGuard wg0'),
    ])
    para(d,'MSSV 2433220 mod 200 = 20, nên DMZ bắt buộc là 10.20.1.0/24. Octet thứ ba tách vùng (DMZ=1, Internal=2, External=3, VPN=4). Các gateway phía mạng cáp ảo dùng .254; các host kiểm thử dùng .10 và .20 để dễ phân biệt. Mọi subnet /24 là private và không có tuyến Internet công cộng.')

    new_page(d,'2.4. Tường lửa stateful')
    para(d,'Mỗi gói vào Firewall được đối chiếu luật input hoặc forward. Chain input chỉ mở UDP 51820 từ External tới địa chỉ Firewall; chain forward mặc định DROP và kiểm tra chống giả mạo địa chỉ nguồn trước khi xét gói đã thuộc kết nối hợp lệ. Các gói trả lời ESTABLISHED,RELATED được cho phép theo conntrack.')
    table(d,['Nguồn','Đích','Port','NEW','Lý do'],[
        ('External','Web DMZ','8080','ACCEPT','Công bố dịch vụ Web'),
        ('Internal','Web DMZ','8080','ACCEPT','Nhân viên truy cập Web'),
        ('Internal','Outside','8080','ACCEPT','Kiểm thử kết nối ra External'),
        ('VPN Remote','Office Internal','8080','ACCEPT','Người dùng xác thực VPN'),
        ('Mọi luồng khác','Mọi vùng','9090 và các cổng khác','DROP','Nguyên tắc quyền tối thiểu'),
    ])
    code(d,'type filter hook forward priority 0; policy drop;\nct state invalid counter drop\nct state established,related counter accept\n# 4 whitelisted ct state new ... accept\ncounter name forward_drop drop')
    para(d,'Test bị timeout chỉ được coi là bằng chứng DROP khi Web vẫn đang lắng nghe và nft counter forward_drop tăng sau cùng lần thử. Một kết nối TCP có thể phát nhiều gói retransmit; số packet DROP không đồng nghĩa số phiên bị chặn.')

    new_page(d,'2.5. WireGuard và split tunnel')
    para(d,'Remote có IP External 10.20.3.20, kết nối WireGuard UDP 51820 tới Firewall 10.20.3.254 và có địa chỉ wg0 10.20.4.2; phía server wg0 10.20.4.1. Cặp khóa tạo khi khởi động và lưu trong Docker volumes, không ghi private key vào Git. AllowedIPs phía server chỉ chấp nhận client 10.20.4.2/32; phía Remote chọn mạng Internal và IP VPN server để đi qua wg0.')
    bullets(d,['Handshake chứng minh hai bên xác thực và xây dựng đường hầm, không tự chứng minh được truy cập Office.',
               'Remote → Office:8080 phải thành công qua route wg0 (T08).',
               'Remote → Office:9090 phải bị chặn dù handshake hợp lệ (T09).',
               'Remote → Web DMZ:8080 dùng External thường, không cần đi qua WireGuard (T10).'])
    para(d,'Với mô hình chỉ có một Office ở Internal, “phân quyền” được chứng minh theo cổng dịch vụ, không phải theo nhiều máy nội bộ khác nhau.')

    new_page(d,'2.6. Tích hợp Suricata vào nftables')
    para(d,'Khác bản 2.2 dùng iptables DOCKER-USER của Ubuntu VM để bắt lưu lượng Docker DNAT, bản tích hợp phải quan sát chính các gói đã đi qua ba mạng ảo của 2.1. Vì thế cần đưa queue vào namespace Firewall thay vì sửa Docker host.')
    code(d,'chain inspect {\n  type filter hook forward priority -100; policy accept;\n  meta nfproto ipv4 meta l4proto tcp counter name inspect_packets queue num 1\n}\nchain forward {\n  type filter hook forward priority 0; policy drop;\n  # Chống giả mạo + conntrack + 4 luật NEW ...\n}')
    para(d,'Bộ lọc sớm tại priority -100 gửi toàn bộ TCP forward vào queue để Suricata phát hiện cả những SYN tới cổng không được Firewall cho phép. Nếu Suricata cho qua, gói còn phải đi vào chain forward priority 0 để xét luật IP/cổng; gói bị Suricata DROP sẽ không đi tiếp. Queue không dùng tùy chọn bypass nên thiếu listener sẽ không ngầm bỏ qua IPS.')
    para(d,'Đây là phương án thiết kế. Phải xác nhận trên WSL kernel rằng queue được đăng ký và gói sạch vẫn đi qua hai hook. Nếu kernel không có nfnetlink_queue, bản này chưa nghiệm thu được; khi đó cần VM Linux đầy đủ.')

    new_page(d,'CHƯƠNG 3 – HIỆN THỰC CÁC THÀNH PHẦN')
    d.add_heading('3.1. Điều phối Docker và namespace',2)
    para(d,'lab.py sinh plan.json, compose.json, firewall.nft, suricata.yaml và local.rules từ config.json. Dockerfile dùng Ubuntu 24.04 có gói Suricata 7.0.3, nftables, WireGuard, Nmap/hping3. topology.py đưa từng đầu veth vào đúng network namespace của Switch và endpoint. Giữ nguyên ý tưởng 6 container chính của 2.1.')
    table(d,['File','Vai trò'],[
        ('lab.py','Dựng cấu hình, start/stop/reset, test 24 case'),
        ('topology.py','3 bridge, 7 veth và kiểm tra health'),
        ('entry.py','IP, route, server Web, WG, Suricata NFQUEUE'),
        ('ids/local.rules.tpl','10 rule; HEX sinh từ MSSV'),
        ('ids/suricata.yaml.tpl','HOME_NET, HTTP, EVE, NFQ'),
        ('siem/filebeat.yml','Đọc EVE read-only'),
        ('siem/setup_dashboard.py','Tạo Kibana data view + 2 visualization'),
        ('test_static.py','19 bài test tĩnh bảo đảm bất biến'),
    ])

    new_page(d,'3.2. Vòng đời của Firewall và Suricata')
    numbered(d,['Dựng container bằng Compose nhưng chưa nối mạng (network_mode:none).',
                'topology.attach tạo bridge, di chuyển 7 cặp veth vào namespace và gán IP.',
                'entry.py chờ /tmp/wired, nạp bảng nftables và tạo giao diện WireGuard wg0.',
                'Kiểm tra cú pháp Suricata bằng suricata -T, sau đó khởi chạy tiến trình NFQUEUE -q 1.',
                'Đọc /proc/net/netfilter/nfnetlink_queue, chỉ ghi /tmp/ready khi queue số 1 đã có listener.',
                'Theo dõi tiến trình Suricata, lỗi khiến Firewall mất health và fail closed.',
                'lab.py test tạo truy cập TCP, log Suricata và lưu evidence/integrated_live.json.'])
    para(d,'Bản 2.2 cũ có lệnh iptables -F DOCKER-USER và bật systemd suricata trên host; tuyệt đối không đưa lại các thao tác đó vào luồng khởi động của mạng mô phỏng mới.')

    new_page(d,'3.3. Bộ 10 luật Suricata tự viết')
    rules=[('1000001','ALERT','Port scan SYN','>=20 SYN/5s theo src'),
           ('1000002','ALERT','SYN burst','>=50 SYN/2s theo dst'),
           ('1000003','DROP/ALERT','SQL Injection','URI, OR 1=1 / UNION SELECT / dấu nháy'),
           ('1000004','DROP/ALERT','Reflected XSS','script, onerror, onload, alert('),
           ('1000005','DROP/ALERT','Malware C2','User-Agent EvilBot-C2'),
           ('1000006','DROP/ALERT','Hex MSSV','32 34 33 33 32 32 30'),
           ('1000007','DROP/ALERT','Traversal','../, mã hóa %2e%2e%2f'),
           ('1000008','DROP/ALERT','Command injection','URI có ;cat, &&id, ...'),
           ('1000009','ALERT','Admin path probe','/admin, /wp-admin, /phpmyadmin'),
           ('1000010','ALERT','Tooling UA','sqlmap User-Agent')]
    table(d,['SID','Chế độ','Mẫu','Điều kiện'],rules)
    para(d,'Các rule nhận dạng chữ ký đại diện chứ không phải chứng minh khả năng chặn tất cả biến thể. Hai luật đầu chỉ cảnh báo để tránh làm hỏng những kết nối TCP sạch. Các SID 1000003–1000008 chuyển từ drop sang alert khi chạy chế độ IDS; 1000009–1000010 luôn alert.')

    new_page(d,'3.4. Bảo mật payload MSSV và chính sách nguồn')
    para(d,'MSSV nhóm trưởng: 2433220. Mỗi ký tự ASCII được biểu diễn bằng một byte Hex, nên chuỗi tương ứng là 32 34 33 33 32 32 30. lab.py tính chuỗi này từ config.json và thay vào local.rules lúc generate, không gắn cứng MSSV của đề bài ví dụ. Suricata quét payload trên luồng TCP nội bộ; khi chế độ IPS và payload chứa chuỗi đó, gói bị loại bỏ và log EVE ghi action blocked.')
    para(d,'Nguồn HTTP cần phân biệt với nguồn quét: HOME_NET bao gồm DMZ, Internal và địa chỉ mạng VPN. Các nguồn ngoài HOME_NET được coi là EXTERNAL_NET cho luật Port Scan/DoS, trong khi các rule payload có thể áp dụng cho cả Remote qua VPN. Không sử dụng cấu hình HOME_NET 192.168.106.134/32 của môi trường VMware cũ vì sẽ không bao phủ IP mới.')
    code(d,'MSSV      = 2433220\nASCII Hex = 32 34 33 33 32 32 30\nSuricata  = content:"|32 34 33 33 32 32 30|";')

    new_page(d,'3.5. Giám sát tập trung SIEM')
    para(d,'Sau khi Suricata xử lý luồng gói, eve.json được ghi vào Docker named volume suricata_logs. Filebeat mount volume này ở chế độ chỉ đọc, parse NDJSON và đẩy sự kiện tới Elasticsearch 7.17.18 trên mạng monitoring. Kibana truy cập Elasticsearch để hiển thị số cảnh báo theo signature và hành động allowed/blocked. Elasticsearch không publish cổng 9200 ra host.')
    table(d,['Thành phần','Vai trò','Biện pháp cô lập'],[
        ('Suricata EVE','Tạo alert JSON','Volume shared, không publish'),
        ('Filebeat','Đọc eve.json và gửi log','Volume mount :ro'),
        ('Elasticsearch','Lưu suricata-YYYY.MM.DD','Chỉ trong mạng monitoring'),
        ('Kibana','Hiển thị dashboard','Chỉ bind 127.0.0.1:5601'),
    ])
    para(d,'Vì tiêu tốn RAM, ba container SIEM thuộc profile siem của cùng Compose và chỉ được bật khi thêm --siem. Đây là một hệ thống với log chung, không phải lab IDS/IPS khác dùng IP 192.168.106.x.')

    new_page(d,'CHƯƠNG 4 – PHƯƠNG PHÁP KIỂM THỬ')
    d.add_heading('4.1. Kiểm thử hồi quy của 2.1',2)
    old=[('T01','Outside → Web 8080','ALLOW'),('T02','Outside → Office 8080','DROP'),
         ('T03','Outside → Web 9090','DROP'),('T04','Office → Web 8080','ALLOW'),
         ('T05','Office → Outside 8080','ALLOW'),('T06','Web → Office 8080','DROP'),
         ('T07','Web → Outside 8080','DROP'),('T08','Remote VPN → Office 8080','ALLOW'),
         ('T09','Remote VPN → Office 9090','DROP'),('T10','Remote External → Web 8080','ALLOW'),
         ('T11','Office → Web 9090','DROP'),('T12','WireGuard latest handshake','RECENT')]
    table(d,['ID','Luồng thử','Kỳ vọng'],old)
    para(d,'Trong các case DROP, listener đích trên 9090 vẫn được khởi động và xác minh bằng localhost trước test. Phía gửi sẽ timeout, đồng thời bộ đếm forward_drop phải tăng. T08/T12 cùng phải đạt để xác nhận VPN vừa bắt tay vừa cho phép truy cập Office.')

    new_page(d,'4.2. Kiểm thử IDS/IPS trên cùng luồng')
    new=[('S00','HTTP sạch','ALLOW, không blocked'),
         ('S01','SQL Injection OR 1=1','DROP nếu IPS / ALERT nếu IDS'),
         ('S02','Reflected XSS','DROP nếu IPS / ALERT nếu IDS'),
         ('S03','User-Agent C2','DROP nếu IPS / ALERT nếu IDS'),
         ('S04','POST chứa MSSV','DROP nếu IPS / ALERT nếu IDS'),
         ('S05','Directory traversal','DROP nếu IPS / ALERT nếu IDS'),
         ('S06','Pattern command injection','DROP nếu IPS / ALERT nếu IDS'),
         ('S07','Truy cập /admin/login','ALERT, HTTP vẫn hợp lệ'),
         ('S08','User-Agent sqlmap','ALERT, HTTP vẫn hợp lệ'),
         ('S09','Bộ đếm NFQUEUE tăng','INCREASE'),
         ('S10','Nmap 30 cổng SYN','ALERT SID 1000001'),
         ('S11','70 SYN giới hạn tốc độ','ALERT SID 1000002')]
    table(d,['ID','Kịch bản','Kỳ vọng'],new)
    para(d,'Tập thử nhằm kiểm tra cả hai chiều: lưu lượng sạch phải đi qua, payload có chữ ký bị chặn ở IPS, hành động alert vẫn trả HTTP bình thường. Nmap/hping3 chỉ dùng IP Web trong mạng lab, không phát gói ra Internet và không thử gây tải lớn.')

    new_page(d,'4.3. Cách đo độc lập và tránh kết luận sai')
    numbered(d,['Chạy 19 unit test không cần Docker để kiểm tra template, topology và quyền.',
                'Khởi động Docker Engine, chạy lab.py start --mode ips và xác nhận 6 container healthy.',
                'Chạy curl từng luồng, ghi cả stdout, mã thoát, nft forward_drop trước/sau.',
                'Đối chiếu SID và alert.action trong EVE sau từng payload; không coi timeout đơn lẻ là bằng chứng.',
                'Đối chiếu WireGuard handshake mới, tuyến ip route get tới Office qua wg0.',
                'Bật SIEM, chờ Filebeat và chứng minh sự kiện xuất hiện trong Elasticsearch/Kibana.',
                'Lưu screenshots thật, log và kiểm tra summary.json/ integrated_live.json.'])
    para(d,'Biến số khiến kết quả lệch gồm kernel WSL không có NFQUEUE, Suricata không parse HTTP trên cổng 8080, thiếu capability NET_ADMIN/NET_RAW, Docker Engine chưa khởi động, hoặc ELK thiếu RAM. Những lỗi này phải được xử lý trước khi công bố nghiệm thu.')

    new_page(d,'4.4. Kết quả đã thu thập được')
    table(d,['Loại','Kết quả','Mức độ bằng chứng'],[
         ('Unit test Python offline','19/19 PASS','Đã chạy trên mã nguồn tích hợp'),
         ('Docker build + Suricata -T','CHƯA XÁC NHẬN','Cần Docker Engine thật'),
         ('12 ca Firewall/VPN live', ('PASS' if LIVE_OK else 'CHƯA XÁC NHẬN'), 'Cần log tích hợp'),
         ('12 ca IDS/IPS live', ('PASS' if LIVE_OK else 'CHƯA XÁC NHẬN'), 'Cần alert.action và counter'),
         ('Filebeat/Elasticsearch/Kibana','CHƯA XÁC NHẬN','Cần Dashboard với dữ liệu thật'),
    ])
    if LIVE:
        d.add_heading('Dữ liệu live hiện có',2)
        table(d,['Trường','Giá trị'],[
            ('MSSV', LIVE.get('mssv')),('Chế độ',LIVE.get('mode')),
            ('Số test', LIVE.get('total')),('PASS',LIVE.get('pass_count'))])
    else:
        para(d,'Không tồn tại srcs/evidence/integrated_live.json tại thời điểm tạo báo cáo. Không chuyển số liệu PASS từ lab 2.1/2.2 riêng sang báo cáo hợp nhất.')

    new_page(d,'4.5. Kịch bản demo thực tế')
    code(d,'cd ~/BTL2_UNIFIED/srcs\nsudo python3 lab.py preflight\npython3 -m unittest -v test_static\nsudo env COMPOSE_BAKE=false python3 lab.py start --mode ips\nsudo python3 lab.py status\nsudo python3 lab.py test --suite all\nsudo docker compose -f generated/compose.json exec -T firewall nft list table inet lab\nsudo docker compose -f generated/compose.json exec -T remote wg show wg0\nsudo docker compose -f generated/compose.json exec -T firewall tail -n 30 /var/log/suricata/eve.json')
    para(d,'Nếu máy đủ RAM và có Internet tải image ELK lần đầu, chạy start --mode ips --siem, sau đó siem/setup_dashboard.py và mở Kibana trên localhost:5601. Cuối buổi chạy lab.py stop, không reset khi cần giữ log.')
    para(d,'Trong demo giải thích thứ tự: 1) phân vùng và tường lửa; 2) VPN Remote; 3) Suricata nhìn gói đi qua Firewall; 4) thử HTTP sạch; 5) thử payload và đối chiếu blocked log; 6) mở dashboard. Tất cả phải trên cùng IP 10.20.x.x và cùng Compose btl2unified.')

    new_page(d,'CHƯƠNG 5 – ĐÁNH GIÁ VÀ GIỚI HẠN')
    d.add_heading('5.1. Giá trị đạt được về mặt thiết kế',2)
    bullets(d,['Giữ nguyên quy hoạch IP theo MSSV và ma trận quyền của 2.1.',
               'Không can thiệp DOCKER-USER hay Firewall trên máy WSL host.',
               'Dùng hook NFQUEUE trước stateful Firewall để không bỏ lọt SYN/HTTP cần giám sát.',
               'Tách log qua volume read-only, không cấp quyền truy cập mạng Internal cho SIEM.',
               'Bổ sung test âm/dương cho SQLi, XSS, C2, Hex, traversal, tooling, quét và SYN burst.'])
    d.add_heading('5.2. Những điểm chưa đạt',2)
    bullets(d,['Chưa có bằng chứng kiểm thử live trên kernel WSL thực tế, dù 19 unit test PASS.',
               'Các chữ ký không giải quyết kỹ thuật né tránh, request body đa dạng, HTTPS/TLS, hoặc DDoS tải lớn.',
               'Web là HTTP test endpoint, chưa tích hợp lại image DVWA cũ.',
               'SIEM bản 7.17 tắt X-Pack vì chỉ đặt trên mạng nội bộ trong Docker; không phù hợp production.',
               'Tính sẵn sàng của NFQUEUE và khả năng khởi động Suricata còn phụ thuộc kernel, Docker và năng lực máy host.'])

    new_page(d,'5.3. Hướng nâng cấp và kế hoạch nghiệm thu')
    numbered(d,['Trên Ubuntu thật, xây dựng image và chạy lệnh suricata -T để chốt cú pháp rule và YAML.',
                'Xác nhận nfnetlink_queue, sớm khắc phục nếu WSL2 thiếu tính năng; ưu tiên Linux VM thay vì tắt IPS.',
                'Giữ toàn bộ 12 test 2.1, chạy lần lượt 12 test mới và kiểm tra kết quả EVE.',
                'Tạo bảng test gắn SID, ảnh chụp từng ca, lỗi xuất hiện và cách sửa đã kiểm chứng.',
                'Dùng test hợp lệ sát mẫu tấn công để kiểm tra false positive, đặc biệt SQLi/XSS pattern.',
                'Bổ sung DVWA thực sự vào DMZ như dịch vụ huấn luyện tùy chọn trong network namespace riêng.',
                'Hoàn thiện dashboard/Kibana mapping, bật lưu trữ SIEM và gom lại báo cáo 20–30 trang.',
                'Chỉ chốt nội dung “hoàn thành BTL2” sau khi toàn bộ acceptance A1–A9 có bằng chứng.'])

    new_page(d,'PHỤ LỤC – TÀI LIỆU VÀ THÔNG TIN')
    bullets(d,['Đề bài BAI_TAP_LON-HK261.doc của học phần.',
               'Repository 2.1: https://github.com/Tom-spec1/ANM-MM-BTL2.1',
               'Repository 2.2: https://github.com/thuongng22/ANM-MM-BTL2.2',
               'Suricata v7: https://docs.suricata.io/en/suricata-7.0.3/setting-up-ipsinline-for-linux.html',
               'Ubuntu Suricata 7.0.3: https://packages.ubuntu.com/noble/suricata',
               'nftables: https://wiki.nftables.org/wiki-nftables/index.php/Queueing_to_userspace',
               'Elastic Stack 7.17: https://www.elastic.co/guide/en/elastic-stack/7.17/index.html',
               'Docker Compose/Network namespaces: https://docs.docker.com/'])
    para(d,'Phiên bản báo cáo được tạo từ mã nguồn, thời điểm chạy được chứng minh bằng log riêng. Người nộp cần bổ sung thông tin nhóm, hình ảnh nghiệm thu và đối chiếu yêu cầu giáo viên trước khi xuất bản cuối.')

    path=ROOT/'Bao_cao_BTL2_Tich_hop_DRAFT.docx'
    d.save(path)
    print('Created',path, 'Live verified?',LIVE_OK)
    return path


def usage_doc():
    doc=Document();configure(doc)
    doc.add_heading('HƯỚNG DẪN SỬ DỤNG – BTL2 TÍCH HỢP',0)
    doc.add_paragraph(STATE)
    lines=(ROOT/'README.md').read_text(encoding='utf-8').splitlines()
    for line in lines:
        if not line.strip():continue
        if line.startswith('### '): doc.add_heading(line[4:],3)
        elif line.startswith('## '):doc.add_heading(line[3:],2)
        elif line.startswith('# '):doc.add_heading(line[2:],1)
        else:doc.add_paragraph(line)
    p=ROOT/'README.docx';doc.save(p);print('Created',p)
    return p


if __name__=='__main__':
    report()
    usage_doc()
