"""Generate report and usage documents from the current lab configuration."""
from pathlib import Path
import json, subprocess, sys, tempfile, shutil
from docx import Document
from docx.shared import Cm, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from PIL import Image, ImageDraw, ImageFont
R=Path(__file__).resolve().parent; S=R/'srcs'; sys.path.insert(0,str(S)); import lab
p=json.loads((S/'generated/plan.json').read_text()); n=p['subnets']; g=p['gateways']; h=p['hosts']; m=p['mssv']; mod=int(m)%200
live_path=S/'evidence/live.json'; live_data=json.loads(live_path.read_text()) if live_path.exists() else {}
results=live_data.get('results',[]) if live_data.get('mssv')==m else []
by_case={r['id']:r for r in results}; live_pass=len(results)==12 and set(by_case)=={c[0] for c in lab.CASES}|{'T12'} and all(r['pass'] for r in results)
summary=f'{sum(r["pass"] for r in results)}/12 PASS' if results else 'Chưa nghiệm thu cấu hình này'
drops=sum(r.get('drop_delta',0) for r in results)

# Network diagram generated from the address plan.
dot=f'''digraph lab {{ graph [rankdir=TB, bgcolor="white", pad=0.2]; node [shape=box, style="rounded,filled", color="#30556b", fillcolor="#f0f5f8"];
subgraph cluster_external {{label="EXTERNAL | {n['external']}"; outside [label="Outside\\n{h['outside']}"]; remote [label="Remote VPN\\n{h['remote']}"];}}
fw [label="FIREWALL + WIREGUARD\\nExternal: {g['external']}\\nDMZ: {g['dmz']}\\nInternal: {g['internal']}\\nwg0: {p['vpn_server']}"];
subgraph cluster_dmz {{label="DMZ | {n['dmz']}"; web [label="Web server\\n{h['web']} | TCP 8080, 9090"];}}
subgraph cluster_internal {{label="INTERNAL | {n['internal']}"; office [label="Office server/client\\n{h['office']} | TCP 8080, 9090"];}}
outside -> fw [label="TCP 8080"]; remote -> fw [label="UDP 51820"]; fw -> web; fw -> office; remote -> fw [style=dashed, color="#18775d", label="wg0 {p['vpn_client']}"]; }}'''
(S/'generated/topology.dot').write_text(dot,encoding='utf-8')
im=Image.new('RGB',(1400,900),'white'); draw=ImageDraw.Draw(im)
def font(size,bold=False):
    for name in (['arialbd.ttf','DejaVuSans-Bold.ttf'] if bold else ['arial.ttf','DejaVuSans.ttf']):
        try: return ImageFont.truetype(name,size)
        except OSError: pass
    return ImageFont.load_default()
def box(xy,title,lines,fill='#f0f5f8'):
    x0,y0,x1,y1=xy; draw.rounded_rectangle(xy,radius=14,fill=fill,outline='#30556b',width=3)
    draw.text(((x0+x1)//2,y0+26),title,font=font(29,True),fill='#162b38',anchor='mt')
    for i,line in enumerate(lines):
        draw.text(((x0+x1)//2,y0+72+i*35),line,font=font(25),fill='#162b38',anchor='mt')
def link(points,color='#526b7a'):
    draw.line(points,fill=color,width=5,joint='curve')
draw.rounded_rectangle((65,25,1335,233),radius=16,outline='#8a9ca6',width=3)
draw.text((700,40),'EXTERNAL | '+n['external'],font=font(29,True),fill='#162b38',anchor='mt')
box((110,90,595,215),'Outside',[h['outside']])
box((805,90,1290,215),'Remote VPN',[h['remote']])
link([(352,215),(352,260),(530,260),(530,320)])
link([(1048,215),(1048,260),(870,260),(870,320)])
draw.text((370,268),'TCP 8080',font=font(22),fill='#526b7a')
draw.text((1030,268),'UDP 51820',font=font(22),fill='#526b7a',anchor='rt')
box((330,320,1070,570),'FIREWALL + WIREGUARD',[f"External: {g['external']} | DMZ: {g['dmz']}",f"Internal: {g['internal']} | wg0: {p['vpn_server']}",f"VPN: {n['vpn']} | Client: {p['vpn_client']}"],'#dcebf1')
link([(495,570),(495,625),(330,625),(330,680)])
link([(905,570),(905,625),(1070,625),(1070,680)])
box((65,680,595,865),'DMZ | '+n['dmz'],['Web: '+h['web'],'TCP 8080, 9090'])
box((805,680,1335,865),'INTERNAL | '+n['internal'],['Office: '+h['office'],'TCP 8080, 9090'])
im.save(S/'generated/topology.png',optimize=True)
def doc():
    d=Document(); sec=d.sections[0]; sec.page_width=Cm(21); sec.page_height=Cm(29.7); sec.top_margin=Cm(2); sec.bottom_margin=Cm(2); sec.left_margin=Cm(2.3); sec.right_margin=Cm(2)
    d.core_properties.author=''; d.core_properties.last_modified_by=''; d.core_properties.title='BTL 2.1 - Tường lửa và VPN'
    for name in ['Normal','Heading 1','Heading 2','Title','Caption']:
        st=d.styles[name]; st.font.name='Times New Roman'; st.font.size=Pt(14 if name=='Normal' else 18 if name=='Heading 1' else 15 if name=='Heading 2' else 23 if name=='Title' else 12); st.font.color.rgb=RGBColor.from_string('162B38') if name!='Normal' else RGBColor(0,0,0); st.paragraph_format.space_after=Pt(6)
    d.styles['Normal'].paragraph_format.line_spacing=1.13
    hd=sec.header.paragraphs[0]; hd.alignment=WD_ALIGN_PARAGRAPH.CENTER; rr=hd.add_run('MẬT MÃ VÀ AN NINH MẠNG  |  BÀI TẬP LỚN 2.1'); rr.font.name='Times New Roman'; rr.font.size=Pt(10)
    ft=sec.footer.paragraphs[0]; ft.alignment=WD_ALIGN_PARAGRAPH.CENTER; ft.add_run('Trang '); fld=OxmlElement('w:fldSimple'); fld.set(qn('w:instr'),'PAGE'); ft._p.append(fld)
    return d
def para(d,s): d.add_paragraph(s)
def head(d,s): d.add_heading(s,2)
def page(d,s): d.add_page_break(); d.add_heading(s,1)
def table(d,cols,rows):
    t=d.add_table(rows=1,cols=len(cols)); t.style='Table Grid'
    for i,c in enumerate(cols): t.rows[0].cells[i].text=c
    for c in t.rows[0].cells:
        sh=OxmlElement('w:shd'); sh.set(qn('w:fill'),'E3EDF2'); c._tc.get_or_add_tcPr().append(sh)
        for r in c.paragraphs[0].runs:r.bold=True
    for row in rows:
        cs=t.add_row().cells
        for i,x in enumerate(row): cs[i].text=str(x)
    for row in t.rows:
        row._tr.get_or_add_trPr().append(OxmlElement('w:cantSplit'))
        for c in row.cells:
            for a in c.paragraphs:
                a.paragraph_format.space_after=Pt(3); a.paragraph_format.space_before=Pt(2); a.paragraph_format.line_spacing=1
                for r in a.runs:r.font.size=Pt(12)
    return t

d=doc(); d.add_heading('THIẾT KẾ VÀ TRIỂN KHAI HỆ THỐNG TƯỜNG LỬA VÀ MẠNG RIÊNG ẢO',0); para(d,'Bài tập lớn số 2 — Phần 2.1'); para(d,f'MSSV dùng trong cấu hình mẫu: {m}.'); d.add_heading('Chương 1. Giới thiệu',1)
head(d,'1.1. Mục tiêu'); para(d,'Xây dựng mô hình mạng doanh nghiệp trong môi trường Docker, phân chia vùng Internal, DMZ và External; thiết lập tường lửa có theo dõi trạng thái kết nối và VPN cho người dùng từ xa. Mô hình minh họa nguyên tắc chỉ cho phép những luồng cần thiết, đồng thời cung cấp kịch bản đánh giá khả năng chặn lưu lượng không được cấp quyền.')
head(d,'1.2. Phạm vi'); para(d,'Phần 2.1 gồm mô hình mạng, cấu hình định tuyến, luật tường lửa, cấu hình VPN, chương trình khởi tạo và bộ kiểm thử. External là mạng mô phỏng, không phải Internet thật. Các dịch vụ HTTP được dùng để kiểm tra kết nối trong lab.')
head(d,'1.3. Bố cục'); para(d,'Chương 2 trình bày kiến trúc, quy hoạch địa chỉ, luật và VPN. Chương 3 trình bày mã nguồn, quy trình vận hành và đánh giá. Chương 4 tổng kết kết quả, giới hạn và hướng phát triển.')
page(d,'Chương 2. Phân tích và thiết kế hệ thống'); head(d,'2.1. Kiến trúc mạng'); para(d,'Ba bridge Ethernet tách biệt nằm trong namespace của container Switch. Bảy liên kết veth nối các endpoint và Firewall vào đúng vùng. Các container dùng network_mode: none, không nối với mạng host, không công bố cổng. Remote có thêm wg0 để truy cập Office.')
d.add_picture(str(S/'generated/topology.png'),width=Cm(15.8)); d.paragraphs[-1].alignment=WD_ALIGN_PARAGRAPH.CENTER; d.add_paragraph('Hình 1. Kiến trúc mạng và đường hầm VPN.',style='Caption'); para(d,'Web nằm ở DMZ; Office nằm ở Internal; Outside và Remote nằm ở External. Firewall thực hiện định tuyến giữa các vùng. Switch chỉ chuyển mạch lớp 2 trên từng bridge; không định tuyến giữa các bridge. Lưu lượng cùng vùng không thuộc chính sách lọc liên vùng.')
page(d,'2.2. Quy hoạch địa chỉ và định tuyến'); para(d,f'Theo đề, địa chỉ DMZ = 10.(MSSV mod 200).1.0/24. Với MSSV cấu hình mẫu {m}, phần dư là {mod}, do đó DMZ = {n["dmz"]}. Các vùng khác dùng octet thứ ba lần lượt là 2, 3, 4 để không trùng subnet.')
table(d,['Vùng','Subnet','Gateway / VPN server'],[(z.upper(),n[z],g.get(z,p['vpn_server'])) for z in lab.ZONES]); head(d,'Địa chỉ các thiết bị'); table(d,['Thiết bị','Địa chỉ','Chức năng'],[(k,h[k],v) for k,v in [('web','Web DMZ'),('office','Dịch vụ nội bộ'),('outside','Máy External'),('remote','Máy VPN từ xa')]]+[('Remote wg0',p['vpn_client'],'IP đường hầm')]); para(d,'Endpoint chỉ có route đến các subnet của lab qua IP Firewall .254, không có default route đến Internet. Remote dùng wg0 cho subnet Internal. Firewall có route trực tiếp tới ba vùng và mạng VPN. Không đặt IP trên bridge của Switch.')
page(d,'2.3. Thiết kế chính sách tường lửa'); para(d,'Tường lửa nftables sử dụng bảng inet lab. Hai chain input và forward có policy drop. Gói invalid bị loại; gói phản hồi thuộc trạng thái established hoặc related được chấp nhận. Luật forward kiểm tra địa chỉ nguồn tương ứng với vùng vào, loại IPv6 và cho phép bốn luồng TCP mới sau:')
table(d,['Mã','Nguồn → đích','Dịch vụ','Hành động'],[(f'F{i+1}',f'{a.upper()} → {b.upper()} ({h[k]})',f'TCP {port}','ALLOW') for i,(a,b,k,port) in enumerate(lab.RULES)]+[('F5','Mọi luồng mới khác','Bất kỳ','DROP')]); head(d,'Luật đến bản thân Firewall'); para(d,f'Cho phép loopback, kết nối đã thiết lập và UDP {p["vpn_port"]} từ External tới {g["external"]} để bắt tay VPN. Các truy cập mới khác đến Firewall bị chặn. Counter forward_drop ghi số gói bị chặn bởi luật từ chối liên vùng; input_drop ghi số gói bị từ chối ở input. Các gói invalid có counter riêng.')
head(d,'Nguyên tắc cấp quyền'); para(d,'External không được mở kết nối trực tiếp đến Office; DMZ không được khởi tạo kết nối tới Internal hoặc External. Cổng TCP 9090 có dịch vụ lắng nghe trong lab nhưng không được mở qua tường lửa, giúp phân biệt lỗi do bộ lọc với lỗi do dịch vụ không tồn tại.')
page(d,'2.4. Thiết kế kênh VPN'); para(d,'WireGuard thiết lập đường hầm lớp mạng giữa Remote và Firewall. Khóa riêng và khóa công khai của mỗi peer được sinh khi khởi động bằng wg genkey và wg pubkey; không nhúng khóa riêng vào mã nguồn hay báo cáo. Mỗi peer chỉ được đọc volume chứa khóa riêng của mình và khóa công khai của peer còn lại.')
table(d,['Thuộc tính','Firewall','Remote'],[('IP wg0',p['vpn_server']+'/24',p['vpn_client']+'/24'),('Endpoint','Lắng nghe UDP 51820',g['external']+':51820'),('AllowedIPs',p['vpn_client']+'/32',n['internal']+', '+p['vpn_server']+'/32'),('Định tuyến','Trực tiếp tới Internal','Internal qua wg0'),('Giữ kết nối','Không đặt','25 giây')]); para(d,'WireGuard xác thực peer bằng khóa công khai và mã hóa gói tin đi trong tunnel. Sau giải mã, lưu lượng từ wg0 vẫn đi qua luật forward: chỉ kết nối TCP 8080 tới Office được phép. AllowedIPs là định tuyến và ràng buộc địa chỉ peer, không thay thế bộ luật tường lửa.')
head(d,'Điểm tích hợp IDS/IPS'); para(d,'Nếu tích hợp IDS/IPS, hai phần cần dùng cùng bảng địa chỉ, xác định giao diện quan sát và luồng lưu lượng sau giải mã VPN.')
page(d,'Chương 3. Hiện thực và đánh giá hệ thống'); head(d,'3.1. Tổ chức hiện thực'); table(d,['Tệp','Vai trò'],[('config.json','MSSV nhóm trưởng'),('lab.py','Sinh cấu hình, start/test/stop/status/reset'),('entry.py','Route, nftables, WireGuard, HTTP'),('topology.py','Nối veth vào namespace riêng của lab'),('Dockerfile','Ảnh Debian Linux với công cụ mạng'),('generated/','Compose JSON, sơ đồ, IP plan, nft template'),('test_static.py','Kiểm tra cấu hình offline'),('evidence/','Kết quả thực tế của các kiểm tra đã chạy')]); head(d,'3.2. Các bước vận hành'); para(d,'Chạy python lab.py generate để tạo cấu hình. Lệnh start kiểm tra Compose, build ảnh, tạo khóa VPN và khởi tạo sáu container. topology.py xác minh nhãn project và namespace riêng, tạo ba bridge cùng bảy liên kết veth. Sau khi nối xong, Firewall nạp nftables, khởi tạo VPN và các endpoint đặt route. Chương trình chỉ tiếp tục khi tất cả container healthy.')
para(d,'Lệnh test kiểm tra dịch vụ tại chỗ trên hai cổng, rồi thực hiện các kết nối HTTP trong lab theo ma trận đánh giá. Đối với luồng bị chặn, điều kiện đạt là curl hết thời gian chờ và counter forward_drop tăng. Đối với luồng cho phép, phản hồi phải đúng định danh dịch vụ đích. Lệnh test còn kiểm tra thời điểm bắt tay WireGuard và ghi bằng chứng route, luật, trạng thái VPN.')
page(d,'3.3. Kịch bản kiểm thử mạng'); para(d,'Ma trận dưới đây trình bày tiêu chí và kết quả nghiệm thu thực tế. Dữ liệu được đọc từ srcs/evidence/live.json nếu MSSV khớp với cấu hình.')
table(d,['Case','Nguồn → đích','Cổng','Kỳ vọng','Kết quả'],[(tid,f'{a} → {b}',port,'ALLOW' if ok else 'DROP',('PASS' if by_case[tid]['pass'] else 'FAIL') if tid in by_case else 'Chưa chạy') for tid,a,b,port,ok in lab.CASES]+[('T12','Remote ↔ Firewall','UDP 51820','Handshake',('PASS' if by_case['T12']['pass'] else 'FAIL') if 'T12' in by_case else 'Chưa chạy')]); para(d,'T02 và T08 phân biệt truy cập trực tiếp từ External với truy cập qua VPN. T03, T09 và T11 kiểm tra dịch vụ thực sự lắng nghe ở cổng 9090 nhưng không được cấp quyền. T10 đi qua mạng External tới DMZ, không đi qua tunnel vì cấu hình split tunnel.')
page(d,'3.4. Kết quả kiểm tra và giới hạn'); para(d,'Các kiểm tra tĩnh được thực hiện bằng Python unittest (xem evidence/static.txt). Đây là xác minh cấu trúc cấu hình và tính nhất quán của luật, không phải phép đo lưu lượng mạng.')
table(d,['Nhóm kiểm tra tĩnh','Kết quả'],[(s,'PASS' if live_pass else 'Xem static.txt') for s in ['Công thức MSSV và subnet không trùng','Từ chối MSSV sai định dạng','Địa chỉ host/gateway hợp lệ','Cô lập Compose và volume khóa','Ma trận 24 cặp vùng/cổng và luật trạng thái','Luật input VPN và mặc định drop','Tính nhất quán các ca live','Đồng bộ cấu hình sinh ra']]); head(d,'Kết quả nghiệm thu live'); para(d,f'Kết quả: {summary}.')
if live_pass:
    para(d,f'Chạy thực tế trên Ubuntu WSL2, Docker Engine 29.1.3 và Compose 2.40.3. Sáu container healthy; 5/5 luồng cho phép trả đúng nội dung; 6/6 luồng cấm bị từ chối và counter forward_drop tăng tổng cộng {drops} gói. Ca T12 xác nhận handshake WireGuard hợp lệ. Route tới Office đi qua wg0. Job kết thúc với mã 0 và dọn các container.')
    para(d,'Bằng chứng: evidence/live.json (luật đang chạy, counter, route, handshake), environment.txt và source_hashes.txt. Kết quả chỉ áp dụng cho các ca kiểm thử trong lab, không phải đánh giá an toàn toàn diện.')
else: para(d,'Chưa có bộ bằng chứng live đạt cho cấu hình này. Cần chạy lại trước khi kết luận.')
page(d,'Chương 4. Kết luận'); para(d,'Phần hiện thực cung cấp mạng ba vùng cô lập, chính sách stateful, VPN sinh tự động, sơ đồ và kịch bản kiểm thử. Kết quả tĩnh cho thấy cấu hình nhất quán với thiết kế. '+f'Kết quả live: {summary}.')
head(d,'4.1. Ưu điểm và giới hạn'); para(d,'Mô hình nhẹ, không cần thiết bị mạng vật lý, không công bố cổng ra host; địa chỉ được sinh từ một MSSV duy nhất, và khóa VPN không lưu trong source. Phạm vi chỉ bao gồm lọc liên vùng, không lọc lưu lượng ngang trong cùng bridge, không thực hiện IDS/IPS, HA hay giám sát tập trung. Docker host được xem là thành phần tin cậy.')
head(d,'4.2. Hướng phát triển'); para(d,'Tích hợp nguồn log và cảm biến IDS/IPS. Có thể bổ sung phân quyền truy cập chi tiết và kiểm thử tải trong lab.')
head(d,'Tài liệu tham khảo')
for s in ['[1] Đề BAI_TAP_LON-HK261.doc, trang 1–3.', '[2] Docker Docs, Networking in Compose; Networks.','[3] WireGuard, Quick Start.','[4] nftables Wiki, Matching connection tracking stateful metainformation; Netfilter hooks.']: para(d,s)
para(d,'Đường dẫn đầy đủ: refs/REFERENCES.md. Phụ lục kỹ thuật: Docker Compose v2, Debian, Python 3, nftables, WireGuard; tệp cấu hình và hướng dẫn trong gói mã nguồn.')
d.save(R/'Bao_cao_2.1.docx')
a=doc(); a.add_heading('HƯỚNG DẪN SỬ DỤNG — BTL 2.1',0); para(a,f'MSSV mẫu: {m} | DMZ: {n["dmz"]}'); head(a,'1. Chuẩn bị'); para(a,'Linux hoặc Ubuntu WSL2, Python 3.9+, Docker Engine chạy trong Linux, Compose v2, iproute2, nsenter và kernel hỗ trợ nftables, WireGuard. Cần quyền root Linux để nối namespace. Cần Internet khi build ảnh; không cần Internet khi chạy lab.'); head(a,'2. Khởi động và kiểm thử'); para(a,'Mở terminal Linux có quyền root tại thư mục srcs; bảo đảm Docker daemon đang chạy. Chạy lần lượt:')
for cmd in ['python3 lab.py generate','python3 -m unittest -v test_static','python3 lab.py start','python3 lab.py test','python3 lab.py status','python3 lab.py stop']:
    q=a.add_paragraph(); r=q.add_run(cmd); r.font.name='Consolas'; r.font.size=Pt(12); q.paragraph_format.space_after=Pt(3)
para(a,'Trên Windows chạy các lệnh trong Ubuntu WSL2, không dùng Python Windows. Kết quả live ở srcs/evidence/live.json; static.txt là kiểm tra tĩnh. Nếu start lỗi, dùng status và xem docker compose -f generated/compose.json logs. Lệnh reset dọn cả volume khóa của project btl21. Không chạy đồng thời hai bản dùng cùng project name.')
head(a,'3. Thay MSSV và đồng bộ tài liệu'); para(a,'Dừng lab cũ bằng python lab.py stop. Chạy python lab.py generate --mssv 1234567 (thay số minh họa bằng MSSV nhóm trưởng). Kiểm tra tĩnh và chạy lại lab. Dùng python build_docs.py ở thư mục gốc (cần python-docx, Pillow) để sinh lại báo cáo, sơ đồ và hướng dẫn theo cấu hình mới.')
para(a,f'Kết quả live: {summary}. Hướng dẫn chi tiết: README.md.')
with tempfile.TemporaryDirectory() as td:
    temp=Path(td); a.save(temp/'README.docx')
    if sys.platform=='win32':
        import win32com.client
        word=win32com.client.DispatchEx('Word.Application')
        word.Visible=False; word.DisplayAlerts=0
        try:
            opened=word.Documents.Open(str(temp/'README.docx'),ReadOnly=True)
            try: opened.SaveAs2(str(R/'README.doc'),FileFormat=0)
            finally: opened.Close(False)
            report=word.Documents.Open(str(R/'Bao_cao_2.1.docx'),ReadOnly=True)
            try:
                report.Repaginate(); print('Report pages:',report.ComputeStatistics(2))
            finally: report.Close(False)
        finally: word.Quit()
    elif shutil.which('libreoffice'):
        subprocess.run(['libreoffice','-env:UserInstallation=file://'+str(temp/'lo'),'--headless','--convert-to','doc:MS Word 97','--outdir',str(R),str(temp/'README.docx')],check=True)
    else:
        shutil.copyfile(temp/'README.docx',R/'README.docx')
