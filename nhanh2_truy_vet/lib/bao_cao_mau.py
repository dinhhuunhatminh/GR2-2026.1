# -*- coding: utf-8 -*-
"""Báo cáo HTML MỘT TỆP theo MẪU 4 TRANG A4 cố định (xem DINH_DANG_BAO_CAO.md). In được bằng 'In -> Lưu PDF'.
Trang 1 tóm tắt · 2 làn 1 · 3 truy vết (hoặc độ phủ + khoảng trống khi chỉ quét tĩnh) · 4 làn 2, quan hệ, giới hạn.
KHÔNG dùng AI, không mạng, không đồng hồ hệ thống. Không khẳng định 'không có lỗi' hay 'an toàn'."""
import collections, html, json, os
import bao_cao_v3 as BC3
import do_phu as DP
import xep_hang_v4 as X4

E = html.escape
SO_L1, SO_L2, SO_CAP, SO_CANH, SO_DOC = 14, 8, 12, 6, 5
SEV_VI = {'Critical': 'Nghiêm trọng', 'High': 'Cao', 'Medium': 'Trung bình', 'Low': 'Thấp', 'Info': 'Thông tin', 'Informational': 'Thông tin'}
SEV_THU_TU = ['Critical', 'High', 'Medium', 'Low', 'Info']
SEV_MAU = {'Critical': '#111827', 'High': '#374151', 'Medium': '#6b7280', 'Low': '#9ca3af', 'Info': '#d1d5db'}
HO_DONG = [('xac_thuc', 'xác thực (đăng nhập, phiên)'), ('access_control', 'kiểm soát truy cập'), ('csrf', 'giả mạo yêu cầu chéo trang'), ('info_exposure', 'lộ thông tin'), ('jwt_secret', 'khóa bí mật JWT'), ('cors', 'cấu hình CORS'), ('open_redirect', 'chuyển hướng mở')]
CANH_Y = {
    ('V1', 'cung_loi'): ('V1 · cùng lỗi', 'mã ↔ quét động, cùng chỗ trong mã và cùng họ lỗi'),
    ('V1', 'cung_tai_san'): ('V1 · cùng tài sản', 'cùng endpoint nhưng khác họ lỗi (chỉ là gợi ý)'),
    ('V1', 'chua_ro_ho'): ('V1 · chưa rõ họ', 'chưa rõ họ lỗi để so sánh (chỉ là gợi ý)'),
    ('V1_intra', 'cung_loi'): ('V1 nội bộ · cùng lỗi', 'mã ↔ mã trong cùng ứng dụng, cùng chỗ'),
    ('V2', 'cung_loi'): ('V2 · cùng lỗi', 'bí mật trong repo → image → endpoint'),
    ('V3', 'cung_loi'): ('V3 · cùng lỗi', 'thư viện trong lockfile ↔ image (cùng gói)'),
    ('V4', 'cung_loi'): ('V4 · cùng lỗi', 'cấu hình/Dockerfile ↔ image ↔ container'),
}
M_NGAN = {'M1_PUBLIC_ENDPOINT': 'M1 công khai', 'M2_AUTH_ENDPOINT': 'M2 cần đăng nhập', 'M3_PACKAGED_IMAGE': 'M3 có trong image', 'M4_UNPACKAGED_DEAD': 'M4 mã chết'}
CSS = """@page{size:A4;margin:0}
*{box-sizing:border-box}html{background:#e5e7eb}
body{margin:0;padding:16px 0;font:13px/1.45 'Inter','Segoe UI',system-ui,sans-serif;color:#1b1f23}
.trang{width:794px;height:1123px;background:#fff;margin:0 auto 16px;padding:48px 48px 40px;position:relative;overflow:hidden}
.nd{display:flex;flex-direction:column;gap:14px;height:1003px;overflow:hidden}
.ch{display:flex;justify-content:space-between;align-items:baseline;border-bottom:2px solid #1b1f23;padding-bottom:10px;font-size:12px;color:#4b5563}.ch b{font-weight:600;letter-spacing:.08em}
.fo{position:absolute;left:48px;right:48px;bottom:32px;display:flex;justify-content:space-between;border-top:1px solid #9ca3af;padding-top:8px;font-size:12px;color:#4b5563}
h1{margin:0;font-size:30px;line-height:1.15}h2{margin:0;font-size:22px}h3{margin:0;font-size:12px;letter-spacing:.06em;color:#4b5563}
.mu{color:#4b5563;font-size:12.5px}.kk{font-family:'JetBrains Mono',ui-monospace,Consolas,monospace;font-size:12px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th{text-align:left;font-weight:600;padding:5px 6px 5px 0;border-bottom:2px solid #1b1f23}td{padding:5px 6px 5px 0;border-bottom:1px solid #d1d5db;vertical-align:top}.kk{word-break:break-all}.r{text-align:right}
.the{display:grid;gap:12px}.o{border:1px solid #9ca3af;padding:12px 12px 10px}.o b.n{display:block;font-size:30px;line-height:1.1}.o.t{border:2px solid #9a3412;background:#fff7ed}.o.t b.n{color:#9a3412}
.dv{border:1px solid #9a3412;color:#9a3412;font-weight:700;font-size:12px;padding:1px 5px;white-space:nowrap}
.cb{border:2px solid #92400e;background:#fffbeb;padding:12px 14px}.cb b{color:#92400e}.cc{border:2px solid #1f4e8c;color:#1f4e8c;font-weight:700;font-size:12px;padding:6px 10px;white-space:nowrap}
.nw{white-space:nowrap}.hop{border:1px solid #9ca3af;padding:10px 12px}.tv{background:#fff7ed}
.thanh{height:12px;background:#e5e7eb}.thanh i{display:block;height:12px}
.pl{width:794px;background:#fff;margin:0 auto 16px;padding:48px 48px 40px}.pl h2{margin:26px 0 8px;font-size:20px}.pl table{font-size:12px}.pl .mu{margin:4px 0}
.pg-pl .cd{border:1px solid #9ca3af;border-left:5px solid #166534;padding:8px 10px;background:#f9fafb}.pg-pl .cd.weak{border-left-color:#92400e}.pg-pl .sh{font-size:11px;letter-spacing:.05em;color:#4b5563;font-weight:700;margin-top:2px}.pg-pl .li{font-size:12px;border-bottom:1px solid #e5e7eb;padding:3px 0;word-break:break-word}.id{font-family:Consolas,monospace;font-size:11px;color:#4b5563}.bc{font-family:Consolas,monospace;font-size:11px;color:#4b5563;margin-left:12px}.b{display:inline-block;border:1px solid #6b7280;padding:0 6px;font-size:11px;font-weight:700}.b.cung_loi{background:#166534;color:#fff;border-color:#166534}.pg-pl h2{margin:0}.barw{width:794px;margin:0 auto 12px;background:#fff;padding:10px 14px;position:sticky;top:0;z-index:5;border:1px solid #d1d5db;font-size:12.5px}.barw input,.barw select{padding:4px 6px;border:1px solid #9ca3af;font-size:12.5px}
@media print{.barw{display:none}.trang:has(+ .pl-xong){break-after:auto}}
@page apx{size:A4;margin:16mm 14mm 18mm}
.pg-pl table{font-size:12px}.pg-pl h2{font-size:20px}.pg-pl .pc{display:flex;flex-direction:column;gap:6px}.pl-xong{display:none}
.pl thead{display:table-header-group}.pl tr{break-inside:avoid}
@media print{.pl-xong{display:none}.pl{page:apx;width:auto;margin:0;padding:0;break-before:page}.pl .ch{margin-top:0}html{background:#fff}body{padding:0}.trang{margin:0;break-after:page}.trang:last-child{break-after:auto}}"""


JS_PHU_LUC = r"""<script>
(function(){
var built=false,tm=null;
function $(i){return document.getElementById(i)}
function chay(){
var src=$('pl'); if(!src)return;
[].slice.call(document.querySelectorAll('.pg-pl')).forEach(function(e){e.parentNode.removeChild(e)});
var tit=(src.querySelector('.ch b')||{}).textContent||'';
var kids=[].slice.call(src.children).filter(function(e){return !e.classList.contains('ch');});
var cur=null,pc=null,k=0;
function moi(){k++;var s=document.createElement('section');s.className='trang pg-pl';s.setAttribute('data-phu-luc-trang',k);
s.innerHTML='<div class="nd"><div class="ch"><b></b><span>Phụ lục A · trang '+k+'</span></div><div class="pc"></div></div><div class="fo"><div>Sinh tự động bằng quy tắc cố định, không dùng AI.</div><div>Phụ lục A · trang '+k+'</div></div>';
s.querySelector('b').textContent=tit;src.parentNode.insertBefore(s,src);cur=s;pc=s.querySelector('.pc');}
function tran(){var nd=cur.querySelector('.nd');return nd.scrollHeight>nd.clientHeight+1;}
function giu(){var mv=[];while(pc.children.length>1&&pc.lastElementChild&&(pc.lastElementChild.classList.contains('hd')||pc.lastElementChild.tagName==='H2')){mv.unshift(pc.lastElementChild);pc.removeChild(pc.lastElementChild);}return mv;}
moi();
kids.forEach(function(e){
 if(e.tagName!=='TABLE'){var c=e.cloneNode(true);pc.appendChild(c);
   if(tran()&&pc.children.length>1){pc.removeChild(c);var mv=giu();moi();mv.forEach(function(x){pc.appendChild(x)});pc.appendChild(c);}return;}
 var th=e.tHead?e.tHead.cloneNode(true):null;
 var rows=[].slice.call(e.tBodies[0].rows).filter(function(r){return r.style.display!=='none';});
 function dung(){var t=document.createElement('table');if(th)t.appendChild(th.cloneNode(true));var b=document.createElement('tbody');t.appendChild(b);pc.appendChild(t);return b;}
 var b=dung();
 rows.forEach(function(r){var c=r.cloneNode(true);b.appendChild(c);
   if(tran()){b.removeChild(c);
     if(b.rows.length===0){pc.removeChild(b.parentNode);var mv=giu();moi();mv.forEach(function(x){pc.appendChild(x)});b=dung();}
     else{moi();b=dung();}
     b.appendChild(c);}});
});
built=true;src.className=src.className.replace(' pl-xong','')+' pl-xong';
}
function loc(){var q=($('q').value||'').toLowerCase().trim(),t=$('fTool').value,p=$('fPha').value,r=$('fTier').value,m=$('fM').value,n=0;
var rows=[].slice.call(document.querySelectorAll('#tb tbody tr'));
rows.forEach(function(x){var ok=(!q||x.getAttribute('data-t').indexOf(q)>=0)&&(!t||x.getAttribute('data-tool')===t)&&(!p||x.getAttribute('data-pha')===p)&&(!r||x.getAttribute('data-tier')===r)&&(!m||x.getAttribute('data-m')===m);x.style.display=ok?'':'none';if(ok)n++;});
$('cnt').textContent=n+' / '+rows.length+' dòng';
clearTimeout(tm);tm=setTimeout(chay,120);}
function khoi(){if($('bar')){['q','fTool','fPha','fTier','fM'].forEach(function(i){$(i).addEventListener('input',loc);$(i).addEventListener('change',loc);});
 var n=document.querySelectorAll('#tb tbody tr').length;$('cnt').textContent=n+' / '+n+' dòng';}chay();}
if(document.fonts&&document.fonts.ready)document.fonts.ready.then(khoi);else window.addEventListener('load',khoi);
window.addEventListener('beforeprint',function(){if(!built)chay();});
})();
</script>"""


def _ten_l2(i):
    p = i.split('|')
    if p[0] == 'goi' and len(p) >= 2: return 'thư viện', '|'.join(p[1:])
    if p[0] == 'cau_hinh' and len(p) >= 3: return 'cấu hình', '%s: %s' % (p[1], '|'.join(p[2:]))
    return 'khác', i


def _ten(f, ten_zap):
    if f['tool'] == 'zap' and f['raw_rule_id'] in ten_zap:
        t = ten_zap[f['raw_rule_id']]
        if len(t) > 36: t = t[:35].rstrip() + '…'
        return '%s (%s)' % (t, f['raw_rule_id'])
    r = BC3.rule_ngan(f)
    return (r[:39] + '…') if len(r) > 40 else r


def _tien_to(paths):
    ds = [os.path.dirname(p.replace('\\', '/')).split('/') for p in paths]
    if not ds: return ''
    t = '/'.join(os.path.commonprefix(ds))
    return (t + '/') if t else ''


def _chu_vt(f, tt):
    a = f['anchors']
    if a.get('file_path'):
        s = a['file_path']
        if tt and s.startswith(tt): s = s[len(tt):]
        return '%s:%s' % (s, a['line_start']) if a.get('line_start') else s
    return a.get('url_route') or a.get('package_name') or a.get('container_target') or '—'


def _trang(n, tieu, phai, noidung):
    return '<section class="trang" data-trang="%d"><div class="nd"><div class="ch"><b>%s</b><span>%s</span></div>%s</div><div class="fo"><div>Sinh tự động bằng quy tắc cố định, không dùng AI.</div><div>Trang %d / 4</div></div></section>' % (n, E(tieu), E(phai), noidung, n)


def sinh(ket_qua_file, ra_html, quet_tho_dir=None, ten_ung_dung=None, cong_cu_de_xuat=None, top=None):
    import bao_cao_v4 as B4
    R = json.load(open(ket_qua_file, encoding='utf-8'))
    if 'canh' not in R or not R.get('phat_hien') or 'muc_phoi_nhiem_tinh' not in R:
        return {'loi': 'tệp không phải đầu ra truy_vet_v3 (thiếu canh/phat_hien/muc_phoi_nhiem_tinh).'}
    A = B4.phan_tich(R, quet_tho_dir, cong_cu_de_xuat); F = {f['finding_id']: f for f in R['phat_hien']}
    ten_zap = BC3.ten_zap_tu_tho(quet_tho_dir); app = ten_ung_dung or R.get('app') or ''
    m1, m2, ct, dp, ds = A['muc_lan1'], A['muc_lan2'], A['chi_tinh'], A['do_phu'], A['thieu_de_xuat']
    pairs = [c for c in R['canh'] if c['luat'] == 'V1' and c['nhan'] == 'cung_loi']
    tong = A['so_phat_hien']; tl = 'mã nguồn' if ct else 'mã nguồn và quét động'
    cc = '<div class="cc">%s</div>' % ('CHỈ QUÉT TĨNH' if ct else 'CÓ QUÉT ĐỘNG')
    badge = '<span data-che-do="%s" hidden></span>' % ('chi_tinh' if ct else 'co_dong')
    tieu = 'BÁO CÁO TRUY VẾT ' + app.upper(); phai = 'Chỉ quét tĩnh' if ct else 'Có quét động'
    # ---- trang 1
    sev = collections.Counter(); pha_tool = {}
    for f in R['phat_hien']:
        s = f.get('sev'); s = 'Info' if s == 'Informational' else s; sev[s] += 1; pha_tool.setdefault(f['tool'], f['phase'])
    smax = max([sev[s] for s in SEV_THU_TU] + [1])
    bars = ''.join('<div>%s</div><div class="thanh"><i style="width:%.1f%%;background:%s"></i></div><div class="r kk">%d</div>' % (SEV_VI[s], 100.0 * sev[s] / smax, SEV_MAU[s], sev[s]) for s in SEV_THU_TU)
    tools = sorted(R['theo_cong_cu'].items(), key=lambda kv: (-kv[1], kv[0]))
    trs = ''.join('<tr><td>%s</td><td>%s</td><td class="r kk">%d</td></tr>' % (E(t), E(pha_tool.get(t, '')), n) for t, n in tools[:8])
    con = ('<tr><td colspan="3" class="mu">còn %d công cụ khác ở Phụ lục A cuối báo cáo</td></tr>' % (len(tools) - 8)) if len(tools) > 8 else ''
    tiles = [('%d' % tong, 'phát hiện', 'từ %d công cụ' % len(tools), '', 'tong_phat_hien'), ('%d' % len(m1), 'mục làn 1', tl, '', 'muc_lan1'), ('%d' % len(m2), 'mục làn 2', 'thư viện và cấu hình', '', 'muc_lan2')]
    if not ct: tiles.append(('%d' % len(pairs), 'cặp truy vết', 'mã ↔ động, cùng lỗi (%d mục)' % A['so_muc_co_trace'], ' t', 'cap'))
    th = ''.join('<div class="o%s"><b class="n" data-so="%s">%s</b><b>%s</b><div class="mu">%s</div></div>' % (x[3], x[4], x[0], x[1], E(x[2])) for x in tiles)
    pt = [F[m['thanh_vien'][0]]['anchors'].get('file_path') for m in m1[:SO_L1]]
    tt = _tien_to([p for p in pt if p])
    doc = ''
    for i, m in enumerate(m1[:SO_DOC], 1):
        f = F[m['thanh_vien'][0]]
        doc += '<tr><td>%d</td>%s<td>%s</td><td>%s</td><td class="kk">%s</td></tr>' % (i, '' if ct else ('<td><span class="dv dv2">TRUY VẾT</span></td>' if m['co_trace'] else '<td class="mu">không</td>'), E(_ten(f, ten_zap)), E(SEV_VI.get(f.get('sev'), str(f.get('sev')))), E(_chu_vt(f, tt)))
    sp = len(m1[:SO_DOC])
    docb = ('<table><tr><th>#</th>%s<th>Luật</th><th>Mức</th><th>Vị trí</th></tr>%s</table>' % ('' if ct else '<th>Truy vết</th>', doc)) if m1 else '<p class="mu">Làn 1 không có mục nào.</p>'
    if dp is None: phu = '<div class="mu">Không cung cấp thư mục quét thô nên chưa đối chiếu được tệp.</div>'
    else: phu = '<table><tr>%s</tr><tr>%s</tr></table>' % (''.join('<th>%s</th>' % E(DP.NHOM_TEN[k]) for k in DP.NHOM_TEN), ''.join('<td>%s</td>' % ('có' if dp['nhom'][k] else '<b>không</b>') for k in DP.NHOM_TEN))
    thong = '<div class="cb"><b>CHỈ CÓ QUÉT TĨNH: không có phần truy vết mã ↔ động.</b> Thiếu dữ liệu quét động không cho biết ứng dụng thiếu các lỗi loại đó.</div>' if ct else ''
    p1 = ('<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:16px"><div><h3>NHÁNH 2 · BÁO CÁO TRUY VẾT</h3><h1>Báo cáo truy vết %s</h1><div class="mu">Tệp nguồn: %s · lõi %s</div></div>%s</div>' % (E(app), E(os.path.basename(ket_qua_file)), E(str(R.get('phien_ban', ''))), cc)
          + thong + '<div><h3>1. TÓM TẮT</h3><div style="font-size:14px;margin-top:4px">Tổng cộng <b>%d</b> phát hiện, gộp thành <b>%d</b> mục ở làn 1 (%s) và <b>%d</b> mục ở làn 2 (thư viện và cấu hình). Thứ tự do quy tắc cố định, không dùng AI.</div></div>' % (tong, len(m1), tl, len(m2))
          + '<div class="the" style="grid-template-columns:repeat(%d,1fr)">%s</div>' % (len(tiles), th)
          + '<div><h3 style="margin-bottom:6px">ĐỘ PHỦ CỦA LẦN QUÉT</h3>%s</div>' % phu
          + '<div style="display:grid;grid-template-columns:1fr 1fr;gap:28px"><div><h3 style="margin-bottom:8px">MỨC NGHIÊM TRỌNG (%d)</h3><div style="display:grid;grid-template-columns:84px 1fr 44px;gap:6px 8px;align-items:center">%s</div><div class="mu" style="margin-top:4px">Độ dài thanh so với mức đông nhất.</div></div><div><h3 style="margin-bottom:8px">THEO CÔNG CỤ</h3><table><tr><th>Công cụ</th><th>Pha</th><th class="r">Số</th></tr>%s%s</table></div></div>' % (tong, bars, trs, con)
          + '<div><h3 style="margin-bottom:6px">2. ĐỌC TRƯỚC: %d MỤC ĐẦU CỦA LÀN 1 <span class="mu" style="font-weight:400">(đầy đủ ở trang 2)</span></h3>%s</div>' % (sp, docb))
    # ---- trang 2
    r2 = ''
    for i, m in enumerate(m1[:SO_L1], 1):
        f = F[m['thanh_vien'][0]]; pn = f.get('muc_phoi_nhiem_tinh') or '—'; tv = (not ct) and m['co_trace']
        r2 += '<tr%s><td>%d</td>%s<td>%s <span class="kk">%s</span></td><td class="nw">%s</td><td class="kk">%s</td><td class="nw">%s</td><td class="r">%d</td></tr>' % (' class="tv"' if tv else '', i, '' if ct else ('<td><span class="dv">TRUY VẾT</span></td>' if tv else '<td class="mu">không</td>'), E(f['tool']), E(_ten(f, ten_zap)), E(SEV_VI.get(f.get('sev'), str(f.get('sev')))), E(_chu_vt(f, tt)), E(M_NGAN.get(pn, pn)), len(m['thanh_vien']))
    ph = collections.Counter((F[m['thanh_vien'][0]].get('muc_phoi_nhiem_tinh') or '—') for m in m1[:SO_L1])
    pht = ', '.join('%s: %d mục' % (k.split('_')[0] if k[:1] == 'M' else k, v) for k, v in sorted(ph.items()))
    cap = max(0, len(m1) - SO_L1)
    p2 = ('<div><h2>3. Làn 1: %s</h2><div style="margin-top:6px">Có <b>%d</b> mục. Trang này in %d mục đầu%s.</div><div class="mu">Thứ tự: %smục có vị trí mã trước, rồi mức phơi nhiễm (M1–M4), rồi độ nghiêm trọng.</div></div>' % (tl, len(m1), min(SO_L1, len(m1)), ('; còn %d mục ở Phụ lục A cuối báo cáo' % cap) if cap else '', '' if ct else 'có truy vết mã ↔ động trước, rồi ')
          + (('<table><tr><th>#</th>%s<th>Luật</th><th>Mức</th><th>Vị trí trong mã</th><th>Phơi nhiễm</th><th class="r">Phát hiện</th></tr>%s</table>' % ('' if ct else '<th>Truy vết</th>', r2)) if m1 else '<p class="mu">Làn 1 không có mục nào.</p>')
          + '<div class="mu">Đường dẫn rút gọn%s. Cột "Phát hiện" là số phát hiện gộp trong mục.</div>' % ((', bỏ tiền tố ' + E(tt)) if tt else '')
          + '<div style="display:grid;grid-template-columns:1fr 1fr;gap:12px"><div class="hop"><b>Mức phơi nhiễm tĩnh (heuristic)</b><div class="mu">M1 endpoint công khai · M2 cần đăng nhập · M3 có trong image · M4 không đóng gói (mã chết).</div><div class="mu">Trong các mục in ở đây: %s.</div></div><div class="hop"><b>Giới hạn khi đọc</b><div class="mu">Thứ tự là gợi ý đọc trước, không khẳng định mức rủi ro thật. Mục không có TRUY VẾT vẫn có thể khai thác được.</div></div></div>' % E(pht or '—'))
    # ---- trang 3
    if not ct:
        rows = ''
        for i, c in enumerate(pairs[:SO_CAP], 1):
            a, b = F[c['a']], F[c['b']]
            rows += '<tr><td>%d</td><td><b>%s</b><br><span class="kk">%s</span></td><td>%s · %s</td><td class="kk">%s</td></tr>' % (i, E(_ten(a, ten_zap)), E(_chu_vt(a, tt)), E(b['tool']), E(_ten(b, ten_zap)), E(b['anchors'].get('url_route') or _chu_vt(b, tt)))
        con3 = ('<div class="mu">Còn %d cặp ở Phụ lục A cuối báo cáo.</div>' % (len(pairs) - SO_CAP)) if len(pairs) > SO_CAP else ''
        vd = ''
        if pairs:
            vd = '<div class="hop" style="border-color:#9a3412;background:#fff7ed"><b style="color:#9a3412">Bằng chứng của cặp 1 (nguyên văn từ đồ thị)</b>%s</div>' % ''.join('<div class="mu kk" style="margin-top:4px">%s</div>' % E(x) for x in pairs[0].get('bang_chung', [])[:2])
        p3 = ('<div><h2>4. Truy vết mã ↔ quét động</h2><div style="margin-top:6px">Có <b>%d</b> cặp cùng lỗi. Mỗi cặp nối một phát hiện trong mã với một phát hiện quét động ở cùng chỗ và cùng họ lỗi.</div></div>' % len(pairs)
              + (('<table><tr><th>#</th><th>Trong mã</th><th>Quét động</th><th>Endpoint</th></tr>%s</table>%s%s' % (rows, con3, vd)) if pairs else '<div class="hop">Có quét động nhưng không có cặp nào được nối là cùng lỗi. Điều này không loại trừ quan hệ giữa mã và kết quả động.</div>')
              + '<div class="mu">Cặp cùng lỗi dựa vào route map và họ lỗi suy ra; có thể sai.</div>')
    else:
        if dp is None: bang = '<div class="hop">Không cung cấp thư mục quét thô nên chưa đối chiếu được độ phủ. Công cụ có phát hiện: %s.</div>' % E(', '.join(k for k, _ in tools))
        else: bang = '<table><tr><th>Nhóm</th><th>Có dữ liệu dùng được</th><th>Công cụ</th></tr>%s</table>' % ''.join('<tr%s><td>%s</td><td>%s</td><td>%s</td></tr>' % ('' if k != 'quet_dong' else ' style="background:#fffbeb"', E(DP.NHOM_TEN[k]), 'có' if dp['nhom'][k] else '<b>không</b>', E(', '.join(dp['nhom'][k]) or '—')) for k in DP.NHOM_TEN)
        kd = [t for t in (dp['tep'] if dp else []) if not t['dung_duoc']]
        kdb = ('<div class="cb">Tệp có mặt nhưng không dùng được: %s</div>' % E('; '.join('%s: %s' % (t['tep'], t['ly_do']) for t in kd))) if kd else ''
        ho = ''.join('<div class="hop" data-ho="%s"><b>%s</b><br><span class="mu">%s</span></div>' % (E(k), E(k), E(vi)) for k, vi in HO_DONG)
        p3 = ('<div class="cb"><b>CHỈ CÓ QUÉT TĨNH: không có phần truy vết mã ↔ động.</b> Thư mục quét thô không có tệp nuclei, ZAP hay docker-bench dùng được. Báo cáo không có cặp truy vết và xếp hạng làn 1 không dùng khóa truy vết.</div>'
              + '<div><h2>4. Độ phủ của lần quét</h2><div class="mu" style="margin-top:4px">Căn cứ: tệp có trong thư mục quét thô.</div></div>' + bang + kdb
              + '<div><h2>5. Khoảng trống: họ lỗi cần quét động mới thấy</h2><div class="mu" style="margin-top:4px">Danh sách cố định lấy từ Nhánh 1 (DONG_GOI_Y). Quét tĩnh thường không đủ cho các họ lỗi này. Nhãn tiếng Việt là bản dịch đề xuất.</div></div><div style="display:grid;grid-template-columns:1fr 1fr;gap:10px 12px">%s</div>' % ho
              + '<div class="hop"><b>Để có truy vết</b><div>Chạy thêm công cụ quét động (nuclei hoặc ZAP) trên ứng dụng đang chạy rồi tạo lại báo cáo.</div></div>')
    # ---- trang 4
    r4 = ''
    for i, m in enumerate(m2[:SO_L2], 1):
        loai, ten = _ten_l2(m['id']); sv = max((F[x].get('sev') for x in m['thanh_vien']), key=lambda s: X4.SEV.get(s, 1))
        r4 += '<tr><td>%d</td><td>%s</td><td class="kk">%s</td><td>%s</td><td class="r">%d</td></tr>' % (i, loai, E(ten), E(SEV_VI.get(sv, '—')), len(m['thanh_vien']))
    cap2 = max(0, len(m2) - SO_L2)
    ce = sorted(collections.Counter((c['luat'], c['nhan']) for c in R['canh']).items(), key=lambda kv: (-kv[1], kv[0]))
    re_ = ''
    for k, v in ce[:SO_CANH]:
        ten, nghia = CANH_Y.get(k, ('%s · %s' % k, '(chưa có mô tả)'))
        re_ += '<tr><td>%s</td><td>%s</td><td class="r">%d</td></tr>' % (('<b>%s</b>' % E(ten)) if k[1] == 'cung_loi' else E(ten), E(nghia), v)
    ceb = ('<div class="mu">Còn %d loại cạnh khác ở Phụ lục A cuối báo cáo.</div>' % (len(ce) - SO_CANH)) if len(ce) > SO_CANH else ''
    loai_n = R.get('so_canh_v1_loai')
    dsb = ''
    if ds is not None:
        dsb = '<div class="hop"><b>Công cụ được đề xuất so với dữ liệu thực tế</b><div>Đề xuất: %s.</div>' % E(', '.join(ds['co_du_lieu'] + ds['thieu_du_lieu'] + ds['chua_doc_duoc']) or '—')
        if ds['thieu_du_lieu']: dsb += '<div data-thieu="%s">Được đề xuất nhưng <b>không thấy dữ liệu</b> trong lần quét này: %s.</div>' % (E(','.join(ds['thieu_du_lieu'])), E(', '.join(ds['thieu_du_lieu'])))
        else: dsb += '<div class="mu" data-thieu="">Mọi công cụ được đề xuất mà Nhánh 2 đọc được đều có dữ liệu.</div>'
        if ds['chua_doc_duoc']: dsb += '<div class="mu">Nhánh 2 chưa đọc được dữ liệu của: %s.</div>' % E(', '.join(ds['chua_doc_duoc']))
        dsb += '</div>'
    n0 = 5 if ct else 5
    p4 = ('<div><h2>%d. Làn 2: thư viện và cấu hình</h2><div style="margin-top:6px">Có <b>%d</b> mục. Thư viện gom theo tên gói, cấu hình gom theo (công cụ, luật). Trang này in %d mục đầu%s.</div></div>' % (n0, len(m2), min(SO_L2, len(m2)), ('; còn %d mục ở Phụ lục A cuối báo cáo' % cap2) if cap2 else '')
          + (('<table><tr><th>#</th><th>Loại</th><th>Gói hoặc luật</th><th>Mức cao nhất</th><th class="r">Phát hiện</th></tr>%s</table>' % r4) if m2 else '<p class="mu">Làn 2 không có mục nào.</p>')
          + '<div><h2 style="font-size:18px;margin-bottom:8px">6. Quan hệ giữa các phát hiện</h2>%s%s%s</div>' % (('<table><tr><th>Loại cạnh</th><th>Nghĩa</th><th class="r">Số cạnh</th></tr>%s</table>' % re_) if ce else '<div class="mu">Không có cạnh nào.</div>', ceb, ('<div class="mu">Ngoài ra có %s cạnh ứng viên V1 bị loại, không hiển thị.</div>' % loai_n) if loai_n else '')
          + dsb
          + '<div><h2 style="font-size:18px;margin-bottom:8px">7. Giới hạn của báo cáo</h2><div class="hop" style="border:2px solid #1b1f23"><div>1. Nhãn phơi nhiễm M1–M4 là heuristic tĩnh, không phải kết luận khai thác được.</div><div>2. Thứ hạng đo trên ba ứng dụng thử (DVWA, NodeGoat, VAmPI), chỉ cho lỗi nằm trong mã nguồn; thứ tự làn 2 chưa được đo.</div><div>3. Cạnh cùng lỗi dựa vào route map và họ lỗi suy ra; có thể sai.</div><div>4. Báo cáo chỉ liệt kê những gì các công cụ đã quét thấy; không dùng để kết luận mức rủi ro của ứng dụng.</div></div></div>')
    # ---- phụ lục A: chi tiết đầy đủ (ngoài 4 trang cố định), tách trang A4 bằng script
    def _f0(m): return F[m['thanh_vien'][0]]
    tta = _tien_to([_f0(m)['anchors'].get('file_path') for m in m1 if _f0(m)['anchors'].get('file_path')])
    a1 = ''.join('<tr%s><td>%d</td>%s<td>%s <span class="kk">%s</span></td><td class="nw">%s</td><td class="kk">%s</td><td class="nw">%s</td><td class="r">%d</td></tr>' % (
        ' class="tv"' if ((not ct) and m['co_trace']) else '', i, '' if ct else ('<td><span class="dv">TRUY VẾT</span></td>' if m['co_trace'] else '<td class="mu">không</td>'),
        E(_f0(m)['tool']), E(_ten(_f0(m), ten_zap)), E(SEV_VI.get(_f0(m).get('sev'), str(_f0(m).get('sev')))),
        E(_chu_vt(_f0(m), tta)), E(M_NGAN.get(_f0(m).get('muc_phoi_nhiem_tinh') or '—', _f0(m).get('muc_phoi_nhiem_tinh') or '—')), len(m['thanh_vien'])) for i, m in enumerate(m1, 1))
    a1t = ('<table><thead><tr><th>#</th>%s<th>Luật</th><th>Mức</th><th>Vị trí trong mã</th><th>Phơi nhiễm</th><th class="r">Phát hiện</th></tr></thead><tbody>%s</tbody></table>' % ('' if ct else '<th>Truy vết</th>', a1)) if m1 else '<p class="mu">Làn 1 không có mục nào.</p>'
    ar = ''
    if not ct:
        ar = ''.join('<tr><td>%d</td><td><b>%s</b><br><span class="kk">%s</span></td><td>%s · %s</td><td class="kk">%s</td><td class="mu kk">%s</td></tr>' % (
            i, E(_ten(F[c['a']], ten_zap)), E(_chu_vt(F[c['a']], tta)), E(F[c['b']]['tool']), E(_ten(F[c['b']], ten_zap)), E(F[c['b']]['anchors'].get('url_route') or _chu_vt(F[c['b']], tta)),
            E(' | '.join(c.get('bang_chung', [])[:2]))) for i, c in enumerate(pairs, 1))
    def _sv(m): return max((F[x].get('sev') for x in m['thanh_vien']), key=lambda s: X4.SEV.get(s, 1))
    a2 = ''.join('<tr><td>%d</td><td>%s</td><td class="kk">%s</td><td>%s</td><td class="r">%d</td></tr>' % (
        i, _ten_l2(m['id'])[0], E(_ten_l2(m['id'])[1]), E(SEV_VI.get(_sv(m), '—')), len(m['thanh_vien'])) for i, m in enumerate(m2, 1))
    a2t = ('<table><thead><tr><th>#</th><th>Loại</th><th>Gói hoặc luật</th><th>Mức cao nhất</th><th class="r">Phát hiện</th></tr></thead><tbody>%s</tbody></table>' % a2) if m2 else '<p class="mu">Làn 2 không có mục nào.</p>'
    atl = ''.join('<tr><td>%s</td><td>%s</td><td class="r kk">%d</td></tr>' % (E(t), E(pha_tool.get(t, '')), n) for t, n in tools)
    ace = ''.join('<tr><td>%s</td><td>%s</td><td class="r">%d</td></tr>' % (E(CANH_Y.get(k, ('%s · %s' % k, ''))[0]), E(CANH_Y.get(k, ('', '(chưa có mô tả)'))[1]), v) for k, v in ce)
    # thẻ vết xuyên pha (giống báo cáo truy vết cũ, tách thành khối để chia trang)
    xp = [c for c in R.get('cum', []) if len(c.get('pha', [])) >= 2]
    CC = collections.defaultdict(list)
    for e in R['canh']:
        ca, cb = F[e['a']]['cum'], F[e['b']]['cum']
        CC[ca].append(e)
        if cb != ca: CC[cb].append(e)
    def _mo(f):
        s = '<b>%s</b> %s' % (E(f['tool']), E(_ten(f, ten_zap)))
        s += ' · %s · <span class="kk">%s</span>' % (E(SEV_VI.get(f.get('sev'), str(f.get('sev')))), E(BC3.vi_tri(f)))
        s += ' · họ lỗi theo tệp: %s' % E(str(f.get('family')))
        if f.get('raw_cwe'): s += ' · %s' % E(', '.join(f['raw_cwe']))
        if f.get('muc_phoi_nhiem_tinh'): s += ' · %s' % E(f['muc_phoi_nhiem_tinh'].split('_')[0])
        return s
    the = []
    for c in sorted(xp, key=lambda c: (0 if any(F[x]['phase'] == 'TEST' for x in [f['finding_id'] for f in R['phat_hien'] if f['cum'] == c['id']]) else 1, -sum(1 for e in CC.get(c['id'], []) if e['nhan'] == 'cung_loi'), c['id'])):
        mem = [f for f in R['phat_hien'] if f['cum'] == c['id']]
        code = sorted([f for f in mem if f['phase'] != 'TEST'], key=lambda f: f['finding_id'])
        dyn = sorted([f for f in mem if f['phase'] == 'TEST'], key=lambda f: f['finding_id'])
        es = CC.get(c['id'], []); dem = collections.Counter(e['nhan'] for e in es); manh = dem.get('cung_loi', 0) > 0
        route = sorted({f['anchors'].get('url_route') for f in dyn if f['anchors'].get('url_route')})
        bdg = ' '.join('<span class="b %s">%s ×%d</span>' % (k, k, dem[k]) for k in ('cung_loi', 'cung_tai_san', 'chua_ro_ho') if dem.get(k))
        the.append('<div class="cd hd%s"><b>%s</b><div class="mu">cụm %s · Tier %s · %d phát hiện · công cụ: %s</div><div>%s%s</div></div>' % (
            '' if manh else ' weak', E(' · '.join(route) if route else c['id']), E(c['id']), c['tier'], c['so_phat_hien'], E(', '.join(c['cong_cu'])), bdg,
            '' if manh else ' <b>Cụm này chỉ có liên kết gợi ý (không có cạnh cung_loi).</b>'))
        the.append('<div class="sh hd">Pha mã nguồn / tĩnh (%d)</div>' % len(code))
        the += ['<div class="li">%s <span class="id">%s</span></div>' % (_mo(f), E(f['finding_id'])) for f in code]
        the.append('<div class="sh hd">Pha quét động (%d)</div>' % len(dyn))
        the += ['<div class="li">%s <span class="id">%s</span></div>' % (_mo(f), E(f['finding_id'])) for f in dyn]
        the.append('<div class="sh hd">Bằng chứng nối (nguyên văn từ tệp)</div>')
        for k in ('cung_loi', 'cung_tai_san', 'chua_ro_ho'):
            for e in [e for e in es if e['nhan'] == k]:
                hop = (', hop %s' % e['hop']) if e.get('hop') is not None else ''
                the.append('<div class="li"><span class="b %s">%s</span> <span class="id">%s</span> %s ↔ <span class="id">%s</span> %s <span class="id">[%s%s]</span>%s</div>' % (
                    k, k, E(e['a']), E(BC3.vi_tri(F[e['a']])), E(e['b']), E(BC3.vi_tri(F[e['b']])), E(e['luat']), hop, ''.join('<div class="bc">%s</div>' % E(x) for x in e.get('bang_chung', []))))
    # toàn bộ phát hiện (có thanh lọc)
    tl_ = sorted({f['tool'] for f in R['phat_hien']}); ph_ = sorted({f['phase'] for f in R['phat_hien']}); ms_ = sorted({f.get('muc_phoi_nhiem_tinh') or '-' for f in R['phat_hien']})
    ar_all = ''
    for f in sorted(R['phat_hien'], key=lambda f: f['finding_id']):
        mm = f.get('muc_phoi_nhiem_tinh') or '-'
        txt = ' '.join([f['finding_id'], f['tool'], f['raw_rule_id'], BC3.vi_tri(f), str(f.get('family')), str(f.get('sev'))]).lower()
        ar_all += '<tr data-tool="%s" data-pha="%s" data-tier="%s" data-m="%s" data-t="%s"><td class="kk">%s</td><td>%s</td><td>%s</td><td class="kk">%s</td><td>%s</td><td>%s</td><td class="kk">%s</td><td>%s</td></tr>' % (
            E(f['tool']), E(f['phase']), f['tier'], E(mm), E(txt, quote=True), E(f['finding_id']), E(f['phase']), E(f['tool']), E(_ten(f, ten_zap)), E(SEV_VI.get(f.get('sev'), str(f.get('sev')))), f['tier'], E(BC3.vi_tri(f)), E(mm.split('_')[0] if mm != '-' else '-'))
    opt = lambda xs: ''.join('<option>%s</option>' % E(x) for x in xs)
    bar = ('<div class="barw" id="bar"><b>Phụ lục A · lọc danh sách đầy đủ</b> <input id="q" type="search" placeholder="Tìm: id, công cụ, luật, tệp…"> <select id="fTool"><option value="">Mọi công cụ</option>%s</select> <select id="fPha"><option value="">Mọi pha</option>%s</select> <select id="fTier"><option value="">Mọi tier</option><option>1</option><option>2</option><option>3</option></select> <select id="fM"><option value="">Mọi mức phơi nhiễm</option>%s</select> <span id="cnt" class="mu"></span></div>' % (opt(tl_), opt(ph_), opt(ms_)))
    lo = ''.join('<tr><td class="kk">%s</td><td class="kk">%s</td><td>%s</td><td>%s</td></tr>' % (E(e['a']), E(e['b']), E(e['nhan']), E(e.get('ly_do_loai', ''))) for e in R.get('canh_loai_v1', []))
    hub = ''.join('<div class="li">%s</div>' % E(h if isinstance(h, str) else json.dumps(h, ensure_ascii=False)) for h in R.get('ham_hub', []))
    sec = []
    def _h(t): sec.append('<h2 class="hd">A.%d %s</h2>' % (len(sec_n) + 1, t)); sec_n.append(1)
    sec_n = []
    _h('Tất cả mục làn 1 (%d)' % len(m1)); sec.append(a1t)
    if not ct:
        _h('Tất cả cặp truy vết (%d)' % len(pairs))
        sec.append(('<table><thead><tr><th>#</th><th>Trong mã</th><th>Quét động</th><th>Endpoint</th><th>Bằng chứng</th></tr></thead><tbody>%s</tbody></table>' % ar) if pairs else '<p class="mu">Không có cặp nào.</p>')
    _h('Tất cả mục làn 2 (%d)' % len(m2)); sec.append(a2t)
    if xp:
        _h('Các vết nối xuyên pha (%d cụm)' % len(xp))
        sec.append('<div class="mu">Mỗi cụm có phát hiện ở ít nhất hai pha. Cùng một cụm không có nghĩa là cùng một lỗi: chỉ cạnh cung_loi là liên kết mạnh; cung_tai_san và chua_ro_ho chỉ là gợi ý.</div>')
        sec += the
    _h('Toàn bộ phát hiện (%d)' % len(R['phat_hien']))
    sec.append('<table id="tb"><thead><tr><th>ID</th><th>Pha</th><th>Công cụ</th><th>Luật</th><th>Mức</th><th>Tier</th><th>Vị trí</th><th>Phơi nhiễm</th></tr></thead><tbody>%s</tbody></table>' % ar_all)
    _h('Cạnh bị loại và hàm dùng chung (%d cạnh bị loại, %d hàm Hub)' % (len(R.get('canh_loai_v1', [])), len(R.get('ham_hub', []))))
    sec.append(('<table><thead><tr><th>Mã</th><th>Động</th><th>Nhãn</th><th>Lý do loại</th></tr></thead><tbody>%s</tbody></table>' % lo) if lo else '<p class="mu">Không có cạnh bị loại.</p>')
    sec.append(hub)
    _h('Tất cả công cụ (%d)' % len(tools)); sec.append('<table><thead><tr><th>Công cụ</th><th>Pha</th><th class="r">Số</th></tr></thead><tbody>%s</tbody></table>' % atl)
    _h('Tất cả loại cạnh (%d)' % len(ce)); sec.append('<table><thead><tr><th>Loại cạnh</th><th>Nghĩa</th><th class="r">Số cạnh</th></tr></thead><tbody>%s</tbody></table>' % ace)
    pl = (bar + '<section class="pl" id="pl" data-phu-luc="A"><div class="ch"><b>%s</b><span>Phụ lục A · chi tiết đầy đủ</span></div>' % E(tieu)
          + '<div class="mu" style="margin-top:8px">Phần này hiển thị toàn bộ mục mà bốn trang cố định ở trên chỉ in một phần, kèm bằng chứng nối và toàn bộ phát hiện. Nội dung không bị cắt.</div>'
          + ''.join(sec) + '</section>')
    import re as _re
    pl = _re.sub(r'<table>(<tr><th.*?</tr>)', r'<table><thead>\1</thead>', pl, flags=_re.S)
    o = '<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=794"><title>Báo cáo truy vết%s</title><style>%s</style></head><body>%s%s%s%s%s%s</body></html>' % (
        (' – ' + E(app)) if app else '', CSS, badge, _trang(1, tieu, phai, p1), _trang(2, tieu, phai, p2), _trang(3, tieu, phai, p3), _trang(4, tieu, phai, p4), pl)
    o = o.replace('</body>', JS_PHU_LUC + '</body>')
    os.makedirs(os.path.dirname(os.path.abspath(ra_html)), exist_ok=True)
    open(ra_html, 'w', encoding='utf-8', newline='\n').write(o)
    return {'tep': ra_html, 'kich_thuoc_byte': os.path.getsize(ra_html), 'che_do': 'chi_tinh' if ct else 'co_dong', 'so_phat_hien': tong, 'so_muc_lan1': len(m1), 'so_muc_lan2': len(m2), 'so_muc_co_trace': A['so_muc_co_trace'], 'so_cap_cung_loi': len(pairs),
            'thieu_de_xuat': ds['thieu_du_lieu'] if ds else None}
