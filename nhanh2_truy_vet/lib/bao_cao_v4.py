# -*- coding: utf-8 -*-
"""Báo cáo HTML MỘT TỆP v4 cho đầu ra truy_vet_v3: độ phủ của lần quét, xếp hạng hai làn, truy vết mã↔động (chỉ khi có quét động), khoảng trống (chỉ khi chưa quét động).
KHÔNG dùng AI, không mạng, không đồng hồ hệ thống (cùng đầu vào thì cùng đầu ra). Chỉ hiển thị trường CÓ trong dữ liệu. Không bao giờ khẳng định 'không có lỗi' hay 'an toàn'."""
import collections, html, json, os
import bao_cao_v3 as BC3
import do_phu as DP
import xep_hang_v4 as X4

E = html.escape
# Danh sách họ lỗi 'nên kiểm thử động' LẤY NGUYÊN từ Nhánh 1 (chon_v6.py, DONG_GOI_Y). Nhãn tiếng Việt là bản dịch của Claude (đề xuất).
HO_DONG = [('xac_thuc', 'xác thực'), ('access_control', 'kiểm soát truy cập'), ('csrf', 'CSRF'), ('info_exposure', 'lộ thông tin'), ('jwt_secret', 'bí mật JWT'), ('cors', 'CORS'), ('open_redirect', 'chuyển hướng mở')]
CONG_CU_DOC_DUOC = {'semgrep', 'bandit', 'njsscan', 'eslint_security', 'gitleaks', 'osv-scanner', 'grype', 'kics', 'dockle', 'nuclei', 'zap', 'docker_bench'}
CANH_Y = {
    ('V1', 'cung_loi'): 'mã ↔ quét động, cùng chỗ trong mã và cùng họ lỗi',
    ('V1', 'cung_tai_san'): 'mã ↔ quét động, cùng endpoint nhưng khác họ lỗi (chỉ là gợi ý)',
    ('V1', 'chua_ro_ho'): 'mã ↔ quét động, chưa rõ họ lỗi để so sánh (chỉ là gợi ý)',
    ('V1_intra', 'cung_loi'): 'mã ↔ mã trong cùng ứng dụng, cùng chỗ',
    ('V2', 'cung_loi'): 'bí mật trong repo → image → endpoint', ('V3', 'cung_loi'): 'thư viện trong lockfile ↔ image (cùng gói)',
    ('V4', 'cung_loi'): 'cấu hình/Dockerfile ↔ image ↔ container',
}
SEV_VI = {'Critical': 'Nghiêm trọng', 'High': 'Cao', 'Medium': 'Trung bình', 'Low': 'Thấp', 'Info': 'Thông tin', 'Informational': 'Thông tin'}
CSS = """:root{--bg:#fff;--fg:#1c2330;--mu:#5b6575;--bd:#d9dee7;--ac:#1b5fb3;--wn:#8a5a00;--wb:#fff4dc;--ib:#eef4fb;--tr:#0a7a4b}
@media (prefers-color-scheme:dark){:root{--bg:#12161d;--fg:#e4e8ef;--mu:#9aa5b5;--bd:#2d3644;--ac:#7db3f2;--wn:#f2c36b;--wb:#2b2412;--ib:#18212e;--tr:#4fd09a}}
body{background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,'Segoe UI',sans-serif;margin:0;padding:0 16px 48px}
main{max-width:1080px;margin:0 auto}h1{font-size:22px;margin:28px 0 4px}h2{font-size:17px;margin:30px 0 8px;border-bottom:1px solid var(--bd);padding-bottom:4px}
.mu{color:var(--mu)}.box{border:1px solid var(--bd);border-radius:6px;padding:10px 14px;margin:10px 0;background:var(--ib)}.warn{background:var(--wb);border-color:var(--wn);color:var(--fg)}
table{border-collapse:collapse;width:100%;font-size:13.5px;display:block;overflow-x:auto}th,td{border-bottom:1px solid var(--bd);padding:5px 8px;text-align:left;vertical-align:top}th{color:var(--mu);font-weight:600}
code{font:12.5px ui-monospace,Consolas,monospace;word-break:break-all}.dv{white-space:nowrap;color:var(--tr);font-weight:700;border:1px solid var(--tr);border-radius:4px;padding:0 5px;font-size:12px}
.badge{display:inline-block;border-radius:4px;padding:1px 8px;font-size:12.5px;font-weight:600;border:1px solid var(--ac);color:var(--ac)}ul{margin:6px 0 6px 20px;padding:0}"""


def _vt(f): return BC3.vi_tri(f) or '—'


def _ten(f, ten_zap):
    if f['tool'] == 'zap' and f['raw_rule_id'] in ten_zap: return '%s (%s)' % (ten_zap[f['raw_rule_id']], f['raw_rule_id'])
    return BC3.rule_ngan(f)


def phan_tich(R, quet_dir=None, cong_cu_de_xuat=None):
    """Tính mọi thứ báo cáo cần; trả dict (dùng chung cho HTML, JSON và kiểm tra)."""
    DONG = DP.CONG_CU_DONG
    co_tp = DP.do_phu(quet_dir) if quet_dir else None
    if co_tp is not None: chi_tinh, nguon = co_tp['chi_tinh'], 'tệp trong thư mục quét thô'
    else: chi_tinh, nguon = not any(f['tool'] in DONG for f in R['phat_hien']), 'suy từ các phát hiện (không có thư mục quét thô để đối chiếu)'
    m1, m2 = X4.xep_hang_v4(R, dung_trace=not chi_tinh)
    tong_tv = sum(len(m['thanh_vien']) for m in m1 + m2); tv_set = {i for m in m1 + m2 for i in m['thanh_vien']}
    thieu_de_xuat = None
    if cong_cu_de_xuat is not None:
        co = set(co_tp['cong_cu_co']) if co_tp else {f['tool'] for f in R['phat_hien']}
        if 'grype_image' in co: co.add('grype')
        thieu_de_xuat = {'thieu_du_lieu': [c for c in cong_cu_de_xuat if c in CONG_CU_DOC_DUOC and c not in co], 'chua_doc_duoc': [c for c in cong_cu_de_xuat if c not in CONG_CU_DOC_DUOC], 'co_du_lieu': [c for c in cong_cu_de_xuat if c in co]}
    return {'chi_tinh': chi_tinh, 'nguon_che_do': nguon, 'do_phu': co_tp, 'muc_lan1': m1, 'muc_lan2': m2, 'so_phat_hien': len(R['phat_hien']), 'tong_thanh_vien': tong_tv, 'so_phat_hien_duy_nhat': len(tv_set),
            'so_muc_co_trace': sum(1 for m in m1 if m.get('co_trace')), 'thieu_de_xuat': thieu_de_xuat}


def sinh_cu(ket_qua_file, ra_html, quet_tho_dir=None, ten_ung_dung=None, cong_cu_de_xuat=None, top=40):
    R = json.load(open(ket_qua_file, encoding='utf-8'))
    if 'canh' not in R or not R.get('phat_hien') or 'muc_phoi_nhiem_tinh' not in R:
        return {'loi': 'tệp không phải đầu ra truy_vet_v3 (thiếu canh/phat_hien/muc_phoi_nhiem_tinh).'}
    top = max(5, min(int(top), 200))
    A = phan_tich(R, quet_tho_dir, cong_cu_de_xuat); F = {f['finding_id']: f for f in R['phat_hien']}
    ten_zap = BC3.ten_zap_tu_tho(quet_tho_dir); app = ten_ung_dung or R.get('app') or ''
    m1, m2, chi_tinh, dp = A['muc_lan1'], A['muc_lan2'], A['chi_tinh'], A['do_phu']
    o = ['<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Báo cáo truy vết v4%s</title><style>%s</style></head><body><main>' % ((' – ' + E(app)) if app else '', CSS)]
    o.append('<h1>Báo cáo truy vết %s</h1>' % E(app))
    o.append('<p class="mu">Tổng <b data-so="tong_phat_hien">%d</b> phát hiện, chia thành <b data-so="muc_lan1">%d</b> mục ở làn 1 (%s) và <b data-so="muc_lan2">%d</b> mục ở làn 2 (thư viện và cấu hình). Thứ tự do quy tắc cố định, không dùng AI.</p>' % (A['so_phat_hien'], len(m1), 'mã nguồn' if chi_tinh else 'mã nguồn và quét động', len(m2)))
    o.append('<p><span class="badge" data-che-do="%s">%s</span> <span class="mu">(căn cứ: %s)</span></p>' % ('chi_tinh' if chi_tinh else 'co_dong', 'CHỈ QUÉT TĨNH' if chi_tinh else 'CÓ QUÉT ĐỘNG', E(A['nguon_che_do'])))
    if chi_tinh:
        o.append('<div class="box warn"><b>Lần quét này chưa có dữ liệu quét động.</b> Vì vậy báo cáo không có phần truy vết giữa mã nguồn và kết quả quét động, và không xác nhận được lỗi nào bị khai thác thật. Không thấy một lỗi trong dữ liệu này chưa cho biết ứng dụng ít rủi ro; chỉ cho biết các công cụ đã chạy không báo nó. Các cạnh hiển thị bên dưới chỉ là quan hệ tĩnh (thư viện, cấu hình, mã).</div>')
    # độ phủ
    o.append('<h2>Độ phủ của lần quét</h2>')
    if dp is None: o.append('<p class="mu">Không cung cấp thư mục quét thô nên chưa liệt kê được tệp. Công cụ có phát hiện trong dữ liệu: %s.</p>' % E(', '.join('%s (%d)' % kv for kv in sorted(R['theo_cong_cu'].items()))))
    else:
        o.append('<table><tr><th>Nhóm</th><th>Có dữ liệu dùng được</th><th>Công cụ</th></tr>')
        for k, ten in DP.NHOM_TEN.items(): o.append('<tr><td>%s</td><td>%s</td><td>%s</td></tr>' % (E(ten), 'có' if dp['nhom'][k] else '<b>không</b>', E(', '.join(dp['nhom'][k]) or '—')))
        o.append('</table>')
        kd = [t for t in dp['tep'] if not t['dung_duoc']]
        if kd: o.append('<div class="box warn">Tệp có mặt nhưng không dùng được (không tính là có dữ liệu): %s</div>' % E('; '.join('%s: %s' % (t['tep'], t['ly_do']) for t in kd)))
    ds = A['thieu_de_xuat']
    if ds is not None:
        o.append('<h2>Công cụ được đề xuất so với dữ liệu thực tế</h2>')
        o.append('<p>Đề xuất: %s.</p>' % E(', '.join(ds['co_du_lieu'] + ds['thieu_du_lieu'] + ds['chua_doc_duoc']) or '—'))
        if ds['thieu_du_lieu']: o.append('<div class="box warn" data-thieu="%s">Được đề xuất nhưng <b>không thấy dữ liệu</b> trong lần quét này: %s.</div>' % (E(','.join(ds['thieu_du_lieu'])), E(', '.join(ds['thieu_du_lieu']))))
        else: o.append('<p class="mu" data-thieu="">Mọi công cụ được đề xuất mà Nhánh 2 đọc được đều có dữ liệu.</p>')
        if ds['chua_doc_duoc']: o.append('<p class="mu">Nhánh 2 chưa đọc được dữ liệu của: %s.</p>' % E(', '.join(ds['chua_doc_duoc'])))
    # làn 1
    o.append('<h2>Làn 1 – mã nguồn%s</h2>' % ('' if chi_tinh else ' và quét động'))
    o.append('<p class="mu">Xếp theo: %smục có vị trí mã trước, rồi mức phơi nhiễm (heuristic tĩnh M1–M4), rồi độ nghiêm trọng. Hiển thị %d mục đầu trên %d.</p>' % ('' if chi_tinh else 'có truy vết mã↔động trước, rồi ', min(top, len(m1)), len(m1)))
    o.append('<table><tr><th>#</th>%s<th>Công cụ / luật</th><th>Mức</th><th>Vị trí</th><th>Phơi nhiễm</th><th>Số phát hiện</th></tr>' % ('' if chi_tinh else '<th></th>'))
    for i, m in enumerate(m1[:top], 1):
        f = F[m['thanh_vien'][0]]; pn = f.get('muc_phoi_nhiem_tinh') or '—'
        o.append('<tr><td>%d</td>%s<td>%s <code>%s</code></td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%d</td></tr>' % (
            i, '' if chi_tinh else ('<td><span class="dv">TRUY VẾT</span></td>' if m['co_trace'] else '<td></td>'), E(f['tool']), E(_ten(f, ten_zap)), E(SEV_VI.get(f.get('sev'), str(f.get('sev')))), E(_vt(f)), E(BC3.M_TEN.get(pn, pn)), len(m['thanh_vien'])))
    o.append('</table>')
    # truy vết
    if not chi_tinh:
        pairs = [c for c in R['canh'] if c['luat'] == 'V1' and c['nhan'] == 'cung_loi']
        o.append('<h2>Truy vết mã ↔ quét động (cùng lỗi)</h2>')
        if not pairs: o.append('<p class="mu">Có quét động nhưng không có cặp nào được nối là cùng lỗi.</p>')
        else:
            o.append('<p class="mu">%d cặp. Mỗi cặp nối một phát hiện trong mã với một phát hiện quét động ở cùng chỗ và cùng họ lỗi; bằng chứng là nguyên văn từ đồ thị.</p><table><tr><th>Mã</th><th>Quét động</th><th>Bằng chứng</th></tr>' % len(pairs))
            for c in pairs[:60]:
                a, b = F[c['a']], F[c['b']]
                o.append('<tr><td>%s <code>%s</code><br><code>%s</code></td><td>%s <code>%s</code><br><code>%s</code></td><td>%s</td></tr>' % (E(a['tool']), E(_ten(a, ten_zap)), E(_vt(a)), E(b['tool']), E(_ten(b, ten_zap)), E(_vt(b)), E(' | '.join(c.get('bang_chung', [])[:2]))))
            o.append('</table>')
    # làn 2
    o.append('<h2>Làn 2 – thư viện và cấu hình</h2><p class="mu">Thư viện gom theo gói, cấu hình gom theo (công cụ, luật). Hiển thị %d mục đầu trên %d.</p>' % (min(top, len(m2)), len(m2)))
    o.append('<table><tr><th>#</th><th>Mục</th><th>Mức cao nhất</th><th>Số phát hiện</th></tr>')
    for i, m in enumerate(m2[:top], 1): o.append('<tr><td>%d</td><td><code>%s</code></td><td>%s</td><td>%d</td></tr>' % (i, E(m['id']), E(SEV_VI.get(max((F[x].get('sev') for x in m['thanh_vien']), key=lambda s: X4.SEV.get(s, 1)), '—')), len(m['thanh_vien'])))
    o.append('</table>')
    # cạnh
    ce = collections.Counter((c['luat'], c['nhan']) for c in R['canh'])
    o.append('<h2>Quan hệ giữa các phát hiện</h2>')
    if not ce: o.append('<p class="mu">Không có cạnh nào.</p>')
    else:
        o.append('<table><tr><th>Loại</th><th>Nghĩa</th><th>Số cạnh</th></tr>')
        for k, v in sorted(ce.items()): o.append('<tr><td><code>%s / %s</code></td><td>%s</td><td>%d</td></tr>' % (E(k[0]), E(k[1]), E(CANH_Y.get(k, '(chưa có mô tả)')), v))
        o.append('</table>')
    # khoảng trống
    if chi_tinh:
        o.append('<h2>Khoảng trống: họ lỗi nên kiểm thử động</h2><p>Theo danh sách của Nhánh 1 (<code>DONG_GOI_Y</code> trong <code>chon_v6.py</code>), các họ lỗi sau nên được kiểm bằng quét động hoặc review, vì quét tĩnh thường không đủ:</p><ul>')
        for k, vi in HO_DONG: o.append('<li data-ho="%s"><code>%s</code> – %s</li>' % (E(k), E(k), E(vi)))
        o.append('</ul><p class="mu">Để xác nhận lỗi nào khai thác được, cần chạy quét động (nuclei, ZAP) trên bản ứng dụng chạy thử. Nhãn tiếng Việt là bản dịch đề xuất của Claude.</p>')
    o.append('<h2>Giới hạn</h2><ul><li>Nhãn phơi nhiễm M1–M4 là heuristic tĩnh, không phải kết luận khai thác được.</li><li>Thứ hạng đo trên ba ứng dụng thử (DVWA, NodeGoat, VAmPI), chỉ cho lỗi nằm trong mã nguồn; thứ tự làn 2 chưa được đo.</li><li>Cạnh cùng lỗi dựa vào route map và họ lỗi suy ra; có thể sai.</li></ul>')
    o.append('</main></body></html>')
    os.makedirs(os.path.dirname(os.path.abspath(ra_html)), exist_ok=True)
    open(ra_html, 'w', encoding='utf-8', newline='\n').write('\n'.join(o))
    return {'tep': ra_html, 'kich_thuoc_byte': os.path.getsize(ra_html), 'che_do': 'chi_tinh' if chi_tinh else 'co_dong', 'so_phat_hien': A['so_phat_hien'], 'so_muc_lan1': len(m1), 'so_muc_lan2': len(m2), 'so_muc_co_trace': A['so_muc_co_trace'],
            'thieu_de_xuat': ds['thieu_du_lieu'] if ds else None}


def sinh(ket_qua_file, ra_html, quet_tho_dir=None, ten_ung_dung=None, cong_cu_de_xuat=None, top=40):
    """Báo cáo theo MẪU 4 TRANG A4 cố định (bao_cao_mau). Bản cũ giữ ở sinh_cu, không còn được gọi."""
    import bao_cao_mau as BM
    return BM.sinh(ket_qua_file, ra_html, quet_tho_dir, ten_ung_dung, cong_cu_de_xuat)
