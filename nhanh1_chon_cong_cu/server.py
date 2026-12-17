# -*- coding: utf-8 -*-
"""Máy chủ MCP: chọn công cụ bảo mật DevOps có dấu vết (nhánh 1 – bản v8 bước 21, 18 công cụ trên 6 pha DevOps).

Lớp vỏ mỏng: kiểm tra đầu vào, gọi nguyên hàm chon() trong lib/chon_v6.py, trả kết quả + tóm tắt.
Chạy: python server.py   (giao tiếp MCP qua stdio)
"""
import json, math, os, sys, time
from typing import Optional
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'lib'))
import chon_v6 as C                   # noqa: E402  (v8: 19/10/2026, bước 21+22 – 18 công cụ + HCL)
from hcl import MoHinhHCL             # noqa: E402  (bước 22, giữ để đối chiếu)
from hcl_b28 import MoHinhHCLb28      # noqa: E402  (bước 28: HCL đúng bản chất – mặc định)
import pha as PHA                     # noqa: E402
import suy_dien as SD                 # noqa: E402
import doc_repo as DR                 # noqa: E402  (v12: nạp repo, 17/11/2026)
from mcp.server.fastmcp import FastMCP, Context  # noqa: E402
import giao_dien_mcp as GD           # noqa: E402  (10/12: giao diện trong khung chat – MCP Apps)

_CASES_V7 = json.load(open(os.path.join(C.D, 'table_gop_v7.json'), encoding='utf-8'))
MH_HCL = MoHinhHCL(_CASES_V7)
MH_BAYES = C.MoHinh(_CASES_V7)
MH_HCL28 = MoHinhHCLb28()
MH = MH_HCL28  # Mặc định: bảng bước 33b (v11, tệp bang_hcl_b33b.json); 'hcl_v8' và 'bayes' để đối chiếu
ROOTS = [os.path.realpath(p) for p in os.environ.get('VSECOPS_ALLOWED_ROOTS', os.path.realpath(os.path.join(HERE, '..', '..'))).split(os.pathsep) if p]
MO_HINH_MAP = {'hcl': MH_HCL28, 'hcl_v8': MH_HCL, 'bayes': MH_BAYES}
CHKN = json.load(open(os.path.join(C.D, 'cau_hinh_khuyen_nghi.json'), encoding='utf-8'))
NGUON_XS = 'xác suất bắt lỗi (bảng bước 33b, v11): p = (k + κ·μ)/(m + κ) theo ô (ngôn ngữ, công cụ, họ lỗi); k/m đo bằng quét TOÀN REPO 1.020 commit vá thật (994 ca, 2.145 cặp), nhãn y_ham = cảnh báo nằm trong hàm bị vá và khớp CWE; μ(L,t,h) ước lượng từ không gian Two-Stage Calibrated Joint HMLC 3 trục (CVSS/Severity + Phản hồi công cụ + CWE) có co cụm Bayes 2 tầng về tỷ lệ nền công cụ r0(t), κ = 10 (giảm Brier -0.00254, giảm Log-loss -0.01324, tăng AUC +0.0749 có ý nghĩa thống kê 95% so với A0); họ lỗi/ngôn ngữ lấy từ 8.155 ca lỗ hổng (table_gop_v7.json)'
DO_PHU_THAT = ('Lưu ý độ phủ: trên lỗ hổng THẬT của ứng dụng mã nguồn mở (bước 15, 1152 ca), mỗi công cụ quét mã chỉ bắt khoảng 0,4–11% lỗ hổng '
               '(Go ~0,4%, Java ~1%, PHP ~4%, Python 3–9%, JS/TS 3–11%). V nhỏ là bình thường; phần lớn rủi ro cần quét động (Nuclei/ZAP ở pha Test), '
               'kiểm thư viện & container image (OSV-Scanner/Grype/Dockle ở pha Build/Release), kiểm toán cấu hình & runtime (KICS/Trivy/Checkov/Docker Bench ở pha Deploy/Operate) và review thủ công – nhất là phân quyền, xác thực, CSRF, logic nghiệp vụ.')
TEN_MUC = {'it_nhieu': 'ít nhiễu', 'can_bang': 'cân bằng', 'bao_phu_toi_da': 'bao phủ tối đa'}
BANG = json.load(open(os.path.join(C.D, 'bang_chuc_nang_ho_loi.json'), encoding='utf-8'))
DO4 = json.load(open(os.path.join(C.D, 'do_phat_hien_buoc4.json'), encoding='utf-8'))
CHUC_NANG = {
    'dang_nhap': 'Đăng nhập / xác thực (form đăng nhập, SSO/OAuth, MFA, API key)',
    'tai_khoan': 'Quản lý tài khoản (đăng ký, quên/đặt lại mật khẩu, đổi email)',
    'phien_token': 'Phiên / token / JWT (cookie phiên, refresh token, token CSRF)',
    'upload': 'Tải tệp lên từ client',
    'tep': 'Đọc/ghi/tải tệp theo đường dẫn (phục vụ tệp, tải xuống, giải nén)',
    'csdl': 'Truy vấn CSDL / tìm kiếm / lọc dữ liệu',
    'html': 'Hiển thị nội dung người dùng / HTML (template, markdown, bình luận)',
    'api': 'API web (REST, GraphQL, gRPC, WebSocket)',
    'phan_quyen': 'Phân quyền / vai trò (admin, ACL, tách tenant, quyền sở hữu)',
    'url_ngoai': 'Gọi URL ra ngoài / webhook / proxy',
    'du_lieu': 'Xử lý dữ liệu đầu vào phức tạp (XML, YAML, giải tuần tự hóa, ảnh)',
    'thanh_toan': 'Thanh toán (ghi nhận, hiện chưa có dữ liệu rủi ro riêng – bị bỏ qua khi tính)',
}
TEP_SO = ['dockerfile', 'terraform', 'cloudformation', 'k8s', 'gh_actions', 'docker_compose']

mcp = FastMCP('chon-cong-cu-bao-mat', instructions=(
    'Máy chủ chọn công cụ bảo mật DevOps (18 công cụ trên 6 pha CODE, BUILD, TEST, RELEASE, DEPLOY, OPERATE) cho một dự án, có dấu vết giải thích. '
    'TRÌNH TỰ CHÍNH khi người dùng có repo (thư mục đã thêm vào phiên, đường dẫn hoặc link GitHub) và muốn kiểm tra bảo mật hoặc chọn công cụ: '
    '(1) gọi NGAY gateway_chon_cong_cu với duong_dan_repo, thu_muc_trace và các thông tin người dùng đã nói; KHÔNG tự hỏi trước các câu mà gateway sẽ hỏi '
    '(ngân sách, cho phép quét động, tên image, ZAP): thiếu thì gateway tự trả câu hỏi; '
    '(2) hiển thị trinh_bay_md NGUYÊN VĂN, không tóm tắt lại bằng lời của mình; (3) người dùng trả lời thì gọi lại gateway_chon_cong_cu với cùng thu_muc_trace; '
    '(4) gateway ra quyết định A hoặc B thì bước tiếp theo là gateway_truy_vet (server truy-vet-nhanh2-v4) với trace_nhanh1 = <thu_muc_trace>/gateway_trace.json. '
    'thu_muc_trace đặt NGOÀI thư mục repo, mỗi lần chạy một thư mục mới: nếu repo là <X>/src/<tên> thì dùng <X>/nhanh1_<tên>_<lần>. '
    'Không tự điền ngân sách và không tự trả lời câu hỏi của gateway thay người dùng. Các công cụ quét chạy qua Docker, không cần cài riêng trên máy. '
    'CHỈ khi người dùng mô tả dự án bằng lời, không có repo: gọi huong_dan_mo_ta_du_an, hỏi người dùng, rồi gọi chon_cong_cu và trình bày tom_tat. '
    'Không tự bịa số liệu: mọi con số lấy từ kết quả trả về.'))


@mcp.tool()
def huong_dan_mo_ta_du_an() -> dict:
    """Chỉ dùng khi người dùng mô tả dự án bằng lời, KHÔNG có repo; có repo thì gọi thẳng gateway_chon_cong_cu. Trả về các trường cần hỏi người dùng để mô tả dự án, mã chức năng hợp lệ, ngôn ngữ và loại tệp được hỗ trợ."""
    return {
        'truong': {
            'ngon_ngu': 'dict ngôn ngữ → dung lượng mã (KB) hoặc null nếu không biết. Hỗ trợ: ' + ', '.join(C.LANGS),
            'chuc_nang': 'danh sách mã chức năng (xem chuc_nang_hop_le); không biết thì để trống',
            'tep': f'dict: số tệp cấu hình theo loại ({", ".join(TEP_SO)}) và "lockfile": danh sách tên lockfile ([] = khách xác nhận KHÔNG có lockfile; khách chưa nói thì bỏ hẳn khóa lockfile)',
            'ngan_sach_giay': 'thời gian tối đa cho cả bộ công cụ trong pipeline (giây)',
            'bat_buoc': 'công cụ buộc phải có (tên trong danh_muc_cong_cu)',
            'cam': 'công cụ không được dùng',
            'moi_truong_chay': 'true nếu có bản ứng dụng chạy thử (URL) để quét động (Nuclei/ZAP)',
            'so_goi': 'số gói phụ thuộc nếu biết (tùy chọn)',
            'tong_tep': 'tổng số tệp trong repo nếu biết (tùy chọn)',
            'chuc_nang_suy_ra': 'chức năng BẠN tự suy từ lời khách (khách không nói thẳng) – tách khỏi chuc_nang để server gắn nhãn và thử điểm nhạy',
            'framework': 'tên framework khách nhắc, chép nguyên văn (ví dụ Django, Laravel, Express)',
            'thu_vien': 'tên thư viện/công nghệ/dịch vụ khách nhắc, chép nguyên văn (ví dụ Postgres, MoMo, đăng nhập Google, multer)',
            'loai_du_an': 'ung_dung / thu_vien – chỉ điền khi khách nói rõ; để trống thì server suy',
        },
        'quy_tac_cho_tro_ly': [
            'Chỉ điền giá trị khách đã nói. Chức năng bạn tự suy thì đưa vào chuc_nang_suy_ra, không trộn vào chuc_nang. Tên framework/thư viện/dịch vụ khách nhắc thì chép vào framework/thu_vien để server tự suy. Lockfile, Dockerfile, docker-compose, CI, môi trường chạy thử, ngân sách mà khách không nói thì để trống (server sẽ báo điểm nhạy và câu cần hỏi); không đoán theo thông lệ của ngôn ngữ. Trình bày cho khách phần điểm nhạy và các câu cần hỏi lại.',
            'Khi trình bày kết quả, nêu đủ: (1) công cụ theo pha DevOps kèm điểm mạnh/yếu, (2) mức bao phủ V, độ phát hiện phi mã nguồn D và tổng cảnh báo sai dự kiến, (3) khoảng trống lớn nhất kể cả nhóm "khac" (không phân loại được), (4) các giả định và giá trị mặc định đã dùng, (5) ba phương án (ít nhiễu / cân bằng / bao phủ tối đa) và cái giá của từng phương án (bao phủ thêm bao nhiêu, cảnh báo sai thêm bao nhiêu); hỏi khách chịu được bao nhiêu cảnh báo sai nếu họ chưa nói.',
            'Chỉ nêu con số có trong kết quả của công cụ. Nhận xét ngoài dữ liệu phải ghi rõ là ý kiến riêng.'],
        'chuc_nang_hop_le': CHUC_NANG,
        'lockfile_hop_le': sorted(C.LOCK_OK),
        'thu_tu_hoi_goi_y': ['ngôn ngữ + kích thước', 'chức năng chính', 'lockfile / Dockerfile / docker-compose / IaC / CI', 'ngân sách thời gian',
                             'công cụ bắt buộc / cấm', 'có môi trường chạy thử không'],
    }


@mcp.tool()
def danh_muc_cong_cu() -> dict:
    """Danh mục 18 công cụ: pha DevOps, phạm vi áp dụng, cách ước lượng thời gian, độ chính xác cảnh báo và độ phát hiện thực nghiệm."""
    out = {}
    for t, v in C.CAT.items():
        out[t] = {'pha': v['pha'], 'dau_vao': v['dau_vao'], 'pham_vi': v['pham_vi'],
                  'thoi_gian': v['thoi_gian'].get('cach_dung_trong_bo_chon'),
                  'ty_le_canh_bao_dung_mau': v['canh_bao'].get('ty_le_dung_mau'), 'wilson95': v['canh_bao'].get('wilson95'),
                  'nguon_xac_suat_bat_loi': v['nguon_xac_suat_bat_loi'], 'do_phat_hien_buoc4': DO4.get(t)}
    return {'cong_cu': out, 'tong_so_cong_cu': len(out), 'ghi_chu': DO4['_ghi_chu']}


def _kiem_tra(ngon_ngu, chuc_nang, tep, ngan_sach_giay, bat_buoc, cam):
    loi, canh_bao = [], []
    if not isinstance(ngan_sach_giay, (int, float)) or isinstance(ngan_sach_giay, bool) or not math.isfinite(ngan_sach_giay) or ngan_sach_giay <= 0:
        loi.append(f'ngan_sach_giay phải là số > 0 (nhận: {ngan_sach_giay!r})')
    sai_cn = [x for x in chuc_nang if x not in CHUC_NANG]
    if sai_cn: loi.append(f'chức năng không hợp lệ: {sai_cn}. Mã hợp lệ: {list(CHUC_NANG)}')
    for ten, ds in (('bat_buoc', bat_buoc), ('cam', cam)):
        sai = [x for x in ds if x not in C.CAT]
        if sai: loi.append(f'{ten}: công cụ không có trong danh mục: {sai}. Có: {list(C.CAT)}')
    if set(bat_buoc) & set(cam): loi.append(f'công cụ vừa bắt buộc vừa cấm: {sorted(set(bat_buoc) & set(cam))}')
    for L, kb in ngon_ngu.items():
        if kb is not None and (not isinstance(kb, (int, float)) or isinstance(kb, bool) or not math.isfinite(kb) or kb < 0): loi.append(f'dung lượng mã của {L} phải là số ≥ 0 hoặc null')
    la = [L for L in ngon_ngu if L not in C.LANGS]
    if la: canh_bao.append(f'không có công cụ quét mã nguồn cho: {la} (vẫn chọn được công cụ bí mật/thư viện/cấu hình)')
    sai_tep = [k for k in tep if k not in TEP_SO + ['lockfile']]
    if 'lockfile' in tep and not (isinstance(tep['lockfile'], list) and all(isinstance(x, str) for x in tep['lockfile'])):
        loi.append('tep.lockfile phải là danh sách tên tệp, ví dụ ["composer.lock"]'); tep = {**tep, 'lockfile': []}
    sai_so = [k for k in TEP_SO if k in tep and (not isinstance(tep[k], int) or isinstance(tep[k], bool) or tep[k] < 0)]
    if sai_so: loi.append(f'số tệp phải là số nguyên ≥ 0: {sai_so}')
    if sai_tep: loi.append(f'loại tệp không hợp lệ: {sai_tep}. Hợp lệ: {TEP_SO + ["lockfile"]}')
    lf_la = [x for x in tep.get('lockfile', []) if x not in C.LOCK_OK]
    if lf_la: canh_bao.append(f'lockfile không được OSV-Scanner/Grype hỗ trợ (bỏ qua): {lf_la}')
    if not ngon_ngu and not any(tep.get(k) for k in tep): loi.append('mô tả quá ít: cần ít nhất một ngôn ngữ hoặc một tệp cấu hình/lockfile')
    return loi, canh_bao


def _dong_phuong_an(rs, muc):
    d = ['Ba phương án (λ = mức đánh đổi bao phủ lấy cảnh báo sai của công cụ quét mã; ' + NGUON_XS + '):']
    gap = {}
    for ten, x in rs.items():
        lab = TEN_MUC[ten] + (' [đang dùng]' if ten == muc else '')
        if x['khong_kha_thi']: d.append(f'- {lab}: không khả thi'); continue
        k = tuple(sorted(x['chon']))
        if k in gap: d.append(f'- {lab}: giống phương án {gap[k]}'); continue
        gap[k] = TEN_MUC[ten]; tg = x['trace']['tong']
        d.append(f"- {lab} (λ={C.MUC_NHIEU[ten]}): {', '.join(x['chon'])} | V={tg['V']}, D={tg['D_bi_mat_cau_hinh']}, cảnh báo sai ~{tg['canh_bao_sai_du_kien']}, ~{tg['thoi_gian_du_doan_s']} s")
    return d


def _dong_nhan(nhan, dn, hoi, gc):
    TEN = {'khach_noi': 'khách nói', 'suy_ra': 'suy ra theo quy tắc', 'suy_ra_tro_ly': 'trợ lý tự suy', 'mac_dinh': 'giá trị mặc định', 'bo_trong': 'để trống (khách chưa nói)'}
    nhom = {}
    for k, v in nhan.items(): nhom.setdefault(v['nguon'], []).append(k + (f" ({v['quy_tac']})" if v.get('quy_tac') else ''))
    d = ['Nguồn của từng thông tin đầu vào: ' + '; '.join(f"{TEN[n]}: {', '.join(x)}" for n, x in nhom.items())]
    if dn: d.append('Điểm nhạy (giả định nào sai thì bộ công cụ đổi): ' + '; '.join(f"nếu {x['neu']} → thêm {x['them'] or '-'}, bớt {x['bot'] or '-'}" for x in dn))
    else: d.append('Điểm nhạy: đổi các giả định đã thử không làm đổi bộ công cụ.')
    if hoi: d.append('Cần hỏi lại khách: ' + ' | '.join(hoi))
    for g in gc: d.append('Ghi chú suy diễn: ' + g)
    return d


def _tom_tat(r, du_an, rs=None, muc='can_bang', nhan=None, dn=None, hoi=None, gc=None):
    t = r['trace']
    if r['khong_kha_thi']:
        return 'Không khả thi: ' + '; '.join(x['noi_dung'] for x in t['canh_bao'] if x['ma'] == 'khong_kha_thi')
    tg = t['tong']
    dong = [f"Chọn {len(r['chon'])} công cụ, dự kiến {tg['thoi_gian_du_doan_s']} s (đã nhân hệ số an toàn {t['tham_so']['he_so_an_toan']}) / ngân sách {du_an['ngan_sach']} s; "
            f"mức bao phủ rủi ro mã nguồn V={tg['V']}; độ phát hiện phi mã nguồn D={tg['D_bi_mat_cau_hinh']}; cảnh báo sai dự kiến tổng ~{tg['canh_bao_sai_du_kien']}. Theo pha DevOps (dấu + là số đo tốt, dấu - là hạn chế; phân loại +/- là của bộ công cụ, số liệu có nguồn trong dau_vet):"]
    ph = PHA.theo_pha(r['chon'], t, C.CAT, DO4, tuple(du_an['ngon_ngu']))
    da_in = {}
    for p, v in ph.items():
        if isinstance(v, str): dong.append(f"* {p}: {v}"); continue
        dong.append(f"* {p}:")
        for it in v:
            if it['cong_cu'] in da_in:
                dong.append(f"  - {it['cong_cu']}: (đã mô tả ở pha {da_in[it['cong_cu']]}; chỉ chạy 1 lần)"); continue
            da_in[it['cong_cu']] = p
            dong.append(f"  - {it['cong_cu']}: {it.get('vai_tro') or ''}; ~{it['thoi_gian_du_doan_s']} s, cảnh báo sai ~{it['canh_bao_sai_du_kien']}"
                        + (f" ({it['ghi_chu_pha']})" if 'ghi_chu_pha' in it else ''))
            for m in it['diem_manh']: dong.append('      + ' + m['noi_dung'])
            for y in it['diem_yeu']: dong.append('      - ' + y['noi_dung'])
    cn = PHA.chuc_nang_hay_gap_loi(du_an['chuc_nang'], BANG, t.get('khoang_trong', []))
    if cn: dong.append('Chức năng khai báo và họ lỗi hay gặp (nguồn: ' + PHA.NGUON_BANG + '):'); dong.extend(PHA.dong_chuc_nang(cn))
    kt = [k for k in t.get('khoang_trong', []) if k['rui_ro_con_lai'] >= 0.05][:6]
    if kt: dong.append('Khoảng trống rủi ro còn lại (kể cả nhóm "khac" = không phân loại được): ' + '; '.join(f"{k['ho']} ({PHA.pc(k['rui_ro_con_lai'])}, {k['goi_y']}" + (f"; ước lượng {PHA.pc(k['ty_le_ngoai_tam_sast_k3'])} ca kiểu này có bản vá chạm ≥4 tệp/thiết kế (nhãn K3, ngoài tầm SAST theo dòng)" if 'ty_le_ngoai_tam_sast_k3' in k else '') + ')' for k in kt))
    for x in t['canh_bao']: dong.append('Lưu ý: ' + x['noi_dung'])
    dong.append(DO_PHU_THAT)
    ck = [f"{c}: {CHKN[c]['lenh']}" + (f" – {CHKN[c]['loc']}" if 'loc' in CHKN[c] else '') for c in r['chon'] if c in CHKN]
    if ck: dong.append('Cấu hình khuyến nghị cho công cụ đã chọn (' + CHKN['chung_quet_ma'] + '): ' + ' | '.join(ck))
    if rs: dong = _dong_phuong_an(rs, muc) + [f'Chi tiết phương án {TEN_MUC[muc]}:'] + dong
    if nhan is not None: dong += _dong_nhan(nhan, dn or [], hoi or [], gc or [])
    return '\n'.join(dong)


def _o_it_mau(chon, du_an, mh):
    """Luồng F2: ô (ngôn ngữ, công cụ, họ lỗi) có trọng số rủi ro > 0 nhưng < 5 mẫu đo → ước lượng chủ yếu mượn từ ca tương tự."""
    if not hasattr(mh, 'thong_tin'): return []
    w, _ = C.trong_so(du_an, mh); out = []
    for L, wL in w.items():
        for h, wh in wL.items():
            if wh <= 0: continue
            for tl in chon:
                if tl not in C.SAST or L not in C.AP_LANG.get(tl, set()): continue
                info = mh.thong_tin(L, tl, h)
                if info and info['it_mau']:
                    out.append({'ngon_ngu': L, 'cong_cu': tl, 'ho_loi': h, 'trong_so': round(wh, 4), 'so_mau': info['m'], 'p': round(mh.pt(L, tl, h), 4),
                                'nguon_uoc_luong': info['nguon'], 'ho_lang_gieng': [g for g, _ in info['ho_lang_gieng']], 'do_tin_cay': 'thấp'})
    return sorted(out, key=lambda x: -x['trong_so'])


def _dong_bo_sung(ot, cn_thieu):
    d = []
    if ot:
        d.append(f"Ô ít mẫu (< 5 cặp đo, độ tin cậy thấp – xác suất gần với tỷ lệ bắt chung của công cụ): " + '; '.join(
            f"{x['ngon_ngu']}/{x['cong_cu']}/{x['ho_loi']} ({x['so_mau']} mẫu, p={x['p']}, giống: {', '.join(x['ho_lang_gieng'])})" for x in ot[:6]))
    if cn_thieu:
        d.append('Chức năng chưa có dữ liệu rủi ro nên KHÔNG được tính vào V: ' + ', '.join(cn_thieu) + ' – coi là khoảng trống, cần review thủ công (logic thanh toán, kiểm tra số tiền, chống gửi lại).')
    return ('\n' + '\n'.join(d)) if d else ''


LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'log_goi_tool.jsonl')
def _ghi_log(thamso):
    if os.environ.get('MCP_KHONG_GHI_LOG'): return
    try:
        with open(LOG, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'luc': time.strftime('%Y-%m-%d %H:%M:%S'), 'tham_so': thamso}, ensure_ascii=False) + '\n')
    except Exception:
        pass


@mcp.tool()
def chon_cong_cu(ngan_sach_giay: Optional[float] = None, ngon_ngu: Optional[dict] = None, chuc_nang: Optional[list] = None, tep: Optional[dict] = None,
                 bat_buoc: Optional[list] = None, cam: Optional[list] = None, moi_truong_chay: Optional[bool] = None,
                 so_goi: Optional[int] = None, tong_tep: Optional[int] = None, muc_nhieu: str = 'can_bang',
                 framework: Optional[list] = None, thu_vien: Optional[list] = None, chuc_nang_suy_ra: Optional[list] = None,
                 loai_du_an: Optional[str] = None, mo_hinh_xac_suat: str = 'hcl',
                 duong_dan_repo: Optional[str] = None, xu_ly_loi: Optional[dict] = None) -> dict:
    """THUẬT TOÁN CHỌN THÔ. Nếu người dùng có repo (thư mục, đường dẫn hoặc link GitHub) thì KHÔNG dùng tool này: dùng gateway_chon_cong_cu
    (gateway tự đọc repo, kiểm điều kiện chạy, hỏi người dùng, ghi trace cho bước quét). Tool này chỉ dùng khi người dùng mô tả dự án bằng lời, không có repo,
    hoặc khi người dùng yêu cầu đích danh chon_cong_cu.
    Chọn bộ công cụ bảo mật (từ danh mục 18 công cụ trên 6 pha DevOps) cho dự án trong ngân sách thời gian, kèm dấu vết lý do chọn/loại từng công cụ và khoảng trống rủi ro.

    Trả 3 phương án: it_nhieu / can_bang (mặc định) / bao_phu_toi_da; muc_nhieu chọn phương án trình bày chi tiết.
    Tham số mo_hinh_xac_suat: 'hcl' (mặc định, HCL bước 28), 'hcl_v8' (bước 22) hoặc 'bayes' (Beta-Binomial phẳng).
    Đầu vào: chuc_nang = chức năng khách NÓI THẲNG; chuc_nang_suy_ra = chức năng bạn tự suy từ lời khách (tách riêng);
    framework, thu_vien = tên framework/thư viện/công nghệ/dịch vụ khách nhắc, chép nguyên văn (server tự suy ngôn ngữ, chức năng theo bảng quy tắc);
    trường khách không nói thì để trống (KHÔNG đoán lockfile, Dockerfile, docker_compose, moi_truong_chay, ngân sách). Server gắn nhãn nguồn cho từng trường và báo điểm nhạy.

    duong_dan_repo: đường dẫn thư mục repo trên máy (trong vùng cho phép) HOẶC link https://github.com/<chủ>/<repo> (repo công khai, tải nông). Server tự đọc lockfile, Dockerfile, docker-compose, workflow GitHub Actions, ngôn ngữ/KB, số gói, tổng số tệp và kiểm tra tối thiểu. Tệp lỗi (vd Dockerfile rỗng) => trả trạng thái can_xac_nhan, chưa chọn công cụ: HỎI NGƯỜI DÙNG chọn từng tệp rồi gọi lại với xu_ly_loi={tên tệp: 'sua_roi_nap_lai' | 'bo_tep_va_tiep_tuc' | 'toi_xac_nhan_tep_dung'}. Không tự chọn thay người dùng.

    Ví dụ: ngon_ngu={"php": 300}, chuc_nang=["dang_nhap","upload"], tep={"lockfile":["composer.lock"],"dockerfile":1,"docker_compose":1}, ngan_sach_giay=120
    """
    _ghi_log({'ngan_sach_giay': ngan_sach_giay, 'ngon_ngu': ngon_ngu, 'chuc_nang': chuc_nang, 'chuc_nang_suy_ra': chuc_nang_suy_ra, 'framework': framework,
              'thu_vien': thu_vien, 'tep': tep, 'bat_buoc': bat_buoc, 'cam': cam, 'moi_truong_chay': moi_truong_chay, 'so_goi': so_goi,
              'tong_tep': tong_tep, 'muc_nhieu': muc_nhieu, 'loai_du_an': loai_du_an, 'mo_hinh_xac_suat': mo_hinh_xac_suat})
    nap = None
    if duong_dan_repo:
        if xu_ly_loi is not None and not isinstance(xu_ly_loi, dict): return {'loi': ['xu_ly_loi phải là dict {tên tệp: lựa chọn}']}
        try:
            if DR.la_link_github(duong_dan_repo): _ghi_log({'tai_github': duong_dan_repo})
            if DR.la_link_github(duong_dan_repo):
                rp = os.path.realpath(DR.tai_github(duong_dan_repo, os.environ.get('VSECOPS_THU_MUC_TAI', os.path.join(HERE, '_repo_tai_ve'))))
            else:
                rp = os.path.realpath(duong_dan_repo)
            if not (rp.startswith(os.path.realpath(os.environ.get('VSECOPS_THU_MUC_TAI', os.path.join(HERE, '_repo_tai_ve'))) + os.sep) or any(rp == r or rp.startswith(r + os.sep) for r in ROOTS)):
                return {'loi': [f'Đường dẫn ngoài vùng cho phép: {duong_dan_repo}. Vùng cho phép: {ROOTS} (đặt VSECOPS_ALLOWED_ROOTS để thêm).']}
            nap = DR.doc_repo(rp, xu_ly_loi)
        except Exception as e:
            return {'loi': [f'không nạp được repo: {type(e).__name__}: {e}']}
        _ghi_log({'nap_repo': duong_dan_repo, 'trang_thai': nap['trang_thai'], 'xu_ly_loi': xu_ly_loi,
                  'tep_loi': [t['id'] for t in nap.get('tep_loi', [])], 'so_tep_bo': len(nap.get('tep_da_bo', []))})
        if nap['trang_thai'] != 'san_sang': return nap
        ngon_ngu = ngon_ngu if ngon_ngu is not None else (nap['ngon_ngu'] or None)
        tep = {**nap['tep'], **(tep or {})}
        if so_goi is None: so_goi = nap['so_goi']
        if tong_tep is None: tong_tep = nap['tong_tep']
    sai_kieu = []   # kiểm kiểu trước khi suy diễn (luồng F7; sửa sau kiểm độc lập bước 28)
    if ngon_ngu is not None and not isinstance(ngon_ngu, dict): sai_kieu.append(f'ngon_ngu phải là dict ngôn ngữ → KB, ví dụ {{"python": 300}} (nhận: {type(ngon_ngu).__name__})')
    for ten, v in (('chuc_nang', chuc_nang), ('chuc_nang_suy_ra', chuc_nang_suy_ra), ('bat_buoc', bat_buoc), ('cam', cam), ('framework', framework), ('thu_vien', thu_vien)):
        if v is not None and not isinstance(v, list): sai_kieu.append(f'{ten} phải là danh sách, ví dụ ["csdl"] (nhận: {type(v).__name__})')
    if tep is not None and not isinstance(tep, dict): sai_kieu.append(f'tep phải là dict (nhận: {type(tep).__name__})')
    if sai_kieu: return {'loi': sai_kieu, 'goi_y': 'Gọi huong_dan_mo_ta_du_an để xem định dạng hợp lệ.'}
    try:
        du_an, nhan, hoi, gc = SD.suy_dien({'ngon_ngu': ngon_ngu, 'chuc_nang': chuc_nang, 'chuc_nang_suy_ra': chuc_nang_suy_ra, 'framework': framework,
                                            'thu_vien': thu_vien, 'tep': tep, 'ngan_sach': ngan_sach_giay, 'bat_buoc': bat_buoc, 'cam': cam,
                                            'moi_truong_chay': moi_truong_chay, 'so_goi': so_goi, 'tong_tep': tong_tep, 'loai_du_an': loai_du_an}, C.LANGS, C.CO_VUA_KB)
        if ngan_sach_giay is None:
            return {'can_hoi_lai': hoi, 'nhan_dau_vao': nhan, 'ghi_chu_suy_dien': gc, 'loi': ['thiếu ngân sách thời gian – hỏi khách, không tự đặt']}
        loi, cb = _kiem_tra(du_an['ngon_ngu'], du_an['chuc_nang'], du_an['tep'], ngan_sach_giay, du_an['bat_buoc'], du_an['cam'])
        if muc_nhieu not in C.MUC_NHIEU: loi = loi + [f'muc_nhieu không hợp lệ: {muc_nhieu}. Chọn một trong {list(C.MUC_NHIEU)}']
        if mo_hinh_xac_suat not in MO_HINH_MAP: loi = loi + [f'mo_hinh_xac_suat không hợp lệ: {mo_hinh_xac_suat}. Chọn một trong {list(MO_HINH_MAP)}']
        if loi: return {'loi': loi, 'can_hoi_lai': hoi, 'nhan_dau_vao': nhan, 'goi_y': 'Gọi huong_dan_mo_ta_du_an để xem giá trị hợp lệ.'}
        mh_use = MO_HINH_MAP[mo_hinh_xac_suat]
        chuc_nang = du_an['chuc_nang']
        t0 = time.perf_counter(); rs = C.chon_3_phuong_an(du_an, mh_use); ms = round((time.perf_counter() - t0) * 1000, 1)
        r = rs[muc_nhieu]; t = r['trace']
        ot = [] if r['khong_kha_thi'] else _o_it_mau(r['chon'], du_an, mh_use)
        cn_thieu = [x for x in (du_an.get('chuc_nang') or []) if x == 'thanh_toan']
        rong = ''
        if r['khong_kha_thi'] and du_an.get('bat_buoc'):   # luồng F4: nêu tên công cụ gây xung đột
            tgb = {x: round(C.du_doan_tg(x, du_an, 1.3)[0], 1) for x in du_an['bat_buoc'] if x in C.CAT}
            rong = f"Xung đột: công cụ bắt buộc {', '.join(f'{x} (~{v} s)' for x, v in tgb.items())} cần tổng {round(sum(tgb.values()), 1)} s > ngân sách {ngan_sach_giay} s. Tăng ngân sách hoặc bỏ yêu cầu bắt buộc.\n"
        if not r['khong_kha_thi'] and not r['chon']:   # luồng F3: không công cụ nào vừa ngân sách
            tgs = sorted((C.du_doan_tg(x, du_an, 1.3)[0], x) for x in C.CAT if C.ap_dung(x, du_an)[0] and x != 'syft')
            rong = (f"KHÔNG chọn được công cụ nào: ngân sách {ngan_sach_giay} s nhỏ hơn thời gian của công cụ rẻ nhất áp dụng được "
                    f"({tgs[0][1]} ~{round(tgs[0][0], 1)} s, đã × 1.3). Các dòng 'chưa có công cụ' theo pha bên dưới là do ngân sách, không phải do danh mục.\n") if tgs else ''
        dn = [] if r['khong_kha_thi'] else SD.diem_nhay(du_an, nhan, lambda d: C.chon(json.loads(json.dumps(d)), mh_use, lam=C.MUC_NHIEU[muc_nhieu])['chon'])
        hoi = SD.cau_hoi_tu_diem_nhay(dn, hoi)
        pa = {ten: (None if x['khong_kha_thi'] else {'chon': x['chon'], 'lam': C.MUC_NHIEU[ten], 'V': x['trace']['tong']['V'], 'D_bi_mat_cau_hinh': x['trace']['tong']['D_bi_mat_cau_hinh'], 'canh_bao_sai_du_kien': x['trace']['tong']['canh_bao_sai_du_kien'], 'thoi_gian_du_doan_s': x['trace']['tong']['thoi_gian_du_doan_s']}) for ten, x in rs.items()}
        kq = {'chon': r['chon'], 'kha_thi': not r['khong_kha_thi'], 'muc_nhieu': muc_nhieu, 'mo_hinh_xac_suat': mo_hinh_xac_suat, 'phuong_an': pa, 'nguon_xac_suat': t['nguon']['xac_suat'], 'tom_tat': rong + _tom_tat(r, du_an, rs, muc_nhieu, nhan, dn, hoi, gc) + _dong_bo_sung(ot, cn_thieu), 'nhan_dau_vao': nhan, 'diem_nhay': dn, 'can_hoi_lai': hoi, 'ghi_chu_suy_dien': gc,
                'canh_bao_dau_vao': cb, 'canh_bao': t['canh_bao'], 'khoang_trong': t.get('khoang_trong', []),
                'chuc_nang_hay_gap_loi': PHA.chuc_nang_hay_gap_loi(chuc_nang, BANG, t.get('khoang_trong', [])),
                'theo_pha_devops': (PHA.theo_pha(r['chon'], t, C.CAT, DO4, tuple(du_an['ngon_ngu'])) if not r['khong_kha_thi'] else None),
                'dau_vet': t, 'thoi_gian_tinh_ms': ms,
                'cau_hinh_khuyen_nghi': {c: CHKN[c] for c in r['chon'] if c in CHKN}, 'luu_y_do_phu': DO_PHU_THAT, 'phien_ban_bo_chon': 12, 'bang_xac_suat': 'hcl_b33b (1.020 commit, 2.145 cặp y_ham, Two-Stage Calibrated Joint HMLC 3 trục κ=10)',
                'o_it_mau': ot, 'chuc_nang_chua_co_du_lieu': cn_thieu}
        if nap: kq['nap_repo'] = {k: nap[k] for k in ('goc', 'tep', 'ngon_ngu', 'so_goi', 'tong_tep', 'tep_phat_hien', 'tep_da_bo', 'tac_dong_khi_bo', 'nhan_nguon', 'thu_muc_bo_qua', 'ghi_chu', 'lua_chon_da_ap')}
        return kq
    except Exception as e:
        return {'loi': [f'lỗi nội bộ: {type(e).__name__}: {e}'], 'goi_y': 'Báo lại đầu vào này để sửa.'}



# ---------------- Decision gateway (PHIEU_GATEWAY.md, 07/12/2026) ----------------
import gateway as GW                  # noqa: E402
import build_image as BI              # noqa: E402  (phiếu 11.18)


def _mo_trang(duong_dan):
    """(10/12) Mở trang HTML bằng trình duyệt mặc định trên máy người dùng (chỉ Windows, chỉ khi không đặt VSECOPS_KHONG_MO_TRANG).
    Lỗi khi mở không làm hỏng lượt gateway. Trả True nếu đã gửi lệnh mở."""
    if os.name != 'nt' or os.environ.get('VSECOPS_KHONG_MO_TRANG'): return False
    try: os.startfile(duong_dan); return True
    except Exception: return False


def _mo_mot_lan(duong_dan, mo=None):
    """Mở trang nếu CHƯA từng mở (đánh dấu bằng tệp <trang>.da_mo cạnh trang); trả True nếu lần này đã mở."""
    dau = duong_dan + '.da_mo'
    if os.path.exists(dau): return False
    if (mo or _mo_trang)(duong_dan):
        try: open(dau, 'w').close()
        except Exception: pass
        return True
    return False


UI_N1 = 'ui://chon-cong-cu-bao-mat/gateway'


@mcp.resource(UI_N1, name='giao_dien_gateway_nhanh1', description='Giao diện trong khung chat: cây quyết định gateway Nhánh 1 (dựng từ gateway_trace.json)', mime_type=GD.MIME)
def _giao_dien_n1() -> str:
    return GD.trang('Gateway Nhánh 1', {'gateway': GD.chuyen_mau(open(GW.MAU_VIEW, encoding='utf-8').read())})


@mcp.tool(meta=GD.meta_tool(UI_N1))
def gateway_chon_cong_cu(thu_muc_trace: str, ngan_sach_giay: Optional[float] = None, duong_dan_repo: Optional[str] = None,
                         ngon_ngu: Optional[dict] = None, chuc_nang: Optional[list] = None, tep: Optional[dict] = None,
                         bat_buoc: Optional[list] = None, cam: Optional[list] = None, moi_truong_chay: Optional[bool] = None,
                         so_goi: Optional[int] = None, tong_tep: Optional[int] = None, muc_nhieu: str = 'can_bang',
                         framework: Optional[list] = None, thu_vien: Optional[list] = None, chuc_nang_suy_ra: Optional[list] = None,
                         loai_du_an: Optional[str] = None, mo_hinh_xac_suat: str = 'hcl', xu_ly_loi: Optional[dict] = None,
                         ten_image: Optional[list] = None, cho_phep_quet_dong: Optional[bool] = None,
                         zap_gioi_han_giay: Optional[int] = None, da_xem: Optional[list] = None, nguon_ngan_sach: Optional[str] = None, build_image: Optional[bool] = None, ctx: Context = None) -> dict:
    """ĐIỂM VÀO BẮT BUỘC (bước 1/2) khi người dùng muốn quét / kiểm tra bảo mật một repo: gọi tool này trước; khi quyết định là A hoặc B, gọi tiếp gateway_truy_vet (server truy-vet) với trace_nhanh1=<thu_muc_trace>/gateway_trace.json. Câu hỏi của gateway: hỏi lại người dùng, không tự trả lời. Khi người dùng có repo (thư mục đã thêm vào phiên, đường dẫn, link GitHub) và muốn kiểm tra bảo mật / chọn công cụ: gọi tool này NGAY, kể cả khi chưa có ngân sách (gateway sẽ tự hỏi). thu_muc_trace đặt ngoài repo, ví dụ <X>/nhanh1_<tên>_<lần> khi repo là <X>/src/<tên>. Decision gateway trước khi quét: phân tích repo, kiểm điều kiện từng công cụ, chạy thuật toán chọn (như chon_cong_cu),
    chạy thử lại khi cần (công cụ bị loại vì ngân sách; công cụ Nhánh 2 chưa chạy được) và trả các câu hỏi cho người dùng.

    HIỂN THỊ trinh_bay_md NGUYÊN VĂN cho người dùng (khuôn cố định 5 phần), chỉ thêm nhận xét riêng SAU nó và ghi rõ là nhận xét.
    Không tự trả lời câu hỏi thay người dùng. Khi người dùng trả lời hoặc muốn bắt buộc / bỏ công cụ, gọi lại tool này với CÙNG thu_muc_trace
    và tham số mới: bat_buoc, cam (danh sách đầy đủ, không phải phần thêm), ten_image, cho_phep_quet_dong, zap_gioi_han_giay,
    da_xem (mã câu hỏi người dùng chọn giữ nguyên: 'quet_dong', 'image', 'r7', 'r2:<công cụ>'). Mỗi lần gọi thêm một lượt vào
    <thu_muc_trace>/gateway_trace.json và dựng lại <thu_muc_trace>/gateway_view.html. Cây quyết định HIỆN NGAY TRONG KHUNG CHAT (giao diện MCP) dưới mỗi lời gọi.
    Các tham số còn lại giống chon_cong_cu. Tool này KHÔNG chạy quét.
    nguon_ngan_sach (phiếu 11.5): "nguoi_dung" CHỈ khi người dùng nói con số ngân sách; "uy_quyen" CHỈ khi người dùng nói rõ để agent tự chọn
    (gateway ghi ⚠️ ủy quyền). Thiếu nguồn → gateway hỏi (C). Không khai "nguoi_dung" cho con số agent tự chọn.
    build_image=true (phiếu 11.18): trả lời câu hỏi image bằng lựa chọn build — gateway build image từ Dockerfile ở gốc repo ở nền; giữ build_image=true ở các lần gọi sau,
    gọi lại để xem tiến độ; xong thì ten_image tự điền. Build lỗi: build lại bằng da_xem=[..., "build_lai:<n>"] như câu hỏi ghi.
    """
    tm = os.path.realpath(thu_muc_trace)
    if not any(tm == r or tm.startswith(r + os.sep) for r in ROOTS):
        return {'loi': [f'thu_muc_trace ngoài vùng cho phép: {thu_muc_trace}. Vùng cho phép: {ROOTS}']}
    for ten, v in (('ten_image', ten_image), ('da_xem', da_xem)):
        if v is not None and not isinstance(v, list): return {'loi': [f'{ten} phải là danh sách']}
    bi = None                                                           # phiếu 11.18: build image ở nền
    if build_image and not ten_image and duong_dan_repo:
        bi = BI.xu_ly(tm, os.path.realpath(duong_dan_repo), da_xem or [])
        if bi.get('tt') == 'xong': ten_image = [bi['ten']]
    if moi_truong_chay is None and cho_phep_quet_dong is True: moi_truong_chay = True   # 10/12 khuya: cho phép quét động (app đang chạy) ⇒ có môi trường chạy thử
    ts = {'ngan_sach_giay': ngan_sach_giay, 'duong_dan_repo': duong_dan_repo, 'ngon_ngu': ngon_ngu, 'chuc_nang': chuc_nang, 'tep': tep,
          'bat_buoc': sorted(bat_buoc or []), 'cam': sorted(cam or []), 'moi_truong_chay': moi_truong_chay, 'muc_nhieu': muc_nhieu,
          'ten_image': ten_image, 'cho_phep_quet_dong': cho_phep_quet_dong, 'zap_gioi_han_giay': zap_gioi_han_giay, 'da_xem': sorted(da_xem or []), 'nguon_ngan_sach': nguon_ngan_sach,
          'build_image': build_image, '_build': bi, '_co_dockerfile': BI.co_dockerfile(os.path.realpath(duong_dan_repo)) if duong_dan_repo else False}
    truoc_tr = GW.doc(tm)
    if truoc_tr and truoc_tr.get('repo') != (duong_dan_repo or '(mô tả tay)'):
        return {'loi': [f"thu_muc_trace đang dùng cho repo khác ({truoc_tr.get('repo')}); chọn thư mục khác"]}
    cam_eff = list(cam or []) + ([t for t in GW.KN['dong'] if t not in (cam or [])] if cho_phep_quet_dong is False else [])
    kq = chon_cong_cu(ngan_sach_giay=ngan_sach_giay, ngon_ngu=ngon_ngu, chuc_nang=chuc_nang, tep=tep, bat_buoc=bat_buoc, cam=cam_eff or None,
                      moi_truong_chay=moi_truong_chay, so_goi=so_goi, tong_tep=tong_tep, muc_nhieu=muc_nhieu, framework=framework, thu_vien=thu_vien,
                      chuc_nang_suy_ra=chuc_nang_suy_ra, loai_du_an=loai_du_an, mo_hinh_xac_suat=mo_hinh_xac_suat,
                      duong_dan_repo=duong_dan_repo, xu_ly_loi=xu_ly_loi)
    mh = MO_HINH_MAP.get(mo_hinh_xac_suat, MH); lam = C.MUC_NHIEU.get(muc_nhieu, C.MUC_NHIEU['can_bang'])

    def chon_thu(bb_them, cam_them):
        du = json.loads(json.dumps(kq['dau_vet']['dau_vao']))
        du['bat_buoc'] = list(du.get('bat_buoc') or []) + [t for t in bb_them if t not in (du.get('bat_buoc') or [])]
        du['cam'] = [t for t in list(du.get('cam') or []) + list(cam_them) if t not in du['bat_buoc']]
        r = C.chon(du, mh, lam=lam)
        return {'chon': r['chon'], 'khong_kha_thi': r['khong_kha_thi'], 'tong': r['trace'].get('tong'),
                'ly_do': '; '.join(x['noi_dung'] for x in r['trace']['canh_bao'] if x['ma'] == 'khong_kha_thi')}

    truoc = truoc_tr['luot'][-1] if truoc_tr else None
    luot_so = truoc['luot'] + 1 if truoc else 1
    try:
        luot = GW.xay_luot(kq, ts, chon_thu, luot_so, truoc)
        p, v = GW.ghi(tm, luot, duong_dan_repo or '(mô tả tay)')
    except Exception as e:
        return {'loi': [f'lỗi gateway: {type(e).__name__}: {e}'], 'ket_qua_chon_cong_cu': kq}
    ten_repo = os.path.basename(os.path.normpath(duong_dan_repo)) if duong_dan_repo else 'dự án mô tả tay'
    co_ui = GD.client_co_ui(ctx)                               # 10/12 khuya: host có MCP Apps → cây hiện trong khung chat, không mở trình duyệt
    da_mo = _mo_mot_lan(v, _mo_trang) if (not co_ui or os.environ.get('VSECOPS_MO_TRANG') == 'luon') else False
    try: open(os.path.join(HERE, 'log_goi_tool.jsonl'), 'a', encoding='utf-8').write(json.dumps({'t': time.strftime('%Y-%m-%dT%H:%M:%S'), 'tool': 'gateway_chon_cong_cu/giao_dien', 'co_ui': co_ui, 'da_mo_trinh_duyet': da_mo, **GD.mo_ta_client(ctx)}, ensure_ascii=False) + '\n')
    except Exception: pass
    tra = {'trinh_bay_md': GW.trinh_bay_md(luot, ten_repo, v), 'quyet_dinh': luot['quyet_dinh'], 'cau_hoi': luot['cau_hoi'], 'luot': luot_so,
           'tep_trace': p, 'trang_xem': v, 'da_hien_trong_chat': co_ui, 'da_mo_trang_xem': da_mo, 'chon': luot['chon'],
           'chi_dan': 'Hiển thị trinh_bay_md nguyên văn.'
                      + (' Cây quyết định đã hiện ngay dưới lời gọi tool này (giao diện MCP dựng từ trace): KHÔNG viết lại bảng hay số liệu bằng lời; nhận xét riêng (nếu có) ngắn và ghi rõ là nhận xét.' if co_ui else '')
                      + (' Trang theo dõi đã được mở trong trình duyệt của người dùng (tự làm mới mỗi 3 giây); báo người dùng một câu.' if da_mo else '')
                      + ' Chi tiết đầy đủ của thuật toán (theo pha, điểm mạnh/yếu, ba phương án) có trong tệp trace và trang xem.'}
    return GD.ket_qua(tra, {'ten': 'gateway', 'du_lieu': GD.gon(GW.doc(tm)), 'mac_dinh': 'gateway'})


@mcp.prompt()
def phong_van_du_an() -> str:
    """Kịch bản hỏi người dùng để mô tả dự án trước khi chọn công cụ."""
    return ('Hãy giúp tôi chọn công cụ bảo mật cho dự án. Trước tiên gọi huong_dan_mo_ta_du_an. Sau đó hỏi tôi lần lượt, mỗi lần một câu ngắn: '
            '1) ngôn ngữ và kích thước mã; 2) các chức năng chính (đối chiếu với mã chức năng hợp lệ, hỏi lại nếu không chắc); '
            '3) có lockfile, Dockerfile, docker-compose, Terraform/CloudFormation/K8s, GitHub Actions không; 4) ngân sách thời gian quét trong pipeline; '
            '5) công cụ bắt buộc hoặc bị cấm; 6) có bản chạy thử để quét động không. '
            'Rồi gọi chon_cong_cu và trình bày: công cụ được chọn theo 6 pha DevOps + lý do, công cụ bị loại đáng chú ý + lý do, khoảng trống cần review thủ công.')


# Phiếu 11.15: gateway là đường vào bắt buộc; tool lẻ chỉ mở khi GR2_MO_TOOL_LE=1 (gỡ lỗi)
TOOL_CONG_KHAI = {'gateway_chon_cong_cu'}
if os.environ.get('GR2_MO_TOOL_LE') != '1':
    for _t in [x.name for x in mcp._tool_manager.list_tools()]:
        if _t not in TOOL_CONG_KHAI: mcp.remove_tool(_t)

if __name__ == '__main__':
    mcp.run()
