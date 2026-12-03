# -*- coding: utf-8 -*-
"""Phiếu 6.1: lập kế hoạch LUỒNG (không chạy gì). Trả luồng đề xuất + lý do + câu hỏi cho người dùng + chuỗi lệnh gọi tool hiện có.
Luồng: '1' (chỉ có mã), '2' (có app chạy), '3' (quét sâu định kỳ), 'chung' (một chuỗi cố định, không rẽ nhánh; dùng để so sánh)."""
import json, os
import quet_dong_ud as UD

BO_QUA = {'node_modules', '.git', 'vendor', 'dist', 'build', '__pycache__', '.venv', 'venv'}
NGON_NGU = {'.php': 'php', '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.ts': 'typescript', '.py': 'python', '.java': 'java', '.go': 'go'}
LUONG = ('1', '2', '3', 'chung')
NGAN_SACH_MAC_DINH = 900  # giây; theo phiếu 6.1 (khớp ngân sách đã dùng ở Nhánh 1)
ZAP_FULL_GIAY = 3300      # đã đo 02-03/12/2026: ZAP đầy đủ NodeGoat xong sau 2696 giây
# Phiếu 8.5. Nhãn trung thực: 'đã đo' = có đáp án (phiếu 7.1); 'chỉ kiểm nhất quán' = đếm bằng grep trên repo ngoài, không có đáp án.
ROUTE_MAP_HO_TRO = {'javascript': 'tự sinh được (Express; đã đo trên NodeGoat, DVNA)', 'typescript': 'tự sinh được (Express/TS; chưa đo trên repo có đáp án); mở rộng gọi hàm chưa hỗ trợ TS',
                    'python': 'tự sinh được (Flask/FastAPI/Django/OpenAPI; đã đo trên VAmPI)', 'php': 'tự sinh thô (tệp = route; đã đo trên DVWA, nhiều route thừa)',
                    'java': 'tự sinh được (Spring; chỉ kiểm nhất quán)', 'go': 'tự sinh được (net/http, gin, echo...; chỉ kiểm nhất quán)'}
MO_RONG_GOI_HAM_NGON_NGU = ('javascript', 'python')   # tu_gan_route chỉ phân tích .js/.py/.php; PHP không có lợi (phiếu 8.2: thêm 135 mục nhiễu ở DVWA)



def phat_hien(repo, toi_da=30000):
    ngon, dockerfile, compose, lock, n = {}, 0, 0, [], 0
    for r, ds, fs in os.walk(repo):
        ds[:] = [d for d in ds if d not in BO_QUA]
        for f in fs:
            n += 1
            if n > toi_da: break
            e = os.path.splitext(f)[1].lower()
            if e in NGON_NGU: ngon[NGON_NGU[e]] = ngon.get(NGON_NGU[e], 0) + 1
            fl = f.lower()
            if fl == 'dockerfile' or fl.startswith('dockerfile.'): dockerfile += 1
            if fl in ('docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml'): compose += 1
            if fl in ('package-lock.json', 'yarn.lock', 'composer.lock', 'requirements.txt', 'pipfile.lock', 'poetry.lock', 'go.sum', 'pom.xml'): lock.append(f)
    ng = dict(sorted(ngon.items(), key=lambda x: -x[1])); chinh = next(iter(ng), None)
    return {'ngon_ngu': ng, 'ngon_ngu_chinh': chinh, 'route_map_tu_sinh': ROUTE_MAP_HO_TRO.get(chinh, 'chưa hỗ trợ' if chinh else 'không có mã nhận dạng được'),
            'dockerfile': dockerfile, 'docker_compose': compose, 'lockfile': sorted(set(lock)), 'so_tep_da_dem': min(n, toi_da)}


def de_xuat(co_app_chay, co_thoi_gian_ranh):
    """Trả (luồng, lý do, độ tin cậy, câu hỏi). Quy tắc cố định, không AI."""
    cau_hoi = []
    if co_app_chay is None: cau_hoi.append('Dự án có ứng dụng đang chạy ở môi trường thử (có địa chỉ và cách đăng nhập) không?')
    if co_app_chay is not False and co_thoi_gian_ranh is None: cau_hoi.append('Có thể chạy một lượt quét sâu định kỳ ngoài ngân sách CI (ZAP đầy đủ, khoảng 45 phút) không?')
    if co_app_chay is False: return '1', 'không có app chạy: chỉ quét tĩnh + truy vết giữa các công cụ tĩnh', 'cao', cau_hoi
    if co_app_chay is None: return '1', 'chưa biết app có chạy không: đề xuất luồng an toàn nhất (chỉ mã) cho tới khi có câu trả lời', 'thap', cau_hoi
    if co_thoi_gian_ranh: return '3', 'có app chạy và có thời gian rảnh: thêm ZAP đầy đủ', 'cao', cau_hoi
    if co_thoi_gian_ranh is False: return '2', 'có app chạy, không có thời gian rảnh: quét động nhanh (nuclei + ZAP baseline nếu app web)', 'cao', cau_hoi
    return '2', 'có app chạy; chưa biết có thời gian rảnh không: đề xuất luồng 2 (nhanh) cho tới khi có câu trả lời', 'trung bình', cau_hoi


def ke_hoach(repo, ra, luong, ung_dung=None, ngan_sach=None, openapi_spec=None, route_map=None, ngon_chinh=None):
    hs = UD.HOSO.get(ung_dung) if ung_dung else None
    dong = luong in ('2', '3', 'chung')
    ghi_chu = []
    ra = ra.rstrip('\\/')
    sep = '\\' if '\\' in ra else '/'
    q = ra + sep + 'quet'
    B = []
    B.append({'tool': 'chon-cong-cu-bao-mat.chon_cong_cu', 'tham_so': {'duong_dan_repo': repo, 'ngan_sach_giay': ngan_sach or NGAN_SACH_MAC_DINH, 'moi_truong_chay': bool(dong)}, 'ghi_chu': 'Chép nguyên kết quả `chon` ra tệp; các bước sau dùng danh sách này (chỉ công cụ chay_quet_tinh hỗ trợ).'})
    B.append({'tool': 'truy-vet-nhanh2-v4.chay_quet_tinh', 'tham_so': {'repo_path': repo, 'ra_dir': q, 'cong_cu': '<các công cụ quét tĩnh trong `chon`, bỏ công cụ chay_quet_tinh chưa hỗ trợ>', 'xac_nhan': True, 'timeout_moi_cong_cu_giay': 2400}, 'ghi_chu': 'Hỏi tiến độ bằng trang_thai_job. Không dùng luật semgrep tự viết (rules_dir) trong các luồng chuẩn.'})
    if dong:
        if not hs:
            ghi_chu.append(('Ứng dụng "%s" chưa có hồ sơ quét động: chưa lập được bước quét động. Hai cách: (1) tạo tệp mcp_truy_vet_v4/ho_so_ung_dung/%s.json theo mẫu _mau.json (địa chỉ trong mạng Docker, địa chỉ từ máy chủ, kiểu đăng nhập, các bước đăng nhập, URL cho nuclei): KHÔNG cần khởi động lại MCP; (2) sửa quet_dong_ud.py (cần khởi động lại). Cả hai host phải nằm trong biến môi trường VSECOPS_ALLOWED_TARGETS (sửa cấu hình MCP). Hỏi người dùng: kiểu đăng nhập, địa chỉ, URL có tham số.' % (ung_dung, ung_dung)) if ung_dung else 'Chưa cho tên ứng dụng (ung_dung): chưa lập được bước quét động.')
            if UD.LOI_NAP: ghi_chu.append('Có tệp hồ sơ lỗi, không nạp được: %s' % json.dumps(UD.LOI_NAP, ensure_ascii=False))
        else:
            B.append({'tool': 'truy-vet-nhanh2-v4.chay_ung_dung', 'tham_so': {'compose_file': '<đường dẫn compose của app>', 'hanh_dong': 'len', 'xac_nhan': True}, 'ghi_chu': 'Bỏ qua nếu app đã chạy (hanh_dong=trang_thai để kiểm). Luồng chung luôn thử bước này.'})
            B.append({'tool': 'truy-vet-nhanh2-v4.chay_quet_dong', 'tham_so': {'ra_dir': q, 'ung_dung': ung_dung, 'cong_cu': ['nuclei', 'docker_bench'], 'xac_nhan': True}, 'ghi_chu': 'Tự đăng nhập theo hồ sơ app.'})
            web = hs['zap'] == 'web'
            if luong in ('2', 'chung'):
                if web: B.append({'tool': 'truy-vet-nhanh2-v4.chay_quet_dong', 'tham_so': {'ra_dir': q, 'ung_dung': ung_dung, 'cong_cu': ['zap_baseline'], 'zap_timeout_giay': 600, 'timeout_moi_cong_cu_giay': 900, 'xac_nhan': True}, 'ghi_chu': 'ZAP baseline ~70 giây (đo trên NodeGoat).'})
                else: ghi_chu.append('App API (%s): chưa có ZAP baseline cho API; luồng này không có ZAP.' % ung_dung)
            if luong == '3':
                t = {'ra_dir': q, 'ung_dung': ung_dung, 'cong_cu': ['zap'], 'bat_zap': True, 'zap_timeout_giay': ZAP_FULL_GIAY, 'timeout_moi_cong_cu_giay': ZAP_FULL_GIAY + 200, 'xac_nhan': True}
                if not web: t['openapi_spec'] = openapi_spec or '<đường dẫn OpenAPI JSON của app>'
                else:
                    t['zap_ajax'] = '<đặt True nếu người dùng xác nhận điều hướng dựng bằng JavaScript; mặc định False>'
                    ghi_chu.append('ZAP spider AJAX (zap_ajax=True): đo trên DVNA (liên kết dựng bằng JavaScript): không -j ZAP chạm 1/13 URL của hồ sơ, có -j chạm 13/13, nhưng lần có -j vượt 1200 giây (hết giờ, không có báo cáo); giữ zap_timeout_giay=%d. Chỉ một app, nội mẫu.' % ZAP_FULL_GIAY)
                B.append({'tool': 'truy-vet-nhanh2-v4.chay_quet_dong', 'tham_so': t, 'ghi_chu': 'ZAP đầy đủ NodeGoat đo được 2696 giây; ZAP chủ động làm đổi dữ liệu app (có thể treo app: chạy_ung_dung xuong rồi len). Thay cho baseline (cùng tên tệp zap_web.json), không chạy cả hai.'})
    tv = {'quet_tho_dir': q, 'ra_file': ra + sep + 'ket_qua_truy_vet.json', 'repo_path': repo}
    if ung_dung: tv['mot_dich_vu'] = ung_dung
    if dong:
        if route_map: tv['route_map'] = route_map
        else:
            rm = ra + sep + 'route_map.json'; mr = ngon_chinh in MO_RONG_GOI_HAM_NGON_NGU
            B.append({'tool': 'truy-vet-nhanh2-v4.tao_route_map', 'tham_so': {'repo_path': repo, 'ra_file': rm, 'khung': 'auto', 'ten_dich_vu': ung_dung or None, 'mo_rong_goi_ham': mr},
                      'ghi_chu': 'Tự sinh route map (hỗ trợ: %s). Hỏi trang_thai_job; kiểm vài route với mã trước khi dùng. mo_rong_goi_ham=%s: %s' % (ROUTE_MAP_HO_TRO.get(ngon_chinh, 'ngôn ngữ chính chưa hỗ trợ: route map có thể rỗng, khi đó L1 không hoạt động'),
                      mr, 'mở rộng xuống hàm được gọi (đo trên 4 app, phiếu 8.2: độ phủ vị trí lỗi tăng ở NodeGoat/VAmPI, L1 tăng 1 mục ở 1/4 app).' if mr else 'tắt (PHP: phiếu 8.2 thêm 135 mục nhiễu ở DVWA không lợi; ngôn ngữ khác chưa hỗ trợ).')})
            tv['route_map'] = rm
    B.append({'tool': 'truy-vet-nhanh2-v4.truy_vet', 'tham_so': tv, 'ghi_chu': 'Chạy nền; trang_thai_job để lấy tóm tắt.'})
    return B, ghi_chu


def lap_ke_hoach(repo_path, ra_dir=None, luong=None, co_app_chay=None, co_thoi_gian_ranh=None, ung_dung=None, ngan_sach_giay=None, openapi_spec=None, route_map=None):
    ph = phat_hien(repo_path)
    if luong is not None and luong not in LUONG: return {'loi': 'luong phải là một trong %s' % (LUONG,)}
    d_luong, ly_do, tin_cay, cau_hoi = de_xuat(co_app_chay, co_thoi_gian_ranh)
    ep = luong is not None
    chon = luong if ep else d_luong
    if not ra_dir: cau_hoi.append('Thư mục ghi kết quả (ra_dir)?')
    if chon in ('2', '3', 'chung') and not ung_dung: cau_hoi.append('Tên ứng dụng để chọn hồ sơ quét động (dvwa, nodegoat, vampi hoặc app mới cần hồ sơ)?')
    hs_ = UD.HOSO.get(ung_dung) if ung_dung else None
    loai = 'chi_ma' if chon == '1' else (('web' if hs_['zap'] == 'web' else 'api') if hs_ else 'chua_co_ho_so')
    if chon == '3' and loai == 'web': cau_hoi.append('Giao diện/liên kết của app có dựng bằng JavaScript phía trình duyệt (SPA, Markdown/template dựng ở client) không? Nếu có, nên bật zap_ajax (đo trên DVNA: 1/13 → 13/13 URL được ZAP chạm).')
    r = {'loai_du_an': loai, 'phat_hien': ph, 'luong_de_xuat': d_luong, 'ly_do': ly_do, 'do_tin_cay': tin_cay, 'luong_ap_dung': chon, 'duoc_ep_boi_nguoi_goi': ep,
         'cau_hoi_cho_nguoi_dung': cau_hoi,
         'mo_ta_luong': {'1': 'nhanh trong CI: chỉ mã (quét tĩnh + truy vết tĩnh)', '2': 'có app chạy: thêm quét động nhanh (nuclei, docker_bench, ZAP baseline nếu web)', '3': 'quét sâu định kỳ: luồng 2 nhưng ZAP đầy đủ thay baseline',
                         'chung': 'luồng dùng chung (đối chứng): một chuỗi cố định cho mọi điều kiện, luôn thử bước động'}[chon]}
    r['tuy_chon'] = [{'tool': 'truy-vet-nhanh2-v4.chay_quet_tinh', 'tham_so': {'rules_dir': '<thư mục luật semgrep riêng của dự án>'},
                      'ghi_chu': 'KHÔNG mặc định. Luật tự viết riêng cho dự án là phần duy nhất làm tăng số mục bắt tĩnh ở luồng riêng so với luồng chung (phiếu 8.3: bỏ hết luật thì bằng luồng chung ở 3/3 app có luật; đóng góp +1..+3 mục). Nhưng đo nội mẫu: luật viết sau khi biết đáp án; chưa biết chuyển sang dự án khác được bao nhiêu.'}]
    if ra_dir:
        B, gc = ke_hoach(repo_path, ra_dir, chon, ung_dung, ngan_sach_giay, openapi_spec, route_map, ph.get('ngon_ngu_chinh'))
        r['buoc'] = B; r['ghi_chu'] = gc
    return r
