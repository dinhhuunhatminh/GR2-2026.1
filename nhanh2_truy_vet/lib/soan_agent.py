# -*- coding: utf-8 -*-
"""Phiếu 11.3 (16/12/2026): gateway giao AGENT (bên gọi tool, ví dụ Claude) soạn phần thiếu — compose (S1), hồ sơ quét động (S2), route bổ sung (S3) —
rồi KIỂM bằng quy tắc cố định trước khi dùng. Agent chỉ soạn cấu hình/dữ liệu đầu vào; lệnh quét vẫn do MCP. Mọi mục ghi nguồn gốc (agent, sha256, kết quả kiểm, mode AAPD)."""
import hashlib, json, os, re, subprocess

MODE = {'compose': 'Code-automated', 'ho_so': 'Code-automated', 'route_bo_sung': 'AI-analyzed'}
CHO_THAY = re.compile(r'\{(r|u|mk|email)\}')


def sha(s):
    return hashlib.sha256(s.encode('utf-8') if isinstance(s, str) else json.dumps(s, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()[:16]


def _trong(p, goc):
    p = os.path.normcase(os.path.realpath(p)); g = os.path.normcase(os.path.realpath(goc))
    return p == g or p.startswith(g.rstrip('\\/') + os.sep)


# ---------------- S1 compose ----------------
def kiem_compose(text, repo, W, compose_dir):
    """Trả (loi, canh_bao). compose_dir: thư mục sẽ đặt tệp (để giải đường dẫn tương đối)."""
    loi, cb = [], []
    try:
        import yaml
        d = yaml.safe_load(text)
    except Exception as e:
        return [f'YAML không đọc được: {str(e)[:120]}'], cb
    if not isinstance(d, dict) or not isinstance(d.get('services'), dict) or not d['services']:
        return ['thiếu "services" (cần ít nhất một dịch vụ)'], cb
    co_cong = False
    for ten, sv in d['services'].items():
        if not isinstance(sv, dict): loi.append(f'dịch vụ {ten}: không phải object'); continue
        for k in ('privileged',):
            if sv.get(k): loi.append(f'dịch vụ {ten}: không được dùng {k}')
        for k in ('network_mode', 'pid', 'ipc', 'userns_mode'):
            if str(sv.get(k, '')).lower() == 'host': loi.append(f'dịch vụ {ten}: không được dùng {k}: host')
        if sv.get('cap_add'): loi.append(f'dịch vụ {ten}: không được dùng cap_add')
        for p in sv.get('ports') or []:
            s = str(p.get('published', '') if isinstance(p, dict) else p)
            hip = (p.get('host_ip') if isinstance(p, dict) else None)
            if isinstance(p, dict):
                if hip not in ('127.0.0.1',): loi.append(f'dịch vụ {ten}: cổng {p} phải có host_ip 127.0.0.1')
                else: co_cong = True
            elif not s.startswith('127.0.0.1:'): loi.append(f'dịch vụ {ten}: cổng "{s}" phải dạng "127.0.0.1:<máy>:<app>"')
            else: co_cong = True
        for v in sv.get('volumes') or []:
            src = v.get('source') if isinstance(v, dict) else str(v).split(':')[0]
            if not src: continue
            if 'docker.sock' in src: loi.append(f'dịch vụ {ten}: không được gắn docker.sock'); continue
            if src.startswith(('.', '/', '~')) or re.match(r'^[A-Za-z]:[\\/]', src):
                ap = os.path.realpath(os.path.join(compose_dir, os.path.expanduser(src)))
                if not (_trong(ap, repo) or _trong(ap, W)): loi.append(f'dịch vụ {ten}: gắn thư mục ngoài repo/thư mục làm việc: {src}')
        b = sv.get('build')
        ctx = b if isinstance(b, str) else (b or {}).get('context') if isinstance(b, dict) else None
        if ctx:
            ap = os.path.realpath(os.path.join(compose_dir, ctx))
            if not (_trong(ap, repo) or _trong(ap, W)): loi.append(f'dịch vụ {ten}: build context ngoài repo: {ctx}')
    if not co_cong: loi.append('không có dịch vụ nào công bố cổng ra máy (cần "127.0.0.1:<máy>:<app>" để quét)')
    return loi, cb


def compose_config_ok(path):
    try:
        r = subprocess.run(['docker', 'compose', '-f', path, 'config', '-q'], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
        return r.returncode == 0, (r.stderr or '')[-300:]
    except Exception as e:
        return False, str(e)[:200]


# ---------------- S2 hồ sơ ----------------
def mat_khau_viet_thang(d):
    """Giá trị trường mật khẩu/token trong bước đăng nhập không dùng chỗ thay ngẫu nhiên → coi là bí mật viết thẳng."""
    out = []
    for b in ((d.get('dang_nhap') or {}).get('buoc') or []):
        for k, v in (b.get('truong') or {}).items():
            if re.search(r'pass|pwd|mat_?khau|secret|token', k, re.I) and isinstance(v, str) and v and not CHO_THAY.search(v): out.append(k)
    return out


def kiem_ho_so(d, kiem_ho_so_goc, cho_phep):
    """Trả (loi, mode). kiem_ho_so_goc: quet_dong_ud.kiem_ho_so; cho_phep: tập host được phép quét (A1 + biến môi trường)."""
    if not isinstance(d, dict): return ['hồ sơ phải là object JSON'], None
    loi = list(kiem_ho_so_goc(d))
    from urllib.parse import urlparse
    h = (urlparse(str(d.get('host', ''))).hostname or '').lower()
    n = (urlparse(str(d.get('net', ''))).hostname or '').lower()
    for k in ('net', 'host', 'mang', 'container'):                     # 11.4 (lỗi lộ _DL3): các trường địa chỉ phải là chuỗi
        if k in d and not isinstance(d[k], str): loi.append(f'"{k}" phải là chuỗi (đang là {type(d[k]).__name__})')
    if h not in ('localhost', '127.0.0.1'): loi.append(f'"host" phải là localhost/127.0.0.1 (đang là {h or "trống"})')
    if n and n not in cho_phep: loi.append(f'host trong "net" ({n}) không phải container đang chạy được phép quét (container dựng từ compose trong thư mục cho phép, hoặc VSECOPS_ALLOWED_TARGETS)')
    for u in d.get('urls') or []:
        if not str(u).startswith('/'): loi.append(f'URL "{u}" phải là đường dẫn tương đối bắt đầu bằng "/"')
    loi += khoa_la_dang_nhap(d)
    mk = mat_khau_viet_thang(d)
    return loi, ('Human-approved' if mk else 'Code-automated')


# 11.17: khóa mà bộ đăng nhập (quet_dong_ud._dang_nhap_cau_hinh) thật sự đọc; khóa khác bị bỏ qua lặng lẽ → báo sớm
KHOA_BUOC = {'path', 'dang', 'truong', 'bo_loi', 'lay_token', 'lay_token_html', 'ma_chap_nhan'}
KHOA_DANG_NHAP = {'buoc', 'kiem', 'cookie_them', 'tai_khoan_hien_thi'}
KHOA_KIEM = {'path', 'ma', 'khong_url_chua', 'chua_chu'}
GOI_Y_KHOA = {'method': '"dang" (form | json | get)', 'json': '"truong" kèm "dang": "json"', 'data': '"truong"', 'body': '"truong"',
              'form': '"truong" kèm "dang": "form"', 'fields': '"truong"', 'params': '"truong"', 'url': '"path"', 'status': '"ma"', 'code': '"ma"'}


def khoa_la_dang_nhap(d):
    dn = d.get('dang_nhap')
    if not isinstance(dn, dict): return []
    e = []
    def la(o, cho, noi):
        for k in o:
            if k.startswith('_') or k in cho: continue
            e.append(f'{noi}: khóa "{k}" không được dùng' + (f', dùng {GOI_Y_KHOA[k]}' if k in GOI_Y_KHOA else f' (khóa hợp lệ: {", ".join(sorted(cho))})'))
    la(dn, KHOA_DANG_NHAP, 'dang_nhap')
    for i, b in enumerate(dn.get('buoc') or []):
        if not isinstance(b, dict): e.append(f'bước {i}: phải là object'); continue
        la(b, KHOA_BUOC, f'bước {i}')
        if b.get('dang', 'form') in ('form', 'json') and not isinstance(b.get('truong'), dict):
            e.append(f'bước {i}: dạng {b.get("dang", "form")} cần "truong" (object tên trường → giá trị, vd {{"username": "{{u}}"}})')
    if isinstance(dn.get('kiem'), dict): la(dn['kiem'], KHOA_KIEM, 'kiem')
    return e


# ---------------- S3 route bổ sung ----------------
def doan_route(route):
    return [x for x in re.split(r'[/{}:]+', route or '') if len(x) >= 3 and not x.isdigit()]


def kiem_route_bo_sung(muc, repo):
    """Trả (hop_le, loai). Mỗi mục hợp lệ được gắn nguon 'agent'."""
    hop, loai = [], []
    if not isinstance(muc, list): return [], [{'muc': muc, 'ly_do': 'phải là danh sách'}]
    for m in muc:
        try:
            f = str(m['file']).lstrip('/\\'); a, b = int(m['line_start']), int(m['line_end']); r = str(m['route'])
        except Exception:
            loai.append({'muc': m, 'ly_do': 'thiếu route/file/line_start/line_end'}); continue
        p = os.path.realpath(os.path.join(repo, f))
        if not _trong(p, repo) or not os.path.isfile(p): loai.append({'muc': m, 'ly_do': f'tệp {f} không có trong repo'}); continue
        L = open(p, encoding='utf-8', errors='replace').read().splitlines()
        if not (1 <= a <= b <= len(L)): loai.append({'muc': m, 'ly_do': f'khoảng dòng {a}-{b} không hợp lệ (tệp có {len(L)} dòng)'}); continue
        doan = '\n'.join(L[a - 1:b])
        ten_ham = re.findall(r'[A-Za-z_][A-Za-z0-9_.]{2,}', str(m.get('ly_do', '')))
        khop = [x for x in doan_route(r) if x in doan] or [x for x in ten_ham if x in doan and len(x) >= 4]
        if not khop: loai.append({'muc': m, 'ly_do': f'trong {f}:{a}-{b} không thấy đoạn nào của route ({", ".join(doan_route(r)) or "không có đoạn"}) hay tên hàm nêu ở ly_do'}); continue
        hop.append({'service': None, 'method': str(m.get('method') or 'ALL').upper(), 'route': r, 'file': f.replace('\\', '/'), 'line_start': a, 'line_end': b,
                    'nguon': 'agent', 'doan_khop': khop[0], 'ly_do_agent': str(m.get('ly_do', ''))[:200]})
    return hop, loai


# ---------------- dựng yêu cầu soạn ----------------
def _doc_dau(repo, ten, n=60):
    p = os.path.join(repo, ten)
    try: return '\n'.join(open(p, encoding='utf-8', errors='replace').read().splitlines()[:n])
    except Exception: return None


def yc_compose(repo, W, loi_truoc=None):
    readme = next((f for f in sorted(os.listdir(repo)) if f.lower().startswith('readme')), None)
    return {'id': 'compose', 'mode': MODE['compose'],
            'muc_dich': 'docker-compose để dựng và bật app của repo này cục bộ cho quét động',
            'nen_doc': [x for x in ('Dockerfile', readme, 'docker-compose.yml') if x and os.path.exists(os.path.join(repo, x))],
            'khuon': 'YAML compose. build: context là đường dẫn TUYỆT ĐỐI tới repo (' + repo + '). Cổng: "127.0.0.1:<cổng máy còn trống>:<cổng app>". '
                     'Thêm dịch vụ phụ (CSDL…) nếu app cần. Biến môi trường để app nghe 0.0.0.0 nếu README/mã yêu cầu. Không privileged, network_mode/pid host, cap_add, docker.sock, mount ngoài repo.',
            'gateway_kiem': 'YAML đọc được; cổng chỉ 127.0.0.1; không quyền đặc biệt; mount trong repo; docker compose config -q; app phản hồi sau khi bật.',
            'tra_loi': 'noi_dung_soan={"compose": "<toàn bộ YAML>"}; không soạn thì da_xem=["soan:compose"]', **({'loi_lan_truoc': loi_truoc} if loi_truoc else {})}


GIA_TRI_MAU = ('Giá trị mẫu của tham số chọn theo ý nghĩa (để công cụ quét nhận ra kiểu lỗi): tham số chứa URL/đích chuyển hướng → "http://example.com"; '
               'id/số → "1"; tên tệp/đường dẫn → tên tệp có thật trong repo (vd README.md); lệnh → lệnh vô hại (vd "echo"); còn lại chuỗi ngắn (vd "abc"). '
               'Không dùng một giá trị chung (vd "test") cho mọi tham số.')
TEN_THAM_SO_URL = re.compile(r'(url|uri|redirect|next|return|target|dest|callback|link|goto)', re.I)   # 11.4: Claude đặt, chưa có nguồn đo


def canh_bao_gia_tri(d):
    """11.4 (S-c): cảnh báo (không chặn) tham số tên gợi ý URL mà giá trị không phải URL."""
    from urllib.parse import urlsplit, parse_qsl
    cb = []
    for u in (d.get('urls') or []) if isinstance(d, dict) else []:
        for k, v in parse_qsl(urlsplit(str(u)).query, keep_blank_values=True):
            if TEN_THAM_SO_URL.search(k) and not v.lower().startswith(('http://', 'https://', '//')):
                cb.append(f'{u}: tham số "{k}" có tên gợi ý URL nhưng giá trị "{v}" không phải URL (nên dùng http://example.com)')
    return cb


def dien_tu_container(d, cts):
    """11.4 (S-b): điền net/mang/container/host còn trống từ container thật của compose. Trả (d_moi, cac_truong_da_dien, loi)."""
    if not isinstance(d, dict): return d, [], []
    trong = [k for k in ('net', 'mang', 'container', 'host') if not str(d.get(k) or '').strip()]
    if not trong: return d, [], []
    cts = [c for c in (cts or []) if c.get('cong_may')]
    if not cts: return d, [], ['không thấy container nào công bố cổng ra máy để điền ' + ', '.join(trong)]
    cong = str(d.get('cong_app') or '').strip()
    if cong:
        chon = [c for c in cts if str(c.get('cong_trong')) == cong]
        if not chon: return d, [], [f'không có container nào có cổng trong {cong} (đang chạy: ' + ', '.join(f"{c['ten']}:{c['cong_trong']}" for c in cts) + ')']
    elif len(cts) == 1: chon = cts
    else: return d, [], ['có nhiều container công bố cổng (' + ', '.join(f"{c['ten']}:{c['cong_trong']}" for c in cts) + '); thêm "cong_app": <cổng trong container của app web> để gateway chọn']
    c = chon[0]; d = dict(d)
    mg = c.get('mang') or ''
    if isinstance(mg, (list, tuple)): mg = mg[0] if mg else ''     # 11.4 (lỗi lộ _DL3): container_cua_compose trả mang dạng danh sách
    gt = {'net': f"http://{c['ten']}:{c['cong_trong']}", 'mang': str(mg), 'container': c['ten'], 'host': f"http://localhost:{c['cong_may']}"}
    for k in trong: d[k] = gt[k]
    return d, trong, []


def khuon_mau_ho_so():
    """11.16: nội dung ho_so_ung_dung/_mau.json gửi kèm yêu cầu soạn (agent ở chat khác không đọc được thư mục server)."""
    try: return json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'ho_so_ung_dung', '_mau.json'), encoding='utf-8'))
    except Exception as e: return {'loi': f'không đọc được _mau.json: {e}'}


def yc_ho_so(ten, repo, goi_y=None, loi_truoc=None, chua_bat=False):
    return {'id': 'ho_so', 'mode': MODE['ho_so'] + ' (Human-approved nếu có mật khẩu viết thẳng)',
            'muc_dich': f'hồ sơ quét động ho_so_ung_dung/{ten}.json: địa chỉ app, cách đăng nhập, URL GET có tham số cho nuclei',
            'nen_doc': ['mã xử lý route/đăng nhập/đăng ký của repo'],
            'khuon_mau': khuon_mau_ho_so(),
            'khuon': 'JSON theo "khuon_mau" (ví dụ đầy đủ + giải thích từng trường ở _ghi_chu; tên khóa phải đúng như khuôn). "ten": "' + ten + '". "host": http://localhost:<cổng máy>; "net": http://<tên container>:<cổng app>; "mang": tên mạng docker; "container": tên container. '
                     '"kieu": cookie | bearer | khong (app không đăng nhập: không cần dang_nhap). Đăng nhập: ưu tiên ĐĂNG KÝ tài khoản thử với {u} {mk} {email} rồi đăng nhập; '
                     'kiem.path là trang chỉ vào được khi đã đăng nhập. "urls": đường dẫn GET có tham số truy vấn lấy từ mã (vd "/search?q=abc", "/go?next=http://example.com"). ' + GIA_TRI_MAU
                     + ' Có thể để trống "net", "mang", "container", "host": gateway điền từ container thật sau khi bật app (nhiều container thì nêu "cong_app": cổng trong container của app web).',
            **({'trang_thai_app': 'app CHƯA bật: chưa biết tên container — để trống net/mang/container/host (gateway điền sau khi bật app)'} if chua_bat else {}),
            'goi_y_tu_gateway': goi_y or {},
            'gateway_kiem': 'đúng lược đồ; host là localhost; host trong net là container đang chạy được phép; đăng nhập thử thành công (sai → tệp đổi tên _loi_*.json, gửi lại lỗi).',
            'tra_loi': 'noi_dung_soan={"ho_so": {<JSON>}}; không soạn thì da_xem=["soan:ho_so"]', **({'loi_lan_truoc': loi_truoc} if loi_truoc else {})}


def yc_route(ten, khong_khop, goi_y_chuoi=None, loai_truoc=None):
    urls = sorted({x['url'] for x in khong_khop if x.get('url')})
    return {'id': 'route_bo_sung', 'mode': MODE['route_bo_sung'],
            'muc_dich': f'{len(urls)} URL có phát hiện động (họ lỗi) không khớp route map: chỉ ra hàm xử lý trong mã để nối phát hiện động về mã (D1, nhãn "agent soạn")',
            'url_can_noi': urls[:40], 'goi_y_theo_chuoi': (goi_y_chuoi or [])[:20],
            'khuon': 'danh sách JSON [{"route": "<URL như trên, có thể thay đoạn biến bằng {x}>", "method": "GET", "file": "<đường dẫn tương đối trong repo>", '
                     '"line_start": n, "line_end": m, "ly_do": "<vì sao: tên hàm/chuỗi định nghĩa route>"}]. Chỉ nêu chỗ đã đọc thấy trong mã; không chắc thì bỏ.',
            'gateway_kiem': 'tệp có trong repo; khoảng dòng hợp lệ; trong khoảng dòng có đoạn của route hoặc tên hàm nêu ở ly_do — không đạt thì loại mục đó.',
            'tra_loi': 'noi_dung_soan={"route_bo_sung": [...]}; không soạn thì da_xem=["soan:route_bo_sung"]', **({'loai_lan_truoc': loai_truoc[:10]} if loai_truoc else {})}


def ghi_nguon(id_, noi_dung, kiem, mode, tep):
    return {'id': id_, 'nguon': 'agent', 'sha256': sha(noi_dung), 'kiem': kiem, 'mode': mode, 'tep': tep}
