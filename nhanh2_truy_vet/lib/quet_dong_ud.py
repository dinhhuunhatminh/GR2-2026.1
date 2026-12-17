# -*- coding: utf-8 -*-
"""Quét ĐỘNG nhiều ứng dụng (bước 24): hồ sơ theo ứng dụng + đăng nhập tài khoản thử.
Ứng dụng hỗ trợ: vampi (token Bearer), dvwa (cookie PHPSESSID + security=low), nodegoat (cookie phiên, có _csrf).
crAPI vẫn dùng đường cũ trong quet_dong.py. Mật khẩu/token/cookie chỉ ở bộ nhớ, KHÔNG ghi ra đâu.
CHÚ Ý TRUNG THỰC: luồng đăng nhập của 3 ứng dụng này mới viết, được thử bằng máy chủ giả; chạy thật lần đầu sẽ cho biết còn sai chỗ nào."""
import http.cookiejar, json, re, secrets, string, urllib.error, urllib.parse, urllib.request

_HOSO_DUNG_SAN = {
    'vampi': {'net': 'http://gr2-vampi:5000', 'host': 'http://localhost:5002', 'mang': 'gr2net_vampi', 'kieu': 'bearer', 'zap': 'api', 'container': 'gr2-vampi'},
    'dvwa': {'net': 'http://gr2-dvwa', 'host': 'http://localhost:4280', 'mang': 'gr2net_dvwa', 'kieu': 'cookie', 'zap': 'web', 'container': 'gr2-dvwa',
             'loai_tru_zap': r'.*(logout|setup|security|phpinfo)\.php.*'},
    'dvna': {'net': 'http://gr2-dvna:9090', 'host': 'http://localhost:9090', 'mang': 'gr2net_dvna', 'kieu': 'cookie', 'zap': 'web', 'container': 'gr2-dvna',
             'loai_tru_zap': r'.*/logout.*'},
    'nodegoat': {'net': 'http://gr2-nodegoat-web:4000', 'host': 'http://localhost:4000', 'mang': 'gr2net_nodegoat', 'kieu': 'cookie', 'zap': 'web', 'container': 'gr2-nodegoat',
                 'loai_tru_zap': r'.*/logout.*'},
}


import os as _os

THU_MUC_HO_SO = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), 'ho_so_ung_dung')
_CAU_HINH = {}      # ten -> cấu hình đã nạp (tệp JSON ngoài code); thắng bản dựng sẵn cùng tên
_DA_NAP = {}        # đường dẫn tệp -> mtime đã nạp
LOI_NAP = {}        # tên tệp -> lỗi (để báo thay vì nuốt)
TRUONG_BAT_BUOC = ('net', 'host', 'mang', 'kieu', 'zap', 'container')


def kiem_ho_so(d):
    """Trả danh sách lỗi (rỗng = hợp lệ)."""
    e = [f'thiếu trường "{k}"' for k in TRUONG_BAT_BUOC if k not in d]
    if d.get('kieu') not in ('cookie', 'bearer', 'khong'): e.append('"kieu" phải là cookie, bearer hoặc khong (app không đăng nhập)')
    if d.get('zap') not in ('web', 'api'): e.append('"zap" phải là web hoặc api')
    if not isinstance(d.get('urls', []), list): e.append('"urls" phải là danh sách')
    dn = d.get('dang_nhap')
    if d.get('kieu') == 'khong' and dn is None: pass          # phiếu 11.2 (A2): app không đăng nhập
    elif dn is None: e.append('thiếu "dang_nhap"')
    else:
        if not isinstance(dn.get('buoc'), list) or not dn['buoc']: e.append('"dang_nhap.buoc" phải là danh sách khác rỗng')
        for i, b in enumerate(dn.get('buoc') or []):
            if not str(b.get('path', '')).startswith('/'): e.append(f'bước {i}: "path" phải bắt đầu bằng "/" (không được đổi máy chủ)')
            if b.get('dang', 'form') not in ('form', 'json', 'get'): e.append(f'bước {i}: "dang" phải là form, json hoặc get')
        if not dn.get('kiem') and d.get('kieu') == 'cookie': e.append('kieu=cookie cần "dang_nhap.kiem" (bước kiểm đăng nhập thành công)')
        elif dn.get('kiem') and not str(dn['kiem'].get('path', '')).startswith('/'): e.append('"kiem.path" phải bắt đầu bằng "/"')
        if d.get('kieu') == 'bearer' and not any(b.get('lay_token') for b in dn.get('buoc') or []): e.append('kieu=bearer cần một bước có "lay_token" (tên trường JSON chứa token)')
    return e


_TEN_THEO_TEP = {}


def nap_cau_hinh():
    """Nạp lại các tệp ho_so_ung_dung/*.json (bỏ tên bắt đầu bằng "_") khi thời gian sửa đổi; tệp lỗi -> ghi vào LOI_NAP, không nạp."""
    if not _os.path.isdir(THU_MUC_HO_SO): return
    thay = False; con = set()
    for f in sorted(_os.listdir(THU_MUC_HO_SO)):
        if not f.lower().endswith('.json') or f.startswith('_'): continue
        p = _os.path.join(THU_MUC_HO_SO, f); con.add(p)
        try: mt = _os.path.getmtime(p)
        except OSError: continue
        if _DA_NAP.get(p) == mt: continue
        thay = True; _DA_NAP[p] = mt
        try:
            d = json.load(open(p, encoding='utf-8')); ten = d.get('ten') or f[:-5]
            er = kiem_ho_so(d)
            if er: LOI_NAP[f] = er; _CAU_HINH.pop(ten, None); continue
            LOI_NAP.pop(f, None); _CAU_HINH[ten] = d; _TEN_THEO_TEP[p] = ten
        except Exception as ex:
            LOI_NAP[f] = ['không đọc được JSON: ' + str(ex)[:120]]
    for p in [x for x in _DA_NAP if x not in con]:
        _DA_NAP.pop(p, None)
        t = _TEN_THEO_TEP.pop(p, None)                           # 16/12 (lỗi lộ ở phiếu 11.3): tệp hồ sơ bị xóa/đổi tên → gỡ khỏi bộ nhớ (trước: còn dùng tới khi khởi động lại)
        if t and t not in _TEN_THEO_TEP.values(): _CAU_HINH.pop(t, None)


class _HoSo(dict):
    """HOSO = bản dựng sẵn + tệp cấu hình ngoài (tệp thắng). Nạp lúc truy cập."""
    def _hop(self):
        nap_cau_hinh(); m = dict(_HOSO_DUNG_SAN)
        for k, v in _CAU_HINH.items(): m[k] = {x: y for x, y in v.items() if x in TRUONG_BAT_BUOC + ('loai_tru_zap', 'agent_soan', 'tu_sinh')}   # 11.12b: giữ cờ ai soạn hồ sơ
        return m
    def get(self, k, d=None): return self._hop().get(k, d)
    def __getitem__(self, k): return self._hop()[k]
    def __contains__(self, k): return k in self._hop()
    def __iter__(self): return iter(self._hop())
    def keys(self): return self._hop().keys()
    def items(self): return self._hop().items()
    def values(self): return self._hop().values()
    def __len__(self): return len(self._hop())


HOSO = _HoSo()

# URL cho nuclei DAST: các trang GET có tham số lấy từ chính giao diện/mã của ứng dụng (như đặc tả OpenAPI của crAPI ở bước 23: công cụ động ĐƯỢC BIẾT trước route)
_URLS_DUNG_SAN = {
    'vampi': ['/books/v1/bookTitle1', '/users/v1/name1', '/users/v1/_debug', '/users/v1', '/books/v1', '/me'],
    'dvwa': ['/vulnerabilities/sqli/?id=1&Submit=Submit', '/vulnerabilities/sqli_blind/?id=1&Submit=Submit', '/vulnerabilities/xss_r/?name=test', '/vulnerabilities/xss_d/?default=English',
             '/vulnerabilities/fi/?page=include.php', '/vulnerabilities/brute/?username=admin&password=password&Login=Login', '/vulnerabilities/csrf/?password_new=test&password_conf=test&Change=Change',
             '/vulnerabilities/open_redirect/source/low.php?redirect=info.php', '/vulnerabilities/weak_id/', '/vulnerabilities/authbypass/', '/vulnerabilities/bac/', '/vulnerabilities/csp/',
             '/vulnerabilities/javascript/', '/vulnerabilities/cryptography/', '/vulnerabilities/exec/', '/vulnerabilities/upload/', '/vulnerabilities/captcha/'],
    'dvna': ['/app/redirect?url=http://example.com', '/app/modifyproduct?id=1', '/app/products', '/app/usersearch', '/app/ping', '/app/calc', '/app/bulkproducts',
             '/app/useredit', '/app/admin', '/app/admin/usersapi', '/resetpw?login=user&token=x', '/forgotpw', '/learn'],
    'nodegoat': ['/allocations/1?threshold=1', '/research?symbol=AAPL', '/learn?url=http://example.com', '/profile', '/contributions', '/memos', '/benefits', '/dashboard'],
}


def urls(ung_dung, base):
    nap_cau_hinh()
    L = _CAU_HINH[ung_dung].get('urls', []) if ung_dung in _CAU_HINH else _URLS_DUNG_SAN[ung_dung]
    return [base.rstrip('/') + u for u in L]


def _opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar


def _doc(op, url, data=None, hdr=None, timeout=30):
    body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
    rq = urllib.request.Request(url, body, hdr or {})
    try:
        with op.open(rq, timeout=timeout) as r: return r.status, r.read().decode('utf-8', 'replace'), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace'), url


def _json_post(url, obj):
    rq = urllib.request.Request(url, json.dumps(obj).encode(), {'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(rq, timeout=30) as r: return r.status, json.loads(r.read().decode() or '{}')
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read().decode() or '{}')
        except Exception: return e.code, {}


def _mk(n=10):
    return 'Aa1!' + ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))


def _token_html(html):
    m = re.search(r'user_token[\'"]\s+value=[\'"]([^\'"]+)[\'"]', html) or re.search(r'name=[\'"]_csrf[\'"]\s+value=[\'"]([^\'"]+)[\'"]', html) or re.search(r'value=[\'"]([^\'"]+)[\'"]\s+name=[\'"]_csrf[\'"]', html)
    return m.group(1) if m else None


def _vampi(host):
    r = secrets.token_hex(4); u = 'vsecops' + r; mk = _mk()
    try: urllib.request.urlopen(host + '/createdb', timeout=60).read()
    except urllib.error.HTTPError: pass
    st, _ = _json_post(host + '/users/v1/register', {'username': u, 'password': mk, 'email': f'{u}@example.com'})
    if st not in (200, 201): raise RuntimeError(f'VAmPI: đăng ký thất bại, mã HTTP {st}')
    st, j = _json_post(host + '/users/v1/login', {'username': u, 'password': mk})
    if st != 200 or not j.get('auth_token'): raise RuntimeError(f'VAmPI: đăng nhập thất bại, mã HTTP {st}')
    return j['auth_token'], u


def _snip(h, n=260):
    """Đoạn chữ ngắn của trang (bỏ thẻ HTML) để chẩn đoán khi đăng nhập lỗi. Không chứa bí mật: chỉ nội dung trang trả về."""
    return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', re.sub(r'(?is)<(script|style).*?</\1>', ' ', h)))[:n]


def _dvwa(host):
    op, jar = _opener()
    st, h, _ = _doc(op, host + '/setup.php')
    t = _token_html(h)
    if not t: raise RuntimeError('DVWA: không thấy user_token ở /setup.php')
    st_s, h_s, _ = _doc(op, host + '/setup.php', {'create_db': 'Create / Reset Database', 'user_token': t})
    chan_doan = f'setup mã {st_s}: ' + _snip(h_s)
    st, h, _ = _doc(op, host + '/login.php'); t = _token_html(h)
    if not t: raise RuntimeError('DVWA: không thấy user_token ở /login.php')
    st, h, url = _doc(op, host + '/login.php', {'username': 'admin', 'password': 'password', 'Login': 'Login', 'user_token': t})
    ck = {c.name: c.value for c in jar}
    if 'PHPSESSID' not in ck: raise RuntimeError('DVWA: không có PHPSESSID sau đăng nhập; ' + chan_doan)
    cookie = f"PHPSESSID={ck['PHPSESSID']}; security=low"
    st, h, url = _doc(op, host + '/vulnerabilities/sqli/', hdr={'Cookie': cookie})
    if st != 200 or 'login.php' in url or 'SQL Injection' not in h: raise RuntimeError(f'DVWA: đăng nhập chưa thành công (mã {st}, url {url[-40:]}); trang: ' + _snip(h) + ' | ' + chan_doan)
    return cookie, 'admin (tài khoản mặc định của DVWA)'


def _nodegoat(host):
    """NodeGoat ở commit ghim: CSRF bị tắt (chú thích 'Fix for A8') nên _csrf có thể rỗng; đăng ký xong trang trả luôn dashboard (không chuyển hướng) nên kiểm bằng GET /dashboard."""
    op, jar = _opener(); r = secrets.token_hex(3); u = 'vsecops' + r; mk = _mk(8)
    st, h, _ = _doc(op, host + '/signup'); t = _token_html(h) or ''
    st, h, url = _doc(op, host + '/signup', {'userName': u, 'firstName': 'Vsecops', 'lastName': r, 'password': mk, 'verify': mk, 'email': f'{u}@example.com', '_csrf': t})
    st, h, url = _doc(op, host + '/dashboard')
    if st != 200 or '/login' in url:
        st, h, _ = _doc(op, host + '/login'); t = _token_html(h) or ''
        _doc(op, host + '/login', {'userName': u, 'password': mk, '_csrf': t})
        st, h, url = _doc(op, host + '/dashboard')
    if st != 200 or '/login' in url: raise RuntimeError(f'NodeGoat: đăng ký/đăng nhập chưa thành công (mã {st})')
    cookie = '; '.join(f'{c.name}={c.value}' for c in jar)
    if not cookie: raise RuntimeError('NodeGoat: không có cookie phiên')
    return cookie, u


def _dvna(host):
    """DVNA (bước 25, app giữ ra): đăng ký tài khoản thử rồi đăng nhập (passport-local, không có token CSRF), kiểm bằng GET /app/products."""
    op, jar = _opener(); r = secrets.token_hex(3); u = 'vsecops' + r; mk = _mk(8)
    _doc(op, host + '/register', {'name': 'Vsecops ' + r, 'username': u, 'email': f'{u}@example.com', 'password': mk, 'cpassword': mk})
    _doc(op, host + '/login', {'username': u, 'password': mk})
    st, h, url = _doc(op, host + '/app/products')
    if st != 200 or '/login' in url: raise RuntimeError(f'DVNA: đăng ký/đăng nhập chưa thành công (mã {st}, url {url[-30:]})')
    cookie = '; '.join(f'{c.name}={c.value}' for c in jar)
    if not cookie: raise RuntimeError('DVNA: không có cookie phiên')
    return cookie, u


def _dang_nhap_cau_hinh(cfg, host):
    """Đăng nhập theo khai báo trong tệp cấu hình (xem ho_so_ung_dung/_mau.json). Chỉ gọi đường dẫn tương đối của host đã được kiểm danh sách cho phép.
    Chuỗi {r} {u} {mk} {email} trong giá trị được thay bằng giá trị ngẫu nhiên sinh lúc chạy (không ghi ra đâu)."""
    if cfg.get('kieu') == 'khong':                            # phiếu 11.2 (A2): không đăng nhập → cookie đánh dấu vô hại (lệnh quét không đổi)
        return 'gr2_khong_dang_nhap=1', '(không đăng nhập)'
    dn = cfg['dang_nhap']; ten = cfg.get('ten', '?'); op, jar = _opener(); r = secrets.token_hex(3); u = 'vsecops' + r; mk = _mk(8)
    ctx = {'r': r, 'u': u, 'mk': mk, 'email': f'{u}@example.com'}
    sub = lambda x: re.sub(r'\{(r|u|mk|email)\}', lambda m: ctx[m.group(1)], x) if isinstance(x, str) else x
    token = None
    for i, b in enumerate(dn['buoc']):
        url = host.rstrip('/') + b['path']; dang = b.get('dang', 'form'); bo = b.get('bo_loi', False)
        try:
            if dang == 'json':
                st, j = _json_post(url, {k: sub(v) for k, v in (b.get('truong') or {}).items()})
                if b.get('lay_token'): token = j.get(b['lay_token']) or token
            else:
                data = {k: sub(v) for k, v in (b.get('truong') or {}).items()} if dang == 'form' else None
                if b.get('lay_token_html'):
                    th = b['lay_token_html']; st0, h0, _ = _doc(op, host.rstrip('/') + th['tu']); t = _token_html(h0)
                    if t is None and not th.get('co_the_rong', False): raise RuntimeError(f'không thấy token HTML ở {th["tu"]}')
                    if data is not None: data[th.get('truong', '_csrf')] = t or ''
                st, _h, _u = _doc(op, url, data)
        except RuntimeError: raise
        except Exception as ex:
            if bo: continue
            raise RuntimeError(f'{ten}: bước {i} ({b["path"]}) lỗi: {str(ex)[:100]}')
        ok = b.get('ma_chap_nhan')
        if ok and st not in ok and not bo: raise RuntimeError(f'{ten}: bước {i} ({b["path"]}) trả mã {st}, mong {ok}')
    k = dn.get('kiem') or {}; extra = dn.get('cookie_them', '')
    ck = '; '.join(f'{c.name}={c.value}' for c in jar)
    ck = (ck + '; ' if ck and extra else ck) + extra
    if cfg['kieu'] == 'bearer':
        if not token: raise RuntimeError(f'{ten}: không lấy được token')
        return token, dn.get('tai_khoan_hien_thi') or u
    st, h, url = _doc(op, host.rstrip('/') + k['path'], hdr={'Cookie': ck} if extra else None)
    if st != k.get('ma', 200) or (k.get('khong_url_chua') and k['khong_url_chua'] in url) or (k.get('chua_chu') and k['chua_chu'] not in h):
        raise RuntimeError(f'{ten}: đăng nhập chưa thành công (mã {st}, url ...{url[-30:]}); trang: ' + _snip(h))
    if not ck: raise RuntimeError(f'{ten}: không có cookie phiên')
    return ck, dn.get('tai_khoan_hien_thi') or u


def lay_xac_thuc(ung_dung, host):
    """Trả (chuỗi_xác_thực, tên_tài_khoản). Bearer: chỉ token. Cookie: 'a=b; c=d'."""
    nap_cau_hinh()
    if ung_dung in _CAU_HINH: return _dang_nhap_cau_hinh(_CAU_HINH[ung_dung], host)
    return {'vampi': _vampi, 'dvwa': _dvwa, 'nodegoat': _nodegoat, 'dvna': _dvna}[ung_dung](host)


def bi_mat_phu(token):
    """Các mảnh nhạy cảm cần xóa riêng (giá trị từng cookie)."""
    out = []
    for kv in token.split(';'):
        v = kv.strip().split('=', 1)[-1]
        if len(v) >= 8 and v != token: out.append(v)
    return out
