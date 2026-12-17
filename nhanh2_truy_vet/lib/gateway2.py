# -*- coding: utf-8 -*-
"""Decision gateway cho Nhánh 2 (phiếu 10.1, 08/12/2026).

Mỗi lần gọi: đọc trạng thái lượt trước trong <thu_muc_lam_viec>/gateway2_trace.json, đi tiếp các bước tự chạy được
(G1 nhận biết dự án, G2 route map, G3 quét tĩnh, G5 truy vết, G6 báo cáo), dừng ở chỗ cần người quyết (G4 quét động),
ghi trace + trang xem, trả văn bản chat theo khuôn cố định (3 ký hiệu ❓ ⚠️ ⏭️).
Các hàm tool của server được truyền vào qua dict F (không import server để tránh vòng lặp). Không sửa lõi truy vết.
"""
import json, os, re, subprocess, time

import luong as LG
import truy_vet_dong as TVD
import route_chuoi as RCH
import tu_sinh_ung_dung as TSU
import soan_agent as SA


class _Dung(Exception):
    """Phiếu 11.3: dừng bước tự soạn ở lượt này (chờ agent soạn / người duyệt), không phải lỗi."""

D = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
MAU_VIEW = os.path.join(D, 'gateway2_view_mau.html')
TEN_BUOC = {'G0': 'Đầu vào', 'G1': 'Nhận biết dự án', 'G2': 'Route map', 'G3': 'Quét tĩnh', 'G4': 'Quét động', 'G5': 'Truy vết', 'G6': 'Báo cáo'}
KY_HIEU = {'cho': '❓', 'canh_bao': '⚠️', 'bo': '⏭️'}
QD_TEN = {'R': 'ĐANG CHẠY', 'C': 'HỎI NGƯỜI', 'A': 'XONG ĐỦ', 'B': 'XONG MỘT PHẦN', 'D': 'DỪNG'}
DONG = ('nuclei', 'docker_bench', 'zap')
ROUTE_HO_TRO = {'express', 'flask', 'fastapi', 'django', 'php', 'spring', 'go'}
SPA = ('react', 'react-dom', 'vue', '@angular/core', 'angular', 'svelte', 'next', 'nuxt', 'ember-source', 'backbone')
BO_QUA = {'node_modules', '.git', 'vendor', 'dist', 'build', '__pycache__', '.venv', 'venv', 'test', 'tests'}
CHO_TOI_DA_GIAY = 50          # chờ tại chỗ các job ngắn (route map, truy vết); job dài thì trả "đang chạy"
TIMEOUT_TINH = 2400           # như lap_ke_hoach_luong (CodeQL cần lâu)
ZAP_GIAY = 1200               # mặc định của chay_quet_dong (ZAP_GIAY_MAC_DINH)


# ---------------- G1: nhận biết dự án (quy tắc, không AI) ----------------
def _doc(p, n=400_000):
    try:
        with open(p, encoding='utf-8', errors='replace') as f: return f.read(n)
    except Exception: return ''


def _tep(repo, sau=3):
    goc = repo.rstrip('/\\').count(os.sep)
    for r, ds, fs in os.walk(repo):
        ds[:] = [d for d in ds if d not in BO_QUA]
        if r.count(os.sep) - goc >= sau: ds[:] = []
        for f in fs: yield os.path.join(r, f)


CLIENT_DIR = ('public', 'static', 'assets', 'client', 'frontend', 'web', 'www', 'js', 'src/app', 'app/assets')
SETUP_TEP = re.compile(r'^(setup|install|installer|reset[_-]?db|init[_-]?db|create[_-]?db|set-up-database|setup[_-]?db)\.(php|py|sh|rb|js)$', re.I)
SETUP_README = re.compile(r'(reset|set ?up|setup|create|initiali[sz]e)\s+(the\s+)?(database|db)\b', re.I)
JS_GOI = re.compile(r'\bfetch\s*\(|XMLHttpRequest|\$\.(ajax|get|post|getJSON)\s*\(|axios\.')
JS_THU_VIEN = re.compile(r'^(jquery|bootstrap|angular|react|vue|lodash|underscore|backbone|d3|chart|moment|popper|mode-|ace|codemirror|highlight|prism|require|modernizr|handlebars)', re.I)
JS_DUNG = re.compile(r'\.innerHTML\s*=|createElement\(\s*[\'"]a[\'"]|insertAdjacentHTML|\.append\(|\.html\(')


def _tham_so(ten, gia_tri, ly_do, tin_cay):
    return {'ten': ten, 'gia_tri': gia_tri, 'ly_do': ly_do, 'tin_cay': tin_cay}


def _dem_dich_vu_build(repo):
    """Số dịch vụ docker compose có 'build:' (dựng từ mã trong repo). Trả (số, tệp)."""
    tot, tep = 0, None
    for p in _tep(repo, 4):
        b = os.path.basename(p).lower()
        if not re.match(r'^(docker-)?compose[\w.-]*\.ya?ml$', b): continue
        txt = _doc(p); n = 0
        try:
            import yaml
            d = yaml.safe_load(txt) or {}
            ctx = set()
            for v in (d.get('services') or {}).values():
                if isinstance(v, dict) and 'build' in v:
                    bd = v['build']; ctx.add(os.path.normpath(bd.get('context', '.') if isinstance(bd, dict) else str(bd)))
            n = len(ctx)                                        # v2: cùng ngữ cảnh build = cùng mã (VAmPI secure/vulnerable)
        except Exception:
            # không có PyYAML: vẫn gộp theo ngữ cảnh build (giá trị sau 'build:'); dạng khối (không có giá trị) đếm riêng từng cái
            vals = re.findall(r'^\s{1,6}build\s*:[ \t]*([^\s#]*)', txt, re.M)
            n = len({os.path.normpath(v.strip('"\'')) for v in vals if v}) + sum(1 for v in vals if not v)
        if n > tot: tot, tep = n, os.path.relpath(p, repo).replace('\\', '/')
    df = set()
    for p in _tep(repo, 4):
        if os.path.basename(p).lower().startswith('dockerfile'):
            dd = os.path.dirname(p)
            if dd != repo.rstrip('/\\') and any(os.path.exists(os.path.join(dd, m)) for m in ('package.json', 'requirements.txt', 'pom.xml', 'build.gradle', 'go.mod', 'Gemfile', 'composer.json', 'pyproject.toml')):
                df.add(dd)
    if len(df) > tot: tot, tep = len(df), f'{len(df)} thư mục con có Dockerfile và tệp phụ thuộc riêng'   # v2: kiểu crAPI services/*
    return tot, tep


def nhan_biet(repo, ung_dung, HOSO):
    """G1 (phiếu 10.2): nhận đặc điểm dự án bằng QUY TẮC, mỗi tham số có độ tin cậy 'chắc' hoặc 'suy đoán'."""
    ph = LG.phat_hien(repo)
    npm, py, khac = set(), set(), {}
    openapi, mau_html, rb, setup_tep, js_client = [], 0, 0, [], []
    for p in _tep(repo, 4):
        b = os.path.basename(p).lower(); rel = os.path.relpath(p, repo).replace('\\', '/')
        if b == 'package.json':
            try:
                j = json.loads(_doc(p)); npm |= set((j.get('dependencies') or {})) | set((j.get('devDependencies') or {}))
            except Exception: pass
        elif b.startswith('requirements') and b.endswith(('.txt', '.in')) or b in ('pyproject.toml', 'pipfile', 'setup.py'):
            for dong in _doc(p).splitlines():
                m = re.match(r'\s*([A-Za-z0-9_.\-]+)', dong)
                if m and not dong.strip().startswith('#'): py.add(m.group(1).lower())
        elif b in ('pom.xml', 'build.gradle', 'build.gradle.kts'): khac['spring'] = khac.get('spring') or ('spring-boot' in _doc(p) or 'springframework' in _doc(p))
        elif b == 'go.mod': khac['go'] = True
        elif b == 'gemfile': khac['rails'] = khac.get('rails') or bool(re.search(r"gem\s+['\"]rails['\"]", _doc(p)))
        if b.endswith('.rb'): rb += 1
        if re.match(r'.*(openapi|swagger).*\.(json|ya?ml)$', b) and 'node_modules' not in rel: openapi.append(rel)
        if b.endswith(('.html', '.ejs', '.hbs', '.jinja2', '.j2', '.twig', '.pug', '.jade', '.erb', '.jsp', '.gohtml', '.tmpl')): mau_html += 1
        if SETUP_TEP.match(b) and b != 'setup.py': setup_tep.append(rel)   # v2: setup.py là tệp đóng gói Python
    for p in _tep(repo, 12):                                   # v2: JS phía trình duyệt có thể nằm sâu (WebGoat: 8–10 cấp)
        rel = os.path.relpath(p, repo).replace('\\', '/'); b = os.path.basename(p).lower()
        if not b.endswith('.js') or b.endswith('.min.js') or JS_THU_VIEN.search(b) or re.search(r'/(libs?|vendor|plugins|third[_-]?party)/', '/' + rel.lower()): continue
        if not any(('/' + d + '/') in ('/' + rel) for d in CLIENT_DIR): continue
        t = _doc(p, 200_000)
        if JS_GOI.search(t) and JS_DUNG.search(t): js_client.append(rel)
    readme_setup = False
    for b in os.listdir(repo):
        if b.lower().startswith('readme') and SETUP_README.search(_doc(os.path.join(repo, b))): readme_setup = True
    lc = ph.get('ngon_ngu_chinh')
    if rb and rb > max(ph['ngon_ngu'].values() or [0]): lc = 'ruby'
    kh, qt = [], {}
    if 'express' in npm: kh.append('express'); qt['express'] = '"express" trong package.json'
    for k in ('flask', 'fastapi', 'django', 'aiohttp'):
        if k in py: kh.append(k); qt[k] = f'"{k}" trong requirements/pyproject'
    if lc == 'php': kh.append('php'); qt['php'] = 'PHP là ngôn ngữ chiếm nhiều tệp nhất'
    if khac.get('spring'): kh.append('spring'); qt['spring'] = 'Spring trong pom/gradle'
    if khac.get('go'): kh.append('go'); qt['go'] = 'có go.mod'
    if khac.get('rails'): kh.append('rails'); qt['rails'] = '"rails" trong Gemfile'
    tc_fw = 'chắc' if any(k != 'php' for k in kh) else ('suy đoán' if kh else 'suy đoán')
    spa = sorted(x for x in npm if x in SPA)
    hs = HOSO.get(ung_dung) if ung_dung else None
    if hs:                                                                   # 11.12 (H1): ghi đúng ai soạn hồ sơ
        ai_soan, tc_kieu = (('agent soạn, gateway đã kiểm lược đồ/đăng nhập', 'suy đoán') if hs.get('agent_soan') else
                            ('gateway tự soạn theo quy tắc', 'suy đoán') if hs.get('tu_sinh') else ('người cấu hình', 'chắc'))
        kieu, nguon_kieu = hs['zap'], f'hồ sơ quét động "{ung_dung}" ({ai_soan}) ghi zap={hs["zap"]}'
    elif openapi and mau_html == 0 and lc != 'php': kieu, nguon_kieu, tc_kieu = 'api', 'có đặc tả OpenAPI và không có tệp mẫu giao diện', 'suy đoán'
    else: kieu, nguon_kieu, tc_kieu = 'web', ('có tệp mẫu giao diện' if mau_html else 'mặc định web (không thấy dấu hiệu API thuần)'), 'suy đoán'
    ho_tro = [k for k in kh if k in ROUTE_HO_TRO] + (['openapi'] if openapi else [])
    mo_rong = lc in LG.MO_RONG_GOI_HAM_NGON_NGU
    spec_json = [x for x in openapi if x.endswith('.json')]
    spec_yaml = [x for x in openapi if not x.endswith('.json')]
    # điều hướng dựng bằng JS
    if spa: dh, dh_ly, dh_tc = 'có', 'thư viện dựng giao diện phía trình duyệt trong package.json: ' + ', '.join(spa), 'chắc'
    elif js_client: dh, dh_ly, dh_tc = 'có', f'{len(js_client)} tệp JS phía trình duyệt vừa gọi máy chủ (fetch/XHR/ajax) vừa dựng HTML, ví dụ ' + ', '.join(js_client[:3]), 'suy đoán'
    else: dh, dh_ly, dh_tc = 'không', 'không thấy thư viện SPA hay JS phía trình duyệt tự dựng nội dung', 'suy đoán'
    if kieu == 'api': zap_che_do = 'api'
    elif dh == 'có': zap_che_do = 'web + ajax'
    else: zap_che_do = 'web'
    n_build, tep_compose = _dem_dich_vu_build(repo)
    nhieu_dv = n_build >= 2
    can_tl = bool(setup_tep or readme_setup)
    ts = [
        _tham_so('khung route map', 'auto', 'tự nhận khung trong mã (route_auto)' + ('' if ho_tro else f"; khung {', '.join(kh) or 'không nhận ra'} chưa được hỗ trợ → L1, D1 = 0"), 'chắc'),
        _tham_so('mở rộng gọi hàm', 'bật' if mo_rong else 'tắt', f'ngôn ngữ chính {lc}: ' + ('JS/Python có lợi (phiếu 8.2)' if mo_rong else 'không phải JS/Python (phiếu 8.2)'), 'chắc'),
        _tham_so('kiểu app', kieu, nguon_kieu, tc_kieu),
        _tham_so('điều hướng dựng bằng JS', dh, dh_ly, dh_tc),
        _tham_so('chế độ ZAP (nếu chạy ZAP)', zap_che_do, 'theo kiểu app và điều hướng JS', 'chắc' if (tc_kieu == 'chắc' and (kieu == 'api' or dh_tc == 'chắc')) else 'suy đoán'),
        _tham_so('OpenAPI', ('JSON: ' + ', '.join(spec_json)) if spec_json else (('chỉ YAML: ' + ', '.join(spec_yaml) + ' → tự chuyển sang JSON khi cần ZAP api-scan') if spec_yaml else 'không có'), 'tên tệp openapi/swagger', 'chắc'),
        _tham_so('cần thiết lập app trước', 'có' if can_tl else 'không thấy dấu hiệu', ('tệp ' + ', '.join(setup_tep[:3]) if setup_tep else '') + (('; ' if setup_tep else '') + 'README nhắc tạo/reset CSDL' if readme_setup else '') or 'không có tệp setup/install/reset-db, README không nhắc', 'suy đoán'),
        _tham_so('nhiều dịch vụ', 'có' if nhieu_dv else 'không', f'{n_build} dịch vụ docker compose dựng từ mã' + (f' ({tep_compose})' if tep_compose else ''), 'suy đoán'),
    ]
    return {'ngon_ngu': ph['ngon_ngu'], 'ngon_ngu_chinh': lc, 'framework': kh, 'quy_tac_framework': qt, 'tin_cay_framework': tc_fw, 'openapi': openapi, 'tep_mau_giao_dien': mau_html,
            'thu_vien_spa': spa, 'js_client': js_client[:10], 'dieu_huong_js': dh, 'tin_cay_dieu_huong_js': dh_tc, 'kieu_app': kieu, 'nguon_kieu_app': nguon_kieu, 'tin_cay_kieu_app': tc_kieu,
            'dockerfile': ph['dockerfile'], 'docker_compose': ph['docker_compose'], 'co_ho_so': bool(hs), 'route_ho_tro': ho_tro, 'mo_rong_goi_ham': mo_rong,
            'zap_che_do': zap_che_do, 'openapi_json': spec_json, 'openapi_yaml': spec_yaml, 'can_thiet_lap': can_tl, 'tep_setup': setup_tep, 'nhieu_dich_vu': nhieu_dv,
            'so_dich_vu_build': n_build, 'tham_so': ts}


def chuyen_openapi_json(repo, rel, W):
    """OpenAPI YAML → JSON (ZAP api-scan của chay_quet_dong cần JSON). Trả đường dẫn JSON hoặc None."""
    try:
        import yaml
        d = yaml.safe_load(open(os.path.join(repo, rel), encoding='utf-8'))
        if not isinstance(d, dict) or not d.get('paths'): return None
        os.makedirs(W, exist_ok=True); out = os.path.join(W, 'openapi_tu_yaml.json')
        json.dump(d, open(out, 'w', encoding='utf-8'), ensure_ascii=False, default=str)
        return out
    except Exception:
        return None


def doc_chuan_bi(thu_muc_ho_so, ung):
    if not thu_muc_ho_so or not ung: return None
    p = os.path.join(thu_muc_ho_so, 'chuan_bi', f'{ung}.json')
    return json.load(open(p, encoding='utf-8')) if os.path.exists(p) else None


CODEQL_KHONG_MA = re.compile(r'could not process any of it|Processed 0 modules|no source code seen', re.I)


def codeql_khong_co_ma(Q, buoc_id):
    """Mục 8: bước codeql_<ngôn ngữ> lỗi vì không có mã để xử lý (chắc: theo thông điệp của CodeQL)."""
    if not buoc_id.startswith('codeql_'): return False
    p = os.path.join(Q, buoc_id + '.log')
    return os.path.exists(p) and bool(CODEQL_KHONG_MA.search(_doc(p, 2_000_000)))


def osv_khong_co_goi(x):
    """(10/12) bước osv lỗi chỉ vì repo không có tệp phụ thuộc: chạy lại cũng vậy → không áp dụng, không phải lỗi."""
    return x.get('id') == 'osv' and 'No package sources found' in (x.get('cuoi') or '')


def chay_chuan_bi(cfg, host, kiem_muc_tieu):
    """Mục 6: bước chuẩn bị app từ tệp cấu hình người viết: GET trang → lấy trường ẩn → POST form → kiểm chữ. Chỉ host trong danh sách cho phép.
    Cookie tự quản (http.cookiejar từ chối cookie của host 'localhost' không có dấu chấm → mất phiên → token CSRF sai)."""
    import urllib.parse, urllib.request
    kiem_muc_tieu(host)
    op = urllib.request.build_opener()
    cookie = {}
    def goi(url, data=None):
        rq = urllib.request.Request(url, data=data, headers={'Cookie': '; '.join(f'{k}={v}' for k, v in cookie.items())} if cookie else {})
        r = op.open(rq, timeout=120)
        for h in r.headers.get_all('Set-Cookie') or []:
            k, _, v = h.split(';', 1)[0].partition('=')
            if k.strip(): cookie[k.strip()] = v.strip()
        return r.read().decode('utf-8', 'replace')
    kq = []
    for b in cfg.get('buoc', []):
        url = host.rstrip('/') + b['path']
        html = goi(url)
        data = dict(b.get('truong') or {})
        for t in b.get('lay_truong_an', []):
            m = re.search(r'<input[^>]*name=["\']%s["\'][^>]*value=["\']([^"\']*)' % re.escape(t), html) or re.search(r'<input[^>]*value=["\']([^"\']*)["\'][^>]*name=["\']%s["\']' % re.escape(t), html)
            if m: data[t] = m.group(1)
        if b.get('dang') == 'form': html = goi(url, urllib.parse.urlencode(data).encode())
        ok = (b.get('kiem_chu') or '') in html
        tb = re.findall(r'<div class=["\']message["\']>(.*?)</div>', html, re.S)
        kq.append({'path': b['path'], 'ok': ok, 'kiem_chu': b.get('kiem_chu'), 'thong_diep': re.sub(r'<[^>]+>', '', ' | '.join(tb))[:160]})
        if not ok: break
    return kq


# ---------------- đọc gateway Nhánh 1 ----------------
def doc_nhanh1(p):
    if not p or not os.path.exists(p): return None
    tr = json.load(open(p, encoding='utf-8')); L = tr['luot'][-1]
    zap_bi_loai_ngan_sach = any(c['ten'] == 'zap' and 'vượt ngân sách' in (c.get('ly_do') or '') for b in L['cay'] for c in b['chips'])
    return {'tep': p, 'luot': L['luot'], 'chon': L.get('chon') or [], 'quyet_dinh': L['quyet_dinh'], 'ten_image': L['tham_so'].get('ten_image'),
            'cho_phep_quet_dong': L['tham_so'].get('cho_phep_quet_dong'), 'cam': L['tham_so'].get('cam') or [], 'zap_bi_loai_ngan_sach': zap_bi_loai_ngan_sach,
            'repo': tr.get('repo')}


def _dong_bo_sung(F, W, repo, KQ, RM, KD, so_route, ten, nds, yeu, so_an, ev, da_xem, s5):
    """11.2 + 11.3: tính truy_vet_dong với mục route bổ sung (theo chuỗi; agent soạn đã kiểm, lưu ho_so_ung_dung/route_bo_sung/<tên>.json để dùng lại).
    Còn phát hiện động có họ chưa nối về mã → yêu cầu agent soạn route bổ sung (tối đa 2 lần mỗi thư mục làm việc)."""
    s5['da_xet_agent'] = True
    try:
        d0 = TVD.chay(KQ, RM if so_route else None)
        rc = RCH.chay(repo, d0['khong_khop_route'], os.path.join(W, 'route_theo_chuoi.json')) if d0['khong_khop_route'] else None
        pab = os.path.join(F['THU_MUC_HO_SO'], 'route_bo_sung', f'{ten}.json')
        ag = json.load(open(pab, encoding='utf-8')) if os.path.isfile(pab) else []
        if 'route_bo_sung' in nds:
            v = nds['route_bo_sung']; v = json.loads(v) if isinstance(v, str) else v
            hop, loai = SA.kiem_route_bo_sung(v, repo)
            if hop:
                da = {(m['route'], m['file'], m['line_start'], m['line_end']) for m in ag}
                ag += [m for m in hop if (m['route'], m['file'], m['line_start'], m['line_end']) not in da]
                os.makedirs(os.path.dirname(pab), exist_ok=True); json.dump(ag, open(pab, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
                so_an.append(SA.ghi_nguon('route_bo_sung', v, f'{len(hop)}/{len(v) if isinstance(v, list) else 0} mục đạt (tệp có thật, dòng hợp lệ, có đoạn route/tên hàm trong khoảng dòng)', SA.MODE['route_bo_sung'], pab))
            s5['route_agent'] = {'lan': (s5.get('route_agent') or {}).get('lan', 0) + 1, 'nhan': len(v) if isinstance(v, list) else 0, 'hop_le': len(hop), 'loai': loai[:10]}
            ev.append(f"route bổ sung agent soạn: {len(hop)} mục đạt, {len(loai)} mục bị loại")
        if ag: ev.append(f'dùng {len(ag)} mục route bổ sung agent soạn (đã kiểm) từ {os.path.basename(pab)}') if 'route_bo_sung' not in nds else None
        d = TVD.chay(KQ, RM if so_route else None, KD, muc_bo_sung=(rc['muc_route'] if rc else []) + ag, d2_theo_url=True)
        s5['dong'] = d['tom_tat']; s5['route_chuoi'] = rc['tom_tat'] if rc else None
        da_noi = {x['dong'] for x in d['D1']}
        con = [x for x in d['khong_khop_route'] if x['dong'] not in da_noi or not any(y['dong'] == x['dong'] and y.get('agent_soan') for y in d['D1'])]
        con = [x for x in con if not any(m['route'] == x['url'] for m in ag)]
        s5['con_chua_agent'] = len({x['url'] for x in con})
        if con and 'soan:route_bo_sung' not in da_xem and (s5.get('route_agent') or {}).get('lan', 0) < 2:
            goi = [{'url': m['route'], 'file': m['file'], 'dong': f"{m['line_start']}-{m['line_end']}", 'doan': m.get('doan_khop')} for m in (rc['muc_route'] if rc else [])]
            yeu.append(SA.yc_route(ten, con, goi_y_chuoi=goi, loai_truoc=(s5.get('route_agent') or {}).get('loai')))
    except Exception as e:
        s5['loi_dong'] = f'{type(e).__name__}: {str(e)[:160]}'


# ---------------- tiện ích job ----------------
def _job(F, jid):
    return F['JOBS'].get(jid) if jid else None


def _cho(F, jid, giay=CHO_TOI_DA_GIAY):
    t0 = time.time()
    while time.time() - t0 < giay:
        J = _job(F, jid)
        if not J or J['trang_thai'] == 'xong': return J
        time.sleep(1)
    return _job(F, jid)


TEN_CANH = {'L1': 'lỗi trong mã được quét động xác nhận', 'D2': 'hai công cụ động cùng thấy', 'D1': 'lỗi động chỉ về hàm xử lý, vị trí suy ra',
            'L0': 'hai công cụ tĩnh cùng thấy', 'L2': 'lộ bí mật', 'L3': 'thư viện lỗi ↔ image', 'L4': 'cấu hình ↔ lúc vận hành'}


def _tc(*ma): return ', '.join(f"{TEN_CANH[m]} ({m})" for m in ma)


def _hq(mat, con):
    """Phiếu 10.5 C: cảnh báo nói rõ hệ quả."""
    return f" → không ra được: {mat}; vẫn ra được: {con}"


def _chip(ten, tt, ly_do=''): return {'ten': ten, 'trang_thai': tt, 'ly_do': ly_do}


def cach_ly_tep_hong(Q):
    """Tệp kết quả thô rỗng/hỏng (ví dụ công cụ lỗi mạng giữa chừng) làm lõi truy vết dừng cả chuỗi.
    Chuyển chúng sang Q/_hong/ (không xóa) để truy vết chạy trên các tệp còn lại. Trả danh sách (tên, lý do)."""
    hong = []
    for f in sorted(os.listdir(Q)):
        p = os.path.join(Q, f)
        if not os.path.isfile(p) or f.startswith('job_') or not f.endswith(('.json', '.jsonl', '.sarif')): continue
        try:
            if os.path.getsize(p) == 0:
                if f.endswith('.jsonl'): continue   # JSONL rỗng = 0 phát hiện (lõi đọc từng dòng, không lỗi); không phải tệp hỏng
                raise ValueError('tệp rỗng')
            with open(p, encoding='utf-8') as fh:
                if f.endswith('.jsonl'):
                    for dong in fh:
                        if dong.strip(): json.loads(dong)
                else: json.load(fh)
        except Exception as e:
            os.makedirs(os.path.join(Q, '_hong'), exist_ok=True)
            os.replace(p, os.path.join(Q, '_hong', f)); hong.append((f, (str(e) or type(e).__name__)[:80]))
    return hong


def docker_ok():
    """Docker có chạy không (quét tĩnh và quét động đều chạy công cụ trong Docker)."""
    try:
        p = subprocess.run(['docker', 'version', '--format', '{{.Server.Version}}'], capture_output=True, text=True, timeout=20)
        return p.returncode == 0, (p.stderr or '').strip()[-160:]
    except Exception as e:
        return False, str(e)[:160]


# ---------------- máy trạng thái ----------------
# Tham số trả lời câu hỏi (mã câu hỏi) hoặc yêu cầu chủ động (None). Ghi vào trace để quyết định của người cũng truy vết được.
TRA_LOI = {'cho_phep_quet_dong': 'quet_dong', 'quet_zap_sau': 'zap_sau', 'bat_app': 'bat_app', 'compose_file': 'bat_app', 'cho_phep_chuan_bi': 'chuan_bi',
           'zap_ajax': 'zap_ajax', 'da_xem': None, 'lam_lai': None, 'chay_lai': None, 'zap_gioi_han_giay': None, 'openapi_spec': None}


def cau_tra_loi(ts, truoc):
    """So tham số lượt này với lượt trước: trả các thay đổi do bên gọi tool đưa vào (người dùng, hoặc agent thay mặt người dùng —
    gateway không phân biệt được hai trường hợp này). Mỗi mục: tham số, giá trị, câu hỏi đang chờ mà nó trả lời (nếu có)."""
    cu = (truoc or {}).get('tham_so') or {}
    dang_hoi = {q['id'] for q in ((truoc or {}).get('cau_hoi') or [])}
    ra = []
    for k, qid in TRA_LOI.items():
        v, v0 = ts.get(k), cu.get(k)
        if v in (None, [], '') or v == v0: continue
        if k == 'da_xem':
            for x in sorted(set(v) - set(v0 or [])):
                ra.append({'tham_so': 'da_xem', 'gia_tri': x, 'cau_hoi': x if x in dang_hoi else None, 'dang_cho': x in dang_hoi})
            continue
        ra.append({'tham_so': k, 'gia_tri': v, 'cau_hoi': qid, 'dang_cho': (qid in dang_hoi) if qid else False})
    return ra


def _nguon_ud(ts):
    ly = ts.get('_ung_dung_tu_doan')
    if not ly: return ''
    return f' (suy đoán: {ly[len("tự đoán: "):]})' if ly.startswith('tự đoán: ') else f' ({ly})'


def _mo_ta_tl(x):
    gt = json.dumps(x['gia_tri'], ensure_ascii=False) if not isinstance(x['gia_tri'], str) else x['gia_tri']
    if x['tham_so'] == 'da_xem': return f"bên gọi chọn giữ nguyên/bỏ qua câu hỏi {x['gia_tri']}" + ('' if x['dang_cho'] else ' (câu hỏi này không đang chờ)')
    if x['cau_hoi']: return f"bên gọi trả lời câu hỏi {x['cau_hoi']}: {x['tham_so']}={gt}" + ('' if x['dang_cho'] else ' (trả lời trước, câu hỏi chưa được hỏi ở lượt trước)')
    return f"bên gọi yêu cầu: {x['tham_so']}={gt}"


GIU_TRA_LOI = ('trace_nhanh1', 'ung_dung', 'cho_phep_quet_dong', 'quet_zap_sau', 'zap_gioi_han_giay', 'bat_app', 'compose_file', 'openapi_spec', 'cho_phep_chuan_bi', 'zap_ajax', 'ho_so_tu_sinh')  # noi_dung_soan KHÔNG giữ (một lần)


def giu_tra_loi(ts, truoc):
    """(10/12) Câu trả lời ở lượt trước vẫn có hiệu lực khi bên gọi không truyền lại (truyền giá trị khác để đổi).
    da_xem cộng dồn. lam_lai, chay_lai là yêu cầu một lần nên không giữ. Trả danh sách khóa đã giữ."""
    cu = (truoc or {}).get('tham_so') or {}; giu = []
    for k in GIU_TRA_LOI:
        if ts.get(k) is None and cu.get(k) is not None:
            ts[k] = cu[k]; giu.append(k)
            if k == 'ung_dung' and cu.get('_ung_dung_tu_doan'): ts['_ung_dung_tu_doan'] = cu['_ung_dung_tu_doan']
    dx = sorted(set(ts.get('da_xem') or []) | set(cu.get('da_xem') or []))
    if dx != sorted(ts.get('da_xem') or []): ts['da_xem'] = dx; giu.append('da_xem')
    return giu


def doan_ung_dung(repo, HOSO):
    """(10/12) Đoán tên app khi bên gọi không nêu: tên thư mục repo (bỏ ký tự không phải chữ/số, chữ thường) trùng đúng MỘT tên hồ sơ quét động.
    Trả (tên, lý do) hoặc (None, lý do)."""
    chuan = lambda x: re.sub(r'[^a-z0-9]', '', x.lower())
    ten = chuan(re.split(r'[\\/]', repo.rstrip('\\/'))[-1])
    khop = [k for k in HOSO.keys() if not k.startswith('_') and chuan(k) == ten]
    if len(khop) == 1: return khop[0], f'tên thư mục repo trùng hồ sơ quét động "{khop[0]}"'
    return None, ('nhiều hồ sơ trùng: ' + ', '.join(khop)) if khop else 'tên thư mục repo không trùng hồ sơ quét động nào'


THU_MUC_LUAT_CHUNG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '_semgrep_rules_chung')


def luat_semgrep_chung(QT):
    """(10/12) Bộ luật semgrep dùng chung giữa các lần quét: chỉ dùng khi thư mục có sẵn, HEAD đúng commit ghim của quet_tinh
    và có thư mục luật; không thì trả None (giữ cách cũ: tải vào <ra_dir>/_semgrep_rules). Không tự tải vào thư mục chung."""
    try:
        head = open(os.path.join(THU_MUC_LUAT_CHUNG, '.git', 'HEAD'), encoding='utf-8').read().strip()
        if head.startswith(QT.SEMGREP_RULES_COMMIT) and os.path.isdir(os.path.join(THU_MUC_LUAT_CHUNG, 'javascript')): return THU_MUC_LUAT_CHUNG
    except Exception: pass
    return None


def _cay_uu_tien(W, t1):
    import cay_uu_tien as CUT          # nạp lúc dùng: module cây lỗi không làm hỏng việc nạp gateway
    return CUT.xuat(W, t1)


def chay(F, ts, luot_so, truoc):
    """F: dict hàm/đối tượng của server; ts: tham số lượt này; truoc: lượt trước (hoặc None)."""
    ts['_giu_tu_luot_truoc'] = giu_tra_loi(ts, truoc)
    if not ts.get('ung_dung'):
        u, ly = doan_ung_dung(ts['repo_path'], F['HOSO'])
        ts['_ung_dung_tu_doan'] = ly
        if u: ts['ung_dung'] = u; ts['_ung_dung_tu_doan'] = 'tự đoán: ' + ly
    W = ts['thu_muc_lam_viec']; repo = ts['repo_path']; Q = os.path.join(W, 'quet')
    RM, KQ, KD, BC = (os.path.join(W, x) for x in ('route_map.json', 'ket_qua_truy_vet.json', 'truy_vet_dong.json', 'bao_cao.html'))
    st = json.loads(json.dumps((truoc or {}).get('trang_thai_buoc') or {}))
    lam_lai = [x for x in (ts.get('lam_lai') or []) if x in ('G2', 'G3', 'G4', 'G5', 'G6')]
    if lam_lai and truoc and (truoc['tham_so'].get('lam_lai') or []) == ts.get('lam_lai'): lam_lai = []   # chỉ làm lại ở lượt đầu tiên có yêu cầu
    for x in lam_lai:
        st[x] = {}
        for sau in ('G5', 'G6'):
            if x < sau: st[sau] = {}
    buoc, hoi, ev = [], [], []
    yeu, so_an = [], []                                   # 11.3: yêu cầu soạn cho agent; nguồn gốc các mục agent soạn ở lượt này
    nds = ts.get('noi_dung_soan') or {}
    tl = cau_tra_loi(ts, truoc)
    ev += [_mo_ta_tl(x) for x in tl]
    da_xem = set(ts.get('da_xem') or [])
    HOSO, QT, QD = F['HOSO'], F['QT'], F['QD']

    # G0
    n1 = doc_nhanh1(ts.get('trace_nhanh1'))
    ten_repo = re.split(r'[\\/]', repo.rstrip('\\/'))[-1]
    chips0, cb0 = [], []
    if n1:
        g0 = f"repo {ten_repo}; ứng dụng {ts.get('ung_dung') or 'không nêu'}{_nguon_ud(ts)}; bộ Nhánh 1 ({len(n1['chon'])} công cụ, gateway Nhánh 1 lượt {n1['luot']}, quyết định {n1['quyet_dinh']})"
        ten_n1 = re.split(r'[\\/]', (n1['repo'] or '').rstrip('\\/'))[-1].lower()
        if ten_n1 and ten_n1 != re.split(r'[\\/]', repo.rstrip('\\/'))[-1].lower():
            cb0.append(_chip('trace Nhánh 1', 'canh_bao', f"trace Nhánh 1 là của repo {n1['repo']}, khác repo đang xét"))
    else:
        g0 = f"repo {ten_repo}; ứng dụng {ts.get('ung_dung') or 'không nêu'}{_nguon_ud(ts)}; KHÔNG có trace gateway Nhánh 1"
        cb0.append(_chip('bộ công cụ', 'canh_bao', 'không có trace Nhánh 1' + _hq('bộ công cụ được chọn theo ngân sách và lý do chọn của Nhánh 1', 'quét tĩnh bằng bộ mặc định, quét động nuclei + docker_bench (ZAP chỉ khi bạn chọn), đủ các loại truy vết')))
    dk, dk_loi = (F['docker_ok'] if 'docker_ok' in F else docker_ok)()
    if not dk:
        cb0.append(_chip('Docker', 'cho', 'Docker không chạy: ' + dk_loi))
        hoi.append({'id': 'docker', 'noi_dung': 'Docker không chạy trên máy (quét tĩnh và quét động đều cần Docker). Bật Docker Desktop rồi gọi lại gateway.',
                    'lua_chon': ['(a) bật Docker Desktop, gọi lại với cùng tham số']})
    buoc.append({'id': 'G0', 'trang_thai': 'cho' if not dk else ('canh_bao' if cb0 else 'xong'), 'tom_tat': g0, 'chips': cb0})

    # G1
    nb = nhan_biet(repo, ts.get('ung_dung'), HOSO)
    chips1 = [_chip(f"{x['ten']}: {x['gia_tri']} ({x['tin_cay']})", 'xong', x['ly_do']) for x in nb['tham_so']]
    tt1 = 'xong'
    if nb['nhieu_dich_vu']: chips1.append(_chip('nhiều dịch vụ', 'canh_bao', f"{nb['so_dich_vu_build']} dịch vụ dựng từ mã (suy đoán)" + _hq('một phần ' + _tc('L2', 'L3') + ' khi phát hiện không gán được đúng dịch vụ', _tc('L1', 'D1', 'D2', 'L0', 'L4') + ' và mọi phát hiện quét'))); tt1 = 'canh_bao'
    try:
        import yaml  # noqa: F401
    except ImportError:
        if nb['openapi_yaml']:
            import sys as _sys
            chips1.append(_chip('thiếu PyYAML', 'canh_bao', f"Python chạy MCP ({_sys.executable}) không có PyYAML: OpenAPI YAML ({nb['openapi_yaml'][0]}) không chuyển được sang JSON" + _hq('kết quả ZAP api-scan (không có spec JSON)', 'route map (đọc YAML bằng bộ dự phòng), quét tĩnh, nuclei, docker_bench và mọi loại truy vết') + f". Cài một lần: \"{_sys.executable}\" -m pip install pyyaml, rồi khởi động lại MCP")); tt1 = 'canh_bao'
    if not nb['route_ho_tro']:
        chips1.append(_chip('route map', 'canh_bao', f"khung {', '.join(nb['framework']) or 'không nhận ra'} chưa được route_auto hỗ trợ" + _hq(_tc('L1', 'D1', 'D2') + ' (cần bản đồ route)', 'mọi phát hiện quét tĩnh/động, ' + _tc('L0', 'L2', 'L3', 'L4')))); tt1 = 'canh_bao'
    buoc.append({'id': 'G1', 'trang_thai': tt1, 'chips': chips1,
                 'tom_tat': f"ngôn ngữ chính {nb['ngon_ngu_chinh']}; framework {', '.join(nb['framework']) or 'không nhận ra'}; kiểu app {nb['kieu_app']}" + (f"; OpenAPI {', '.join(nb['openapi'])}" if nb['openapi'] else '')})

    # G2 route map
    s2 = st.get('G2') or {}
    if s2.get('tt') not in ('xong', 'loi'):
        if not s2.get('job'):
            r = F['tao_route_map'](repo_path=repo, ra_file=RM, khung='auto', ten_dich_vu=(ts.get('ung_dung') or None), mo_rong_goi_ham=nb['mo_rong_goi_ham'])
            if r.get('loi'): s2 = {'tt': 'loi', 'loi': r['loi']}
            else: s2 = {'job': r['job_id'], 'tt': 'dang_chay', 'bat_dau': time.time()}; ev.append('bắt đầu tạo route map')
        if s2.get('job'):
            J = _cho(F, s2['job'])
            if J is None: s2 = {'tt': 'loi', 'loi': 'mất job (máy chủ đã khởi động lại?)'}
            elif J['trang_thai'] == 'xong':
                k = J.get('ket_qua') or {}
                s2 = {'tt': 'loi', 'loi': k.get('loi')} if k.get('loi') else {'tt': 'xong', 'so_route': k.get('so_route'), 'giay': J.get('giay')}
    st['G2'] = s2
    if s2.get('tt') == 'xong':
        sr = s2['so_route'] or 0
        if sr == 0: buoc.append({'id': 'G2', 'trang_thai': 'canh_bao', 'tom_tat': '0 route', 'chips': [_chip('bản đồ route rỗng', 'canh_bao', 'không dựng được route nào' + _hq(_tc('L1', 'D1', 'D2'), 'mọi phát hiện quét tĩnh/động, ' + _tc('L0', 'L2', 'L3', 'L4')))]})
        else:
            ch2 = []
            try:
                rm_ = json.load(open(RM, encoding='utf-8')); nhom_ = {}
                for e in rm_: nhom_.setdefault(e.get('route'), set()).add(e.get('file'))
                bt = [r for r, fs in nhom_.items() if len(fs) >= 2 and len({os.path.dirname(f or '') for f in fs}) == 1]
                if bt: ch2.append(_chip('route nhiều tệp biến thể', 'canh_bao', f"{len(bt)} route có ≥2 tệp cùng thư mục (ví dụ {bt[0]}): D1 có thể nối cả tệp biến thể không có lỗi (suy đoán)"))
            except Exception: pass
            buoc.append({'id': 'G2', 'trang_thai': 'canh_bao' if ch2 else 'xong', 'tom_tat': f"{sr} route ({s2.get('giay')} giây)", 'chips': ch2})
    elif s2.get('tt') == 'loi': buoc.append({'id': 'G2', 'trang_thai': 'loi', 'tom_tat': 'lỗi: ' + str(s2.get('loi'))[:200], 'chips': []})
    else: buoc.append({'id': 'G2', 'trang_thai': 'dang_chay', 'tom_tat': 'đang chạy', 'chips': []})

    # G3 quét tĩnh (tự chạy theo duyệt 08/12)
    s3 = st.get('G3') or {}
    cc_tinh = sorted(t for t in (n1['chon'] if n1 else []) if t in QT.CONG_CU_HO_TRO) or None
    imgs = (n1 or {}).get('ten_image') or None
    if not s3.get('job') and s3.get('tt') != 'loi' and dk:
        rd = luat_semgrep_chung(QT)
        r = F['chay_quet_tinh'](repo_path=repo, ra_dir=Q, cong_cu=cc_tinh, images=imgs, xac_nhan=True, timeout_moi_cong_cu_giay=TIMEOUT_TINH, **({'rules_dir': rd} if rd else {}))
        if r.get('loi'): s3 = {'tt': 'loi', 'loi': r['loi']}
        else: s3 = {'job': r['job_id'], 'tt': 'dang_chay', 'so_buoc': r.get('so_buoc'), 'bat_dau': time.time(), 'cong_cu': cc_tinh, 'images': imgs, 'ghi_chu': r.get('ghi_chu'), 'rules_dir': rd}; ev.append('bắt đầu quét tĩnh')
    if s3.get('tt') == 'dang_chay':
        J = _job(F, s3['job'])
        jf = os.path.join(Q, f"job_{s3['job']}.json")
        if J is None and os.path.exists(jf): J = json.load(open(jf, encoding='utf-8'))
        if J is None: s3 = {**s3, 'tt': 'loi', 'loi': 'mất theo dõi job quét tĩnh (máy chủ khởi động lại khi job chưa xong)'}
        elif J['trang_thai'] == 'xong':
            s3 = {**s3, 'tt': 'xong', 'giay': J.get('giay'), 'ok': sum(1 for x in J['ket_qua'] if x['trang_thai'] == 'ok'),
                  'loi_buoc': [{'id': x['id'], 'tt': x['trang_thai'], 'cuoi': (x.get('stderr_cuoi') or '')[-160:]} for x in J['ket_qua'] if x['trang_thai'] != 'ok']}
        else: s3['tien_do'] = f"{J['xong']}/{J['tong']}"; s3['da_chay_giay'] = round(time.time() - J['bat_dau'])
    # phiếu 10.3: chạy lại riêng bước quét tĩnh bị lỗi
    cl = list(ts.get('chay_lai') or [])
    if cl and truoc and (truoc['tham_so'].get('chay_lai') or []) == ts.get('chay_lai') and not any(str(x[1]).startswith('Docker chưa chạy') for x in ((truoc.get('trang_thai_buoc', {}).get('G3') or {}).get('cl_bo') or [])): cl = []   # chỉ ở lượt đầu tiên có danh sách (trừ khi lượt trước chưa chạy vì Docker tắt)
    cl_bo = []
    if cl:
        if s3.get('tt') != 'xong' or s3.get('chay_lai_job'):
            cl_bo = [(x, 'quét tĩnh chưa xong hoặc đang chạy lại bước khác') for x in cl]; cl = []
        else:
            loi_ids = {x['id'] for x in s3.get('loi_buoc', [])}
            cl_bo = [(x, 'không phải bước lỗi của G3') for x in cl if x not in loi_ids]; cl = [x for x in cl if x in loi_ids]
    for x, ly in cl_bo: ev.append(f'không chạy lại {x}: {ly}')
    s3['cl_bo'] = [list(x) for x in cl_bo]
    if cl and not dk: ev.append('không chạy lại ' + ', '.join(cl) + ': Docker chưa chạy'); s3['cl_bo'] += [[x, 'Docker chưa chạy (bật Docker rồi gọi lại với cùng chay_lai)'] for x in cl]; cl = []
    if cl and dk:
        r = F['chay_quet_tinh'](repo_path=repo, ra_dir=Q, cong_cu=s3.get('cong_cu'), images=s3.get('images'), xac_nhan=True, timeout_moi_cong_cu_giay=TIMEOUT_TINH, chi_buoc=cl, **({'rules_dir': s3['rules_dir']} if s3.get('rules_dir') else {}))
        if r.get('loi'): ev.append('chạy lại lỗi: ' + str(r['loi'])[:150])
        else:
            s3['chay_lai_job'] = r['job_id']; s3['chay_lai_ids'] = cl; s3['chay_lai_bat_dau'] = time.time()
            st['G5'] = {}; st['G6'] = {}; ev.append('chạy lại riêng ' + ', '.join(cl))
    if s3.get('chay_lai_job'):
        J = _job(F, s3['chay_lai_job'])
        jf = os.path.join(Q, f"job_{s3['chay_lai_job']}.json")
        if J is None and os.path.exists(jf): J = json.load(open(jf, encoding='utf-8'))
        if J is None:
            s3['lich_su_chay_lai'] = s3.get('lich_su_chay_lai', []) + [{'id': i, 'tt': 'mất theo dõi job', 'giay': None} for i in s3['chay_lai_ids']]; s3.pop('chay_lai_job')
        elif J['trang_thai'] == 'xong':
            kq = {x['id']: x for x in J['ket_qua']}
            moi = []
            for x in s3['loi_buoc']:
                k = kq.get(x['id'])
                if k is None: moi.append(x)
                elif k['trang_thai'] == 'ok': s3['ok'] = s3.get('ok', 0) + 1
                else: moi.append({'id': x['id'], 'tt': k['trang_thai'], 'cuoi': (k.get('stderr_cuoi') or '')[-160:]})
            s3['loi_buoc'] = moi
            s3['lich_su_chay_lai'] = s3.get('lich_su_chay_lai', []) + [{'id': i, 'tt': (kq.get(i) or {}).get('trang_thai', 'không có kết quả'), 'giay': J.get('giay')} for i in s3['chay_lai_ids']]
            s3.pop('chay_lai_job'); ev.append('chạy lại xong: ' + ', '.join(f"{i} {(kq.get(i) or {}).get('trang_thai')}" for i in s3['chay_lai_ids']))
        else: s3['chay_lai_tien_do'] = round(time.time() - s3['chay_lai_bat_dau'])
    st['G3'] = s3
    _cc_ds = [t for t in (cc_tinh or []) if not (t == 'dockle' and not s3.get('images'))]   # 11.12 (H4): dockle không có bước nào khi không có image
    ds = (', '.join(_cc_ds) + (' (dockle bỏ: không có image)' if len(_cc_ds) < len(cc_tinh or []) else '')) if cc_tinh else 'bộ mặc định của chay_quet_tinh'
    if s3.get('tt') == 'xong':
        ch = [(_chip(x['id'], 'bo', 'không áp dụng: CodeQL báo không có mã ngôn ngữ này để xử lý (chắc, theo thông điệp của CodeQL)') if codeql_khong_co_ma(Q, x['id'])
               else _chip(x['id'], 'bo', 'không áp dụng: osv-scanner báo không có tệp phụ thuộc (lockfile/manifest) để quét (chắc, theo thông điệp của osv-scanner)') if osv_khong_co_goi(x)
               else _chip(x['id'], 'canh_bao', f"{x['tt']}: {x['cuoi']} → chạy lại riêng: chay_lai=[\"{x['id']}\"]")) for x in s3['loi_buoc']]
        ch += [_chip(f"chạy lại {h['id']}", 'xong' if h['tt'] == 'ok' else 'canh_bao', f"{h['tt']}" + (f" ({h['giay']} giây)" if h.get('giay') is not None else '')) for h in s3.get('lich_su_chay_lai', [])]
        ch += [_chip(f'không chạy lại {a}', 'canh_bao', b) for a, b in s3.get('cl_bo', [])]
        if s3.get('chay_lai_job'):
            buoc.append({'id': 'G3', 'trang_thai': 'dang_chay', 'tom_tat': f"đang chạy lại riêng {', '.join(s3['chay_lai_ids'])}, {s3.get('chay_lai_tien_do', 0)} giây (các bước khác giữ kết quả cũ)", 'chips': ch})
        else:
            buoc.append({'id': 'G3', 'trang_thai': 'canh_bao' if any(c['trang_thai'] == 'canh_bao' for c in ch) else 'xong', 'tom_tat': f"{s3['ok']}/{s3.get('so_buoc')} bước ok, {s3.get('giay')} giây" + (' (+ chạy lại riêng)' if s3.get('lich_su_chay_lai') else '') + f"; công cụ: {ds}", 'chips': ch})
    elif s3.get('tt') == 'loi': buoc.append({'id': 'G3', 'trang_thai': 'loi', 'tom_tat': 'lỗi: ' + str(s3.get('loi'))[:200], 'chips': []})
    elif not s3.get('job'): buoc.append({'id': 'G3', 'trang_thai': 'cho', 'tom_tat': 'chờ Docker', 'chips': []})
    else: buoc.append({'id': 'G3', 'trang_thai': 'dang_chay', 'tom_tat': f"đang chạy {s3.get('tien_do', '0/' + str(s3.get('so_buoc')))} bước, {s3.get('da_chay_giay', 0)} giây; công cụ: {ds}", 'chips': []})
    kc = sorted(t for t in (n1['chon'] if n1 else []) if t not in QT.CONG_CU_HO_TRO and t not in DONG)
    if kc: buoc[-1]['chips'].append(_chip('không chạy ở Nhánh 2', 'xong', 'Nhánh 1 chọn nhưng chay_quet_tinh chưa hỗ trợ: ' + ', '.join(kc)))
    for x in (s3.get('ghi_chu') or [])[:3]: buoc[-1]['chips'].append(_chip('ghi chú', 'xong', x))
    if s3.get('rules_dir'): buoc[-1]['chips'].append(_chip('luật semgrep', 'xong', 'dùng bộ luật đã tải sẵn (đúng commit ghim), không tải lại'))

    # G4 quét động
    s4 = st.get('G4') or {}
    ung = ts.get('ung_dung'); hs = HOSO.get(ung) if ung else None
    chon_dong = [t for t in (n1['chon'] if n1 else ['nuclei', 'docker_bench']) if t in DONG]
    them_zap = ts.get('quet_zap_sau') is True and 'zap' not in chon_dong
    if them_zap: chon_dong.append('zap')
    chips4 = []
    # 11.5 (S2): agent gửi ho_so/compose khi đã có hồ sơ → báo bỏ qua; thay được nếu hồ sơ cũ do agent soạn VÀ có lam_lai=["G4"]
    if hs and isinstance(nds, dict) and ('ho_so' in nds or 'compose' in nds):
        p_cu = os.path.join(F['THU_MUC_HO_SO'], f'{ung}.json')
        la_agent = bool(hs.get('agent_soan')) and os.path.isfile(p_cu)
        if 'ho_so' in nds and la_agent and 'G4' in lam_lai:
            p_doi = os.path.join(F['THU_MUC_HO_SO'], f"_cu_{ung}_{time.strftime('%Y%m%d_%H%M%S')}.json")
            os.replace(p_cu, p_doi); ev.append(f'thay hồ sơ agent soạn: bản cũ → {os.path.basename(p_doi)}')
            hs = HOSO.get(ung)
            cf_truoc = (((truoc or {}).get('trang_thai_buoc') or {}).get('G4') or {}).get('tu_sinh', {}).get('compose')
            if not hs:
                s4 = st['G4'] = {'tu_sinh': {'nguon': 'agent', **({'compose': cf_truoc, 'mo_ta_compose': 'compose agent soạn ở lượt trước (giữ khi thay hồ sơ)'} if cf_truoc and os.path.isfile(cf_truoc) else {})}}
        else:
            ly = ('hồ sơ hiện có KHÔNG do agent soạn (viết tay) → agent không được thay' if not la_agent
                  else 'muốn thay hồ sơ agent soạn: gọi lại với CÙNG noi_dung_soan và lam_lai=["G4"]')
            for k in ('ho_so', 'compose'):
                if k in nds:
                    so_an.append({'id': k, 'nguon': 'agent', 'trang_thai': 'bo_qua', 'mode': '(không dùng)', 'sha256': SA.sha(nds[k]),
                                  'ly_do': f'đã có hồ sơ ho_so_ung_dung/{ung}.json nên nội dung gửi lượt này KHÔNG được dùng; ' + ly})
            chips4.append(_chip('nội dung agent gửi', 'canh_bao', f'không dùng (đã có hồ sơ {ung}.json); ' + ly)); ev.append('bỏ qua nội dung agent gửi lại: ' + ly)
    tu_choi_dong = ts.get('cho_phep_quet_dong') is False or (ts.get('cho_phep_quet_dong') is None and n1 and n1.get('cho_phep_quet_dong') is False)
    _co_the_tu_sinh = bool(TSU.compose_cua_repo(repo) or ts.get('compose_file') or os.path.isfile(os.path.join(repo, 'Dockerfile')))
    _khong_dong_duoc = not hs and (ts.get('ho_so_tu_sinh') is False or 'ho_so_tu_sinh' in da_xem or not _co_the_tu_sinh)   # 11.2: không hỏi ZAP khi chắc chắn không quét động được
    if n1 and 'zap' not in n1['chon'] and n1['zap_bi_loai_ngan_sach'] and ts.get('quet_zap_sau') is None and 'zap_sau' not in da_xem and not s4.get('job') and not tu_choi_dong and not _khong_dong_duoc:
        hoi.append({'id': 'zap_sau', 'noi_dung': 'Nhánh 1 đã loại ZAP vì vượt ngân sách CI. Có chạy ZAP thành một lượt quét sâu riêng, ngoài ngân sách không? (mặc định: không)',
                    'lua_chon': ['(a) có → quet_zap_sau=true', '(b) không → quet_zap_sau=false']})
    if ts.get('quet_zap_sau') is False: chips4.append(_chip('zap', 'bo', 'bạn chọn không chạy lượt quét sâu ZAP'))
    cho_phep = ts.get('cho_phep_quet_dong'); nguon_cp = 'câu trả lời ở lượt trước' if 'cho_phep_quet_dong' in (ts.get('_giu_tu_luot_truoc') or []) else 'tham số lượt này'
    if cho_phep is None and n1 and n1.get('cho_phep_quet_dong') is not None:
        cho_phep = n1['cho_phep_quet_dong']; nguon_cp = f"câu trả lời ở gateway Nhánh 1 lượt {n1['luot']}"
    spec = None
    if 'zap' in chon_dong and nb['kieu_app'] == 'api':
        if ts.get('openapi_spec'): spec = ts['openapi_spec']
        elif nb['openapi_json']: spec = os.path.join(repo, nb['openapi_json'][0])
        elif nb['openapi_yaml'] and chuyen_openapi_json(repo, nb['openapi_yaml'][0], W):
            spec = os.path.join(W, 'openapi_tu_yaml.json'); chips4.append(_chip('OpenAPI', 'xong', f"tự chuyển {nb['openapi_yaml'][0]} (YAML) sang JSON cho ZAP api-scan"))
        else:
            chon_dong.remove('zap'); chips4.append(_chip('zap', 'canh_bao', f"app API nhưng không có OpenAPI dạng JSON (có: {', '.join(nb['openapi']) or 'không'}); bỏ ZAP lượt này" + _hq('phát hiện của ZAP', 'nuclei, docker_bench, quét tĩnh và mọi loại truy vết từ chúng')))
    # 11.2 (A3, A4): chưa có hồ sơ → (hỏi) tự soạn compose nếu cần, bật app, đọc container, soạn hồ sơ KHÔNG ĐĂNG NHẬP, ghi ho_so_ung_dung/<tên>.json
    tsh = s4.get('tu_sinh') or {}
    dung_agent = ('ho_so' in nds or 'compose' in nds or tsh.get('nguon') == 'agent') and not hs
    if not hs and chon_dong and cho_phep is not False and dk and (_co_the_tu_sinh or dung_agent) and not s4.get('job') and s4.get('tt') not in ('xong', 'loi'):
        ten_tu = TSU.chuan_ten(ung) if ung else TSU.ten_app(repo)      # bên gọi nêu tên app thì dùng tên đó
        cf_san = ts.get('compose_file') or TSU.compose_cua_repo(repo)
        if ts.get('ho_so_tu_sinh') is None and 'ho_so_tu_sinh' not in da_xem and not dung_agent:
            hoi.append({'id': 'ho_so_tu_sinh', 'noi_dung': f"Chưa có hồ sơ quét động cho \"{ten_tu}\". Ba cách: agent (bên gọi tool) đọc mã và soạn" + ('' if cf_san else ' compose +') + " hồ sơ, gateway kiểm rồi dùng (phiếu 11.3); "
                        + "hoặc gateway tự đoán theo quy tắc (" + (f"bật app bằng {os.path.basename(cf_san)} của repo" if cf_san else "compose từ Dockerfile + README") + ", hồ sơ KHÔNG ĐĂNG NHẬP, URL từ route map; phiếu 11.2); hoặc bỏ quét động. "
                        f"Hồ sơ ghi vào ho_so_ung_dung/{ten_tu}.json, dùng ngay, không cần khởi động lại MCP.",
                        'lua_chon': ['(a) agent soạn: gửi noi_dung_soan theo "yeu_cau_soan" (đăng nhập được, URL lấy từ mã)', '(b) gateway tự đoán → ho_so_tu_sinh=true',
                                     '(c) không → ho_so_tu_sinh=false (bỏ quét động, hoặc tự viết hồ sơ theo _mau.json rồi lam_lai=["G4"])']})
            if 'soan:ho_so' not in da_xem: yeu.append(SA.yc_ho_so(ten_tu, repo, chua_bat=True))   # 11.4 (S-b): app chưa bật
            if not cf_san and 'soan:compose' not in da_xem: yeu.append(SA.yc_compose(repo, W))
        if cho_phep is None and not any(h['id'] == 'quet_dong' for h in hoi):
            hoi.append({'id': 'quet_dong', 'noi_dung': f"Quét động ({', '.join(chon_dong)}) gửi yêu cầu dò tới app của repo này chạy cục bộ (mức dò). Bạn cho phép không?",
                        'lua_chon': ['(a) cho phép → cho_phep_quet_dong=true', '(b) không → cho_phep_quet_dong=false (không có L1, D1, D2)']})
        elif (ts.get('ho_so_tu_sinh') or dung_agent) and cho_phep:
            try:
                if dung_agent: tsh['nguon'] = 'agent'
                if not tsh.get('compose'):
                    if dung_agent and 'compose' in nds:                    # S1: compose agent soạn → kiểm → ghi
                        txt = nds['compose'] if isinstance(nds['compose'], str) else json.dumps(nds['compose'])
                        cdir = os.path.join(W, '_agent'); loi_c, _ = SA.kiem_compose(txt, repo, W, cdir)
                        if not loi_c:
                            os.makedirs(cdir, exist_ok=True); cfp = os.path.join(cdir, 'docker-compose.yml'); open(cfp, 'w', encoding='utf-8').write(txt)
                            ok_c, e_c = SA.compose_config_ok(cfp)
                            if not ok_c: loi_c = ['docker compose config lỗi: ' + e_c]
                        if loi_c:
                            tsh['loi_compose'] = loi_c; ev.append('compose agent soạn bị từ chối: ' + '; '.join(loi_c)[:160])
                            yeu.append(SA.yc_compose(repo, W, loi_truoc=loi_c)); raise _Dung()
                        tsh.update(compose=cfp, mo_ta_compose='compose AGENT soạn, đã qua kiểm (phiếu 11.3)'); tsh.pop('loi_compose', None)
                        so_an.append(SA.ghi_nguon('compose', txt, 'đạt: YAML, cổng 127.0.0.1, không quyền đặc biệt, mount trong repo, compose config', SA.MODE['compose'], cfp)); ev.append('dùng compose agent soạn')
                    elif cf_san: tsh.update(compose=cf_san, mo_ta_compose='compose ' + ('do bạn đưa' if ts.get('compose_file') else 'có sẵn trong repo'))
                    elif dung_agent:
                        if 'soan:compose' not in da_xem: yeu.append(SA.yc_compose(repo, W))
                        raise _Dung()
                    else:
                        cf, mt = TSU.soan_compose(repo, os.path.join(W, '_tu_sinh'))
                        if not cf: raise RuntimeError('không soạn được compose: ' + mt)
                        tsh.update(compose=cf, mo_ta_compose='compose tự soạn (suy đoán): ' + mt); ev.append('soạn compose từ Dockerfile')
                if not tsh.get('job_app'):
                    tsh['job_app'] = F['chay_ung_dung'](compose_file=tsh['compose'], hanh_dong='len', xac_nhan=True).get('job_id'); ev.append('bật app (hồ sơ ' + ('agent soạn' if dung_agent else 'tự soạn') + ')')
                Ja = _cho(F, tsh['job_app'], 60)
                if Ja is None: raise RuntimeError('mất theo dõi job bật app (máy chủ khởi động lại?): gọi lại với lam_lai=["G4"]')
                if Ja['trang_thai'] != 'xong': tsh['dang_dung'] = round(time.time() - Ja['bat_dau'])
                else:
                    tsh.pop('dang_dung', None)
                    kq = (Ja.get('ket_qua') or [{}])[0]
                    if kq.get('trang_thai') != 'ok':
                        e_up = 'docker compose up lỗi: ' + str(kq.get('stderr_cuoi') or '')[-200:]
                        if dung_agent and '_agent' in tsh['compose']:          # 11.3 (lỗi lộ 16/12): lỗi lúc chạy của compose agent soạn → gửi lại cho agent sửa
                            tsh['loi_compose'] = [e_up]; tsh.pop('compose', None); tsh.pop('job_app', None); ev.append('compose agent soạn lỗi khi bật app → yêu cầu soạn lại')
                            yeu.append(SA.yc_compose(repo, W, loi_truoc=[e_up])); raise _Dung()
                        raise RuntimeError(e_up)
                    cts = TSU.container_cua_compose(tsh['compose'])
                    if not cts: raise RuntimeError('không thấy container nào công bố cổng ra máy trong compose')
                    if dung_agent:                                          # S2: hồ sơ agent soạn → kiểm → ghi → đăng nhập thử
                        goi_y = {'container_dang_chay': [{k: c[k] for k in ('ten', 'dich_vu', 'cong_trong', 'cong_may', 'mang')} for c in cts]}
                        if 'ho_so' not in nds:
                            if 'soan:ho_so' not in da_xem: yeu.append(SA.yc_ho_so(ten_tu, repo, goi_y=goi_y, loi_truoc=tsh.get('loi_ho_so')))
                            raise _Dung()
                        d = nds['ho_so'] if isinstance(nds['ho_so'], dict) else json.loads(nds['ho_so'])
                        d = {**d, 'ten': ten_tu}
                        d, dien_h, loi_dien = SA.dien_tu_container(d, cts)            # 11.4 (S-b): điền net/mang/container/host còn trống từ container thật
                        d.pop('cong_app', None)
                        try: cp_h = F['QD'].muc_tieu_cho_phep(moi=True)             # 11.4 (S-a): bỏ bộ đệm vì app vừa bật
                        except TypeError: cp_h = F['QD'].muc_tieu_cho_phep() if hasattr(F['QD'], 'muc_tieu_cho_phep') else set()
                        except AttributeError: cp_h = set()
                        loi_h, mode_h = SA.kiem_ho_so(d, F['kiem_ho_so'], cp_h)
                        loi_h = loi_dien + loi_h
                        cb_h = SA.canh_bao_gia_tri(d)                                  # 11.4 (S-c): cảnh báo, không chặn
                        if not loi_h and mode_h == 'Human-approved' and 'duyet:ho_so' not in da_xem:
                            hoi.append({'id': 'duyet:ho_so', 'noi_dung': f"Hồ sơ agent soạn có mật khẩu/token viết thẳng ({', '.join(SA.mat_khau_viet_thang(d))}). Theo quy tắc, cần người duyệt trước khi dùng (Human-approved).",
                                        'lua_chon': ['(a) duyệt → gọi lại với CÙNG noi_dung_soan và da_xem=["duyet:ho_so"]', '(b) không → yêu cầu agent soạn lại bằng tài khoản đăng ký ngẫu nhiên ({u} {mk})']})
                            raise _Dung()
                        if not loi_h:
                            song_h = False
                            for _ in range(6):
                                song_h, _l = F['QD'].kiem_song(d['host'], giay=10)
                                if song_h: break
                            if not song_h: loi_h = [f"app không phản hồi ở {d['host']} (kiểm cổng trong hồ sơ so với container đang chạy)"]
                        p_h = os.path.join(F['THU_MUC_HO_SO'], f'{ten_tu}.json')
                        if not loi_h:
                            if os.path.exists(p_h): loi_h = [f'đã có tệp {p_h}; không ghi đè']
                            else:
                                json.dump({**d, '_ghi_chu': 'Agent soạn (phiếu 11.3), gateway đã kiểm lược đồ, địa chỉ, đăng nhập thử.', 'agent_soan': True}, open(p_h, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
                                try: F['lay_xac_thuc'](ten_tu, d['host'])
                                except Exception as e:
                                    loi_h = ['đăng nhập thử thất bại: ' + str(e)[:200]]
                                    try: os.replace(p_h, os.path.join(F['THU_MUC_HO_SO'], f'_loi_{ten_tu}.json'))
                                    except OSError: pass
                        if loi_h:
                            tsh['loi_ho_so'] = loi_h; ev.append('hồ sơ agent soạn bị từ chối: ' + '; '.join(loi_h)[:160])
                            yeu.append(SA.yc_ho_so(ten_tu, repo, goi_y=goi_y, loi_truoc=loi_h)); raise _Dung()
                        tsh.update(ho_so=p_h, container=(d['net'].split('//')[-1].split(':')[0]), so_url=len(d.get('urls') or []), mode_ho_so=mode_h); tsh.pop('loi_ho_so', None)
                        ng_h = SA.ghi_nguon('ho_so', d, 'đạt: lược đồ, host localhost, net là container được phép, app phản hồi, đăng nhập thử', mode_h, p_h)
                        if dien_h: ng_h['gateway_dien'] = dien_h; ev.append('gateway điền từ container thật: ' + ', '.join(dien_h))
                        if cb_h: ng_h['canh_bao'] = cb_h; tsh['canh_bao_gia_tri'] = cb_h; ev.append('cảnh báo giá trị mẫu: ' + str(len(cb_h)) + ' tham số')
                        so_an.append(ng_h); ev.append('ghi hồ sơ agent soạn ' + os.path.basename(p_h))
                    else:
                        ct = sorted(cts, key=lambda c: (TSU.chuan_ten(c['dich_vu']) not in ('web', 'app', ten_tu), c['ten']))[0]
                        hs_tam = 'http://localhost:%s' % ct['cong_may']; song_ts = False
                        for _ in range(6):
                            song_ts, _l = F['QD'].kiem_song(hs_tam, giay=10)
                            if song_ts: break
                        if not song_ts: raise RuntimeError(f"app không phản hồi ở {hs_tam} sau khi bật (container {ct['ten']}); kiểm cổng/biến môi trường trong {tsh['compose']} rồi lam_lai=[\"G4\"]")
                        urls = TSU.url_tu_route_map(repo, RM)
                        tsh['ho_so'] = TSU.ghi_ho_so(F['THU_MUC_HO_SO'], ten_tu, TSU.soan_ho_so(ten_tu, ct, nb['kieu_app'], urls))
                        tsh.update(container=ct['ten'], so_url=len(urls)); ev.append('ghi hồ sơ tự soạn ' + os.path.basename(tsh['ho_so']))
                    hs = F['HOSO'].get(ten_tu); ung = ten_tu if hs else ung
                    if hs: ts['ung_dung'] = ten_tu; ts['_ung_dung_tu_doan'] = 'hồ sơ ' + ('agent soạn (phiếu 11.3)' if dung_agent else 'tự soạn (phiếu 11.2)')
            except _Dung:
                pass
            except Exception as e:
                tsh['loi'] = f'{type(e).__name__}: {str(e)[:220]}'
        s4['tu_sinh'] = tsh
    if tsh.get('compose'): chips4.append(_chip('compose bật app', 'xong', f"{tsh['compose']} — {tsh.get('mo_ta_compose', '')}"))
    if tsh.get('dang_dung') is not None: chips4.append(_chip('hồ sơ tự soạn: bật app', 'xong', f"đang dựng/bật app {tsh['dang_dung']} giây; gọi lại để đi tiếp"))
    if tsh.get('ho_so') and tsh.get('nguon') == 'agent': chips4.append(_chip('hồ sơ agent soạn (đã kiểm)', 'xong', f"{tsh['ho_so']} (container {tsh.get('container')}, {tsh.get('so_url')} URL; mode {tsh.get('mode_ho_so')}; đã kiểm lược đồ, địa chỉ, đăng nhập thử)"))   # 11.12 (H3): đã qua kiểm → không ⚠️
    elif tsh.get('ho_so'): chips4.append(_chip('hồ sơ tự soạn', 'canh_bao', f"{tsh['ho_so']} (container {tsh.get('container')}, {tsh.get('so_url')} URL; KHÔNG ĐĂNG NHẬP, suy đoán)"))
    for k, ten_k in (('loi_compose', 'compose agent soạn'), ('loi_ho_so', 'hồ sơ agent soạn')):
        if tsh.get(k): chips4.append(_chip(ten_k + ' bị từ chối', 'canh_bao', '; '.join(tsh[k])[:300] + ' → đã gửi lại yêu cầu soạn kèm lỗi'))
    if tsh.get('loi'): chips4.append(_chip('hồ sơ tự soạn', 'canh_bao', 'lỗi: ' + tsh['loi']))
    khoa4 = [ung, bool(hs), cho_phep, sorted(chon_dong)]
    if s4.get('tt') == 'bo' and s4.get('khoa') != khoa4:      # 10/12: đầu vào đổi (tên app, cho phép, công cụ) → xét lại quét động
        s4 = {'tu_sinh': tsh} if tsh else {}; st['G5'] = {}; st['G6'] = {}; ev.append('đầu vào quét động thay đổi → xét lại quét động')
    cho_tu_sinh = not hs and (any(h['id'] in ('ho_so_tu_sinh', 'duyet:ho_so') for h in hoi) or bool(yeu) or (tsh and not tsh.get('loi') and not tsh.get('ho_so') and (ts.get('ho_so_tu_sinh') or tsh.get('nguon') == 'agent')))
    if s4.get('tt') in ('xong', 'loi', 'bo', 'loi_dang_nhap'): pass
    elif s4.get('job'):
        J = _job(F, s4['job'])
        if J is None: s4 = {**s4, 'tt': 'loi', 'loi': 'mất theo dõi job quét động (máy chủ khởi động lại?)'}
        elif J['trang_thai'] == 'xong':
            s4 = {**s4, 'tt': 'xong', 'giay': J.get('giay'), 'buoc_ket_qua': [{'id': x['id'], 'tt': x['trang_thai'], 'cuoi': (x.get('stderr_cuoi') or '')[-160:]} for x in J['ket_qua']]}
            if any(x['id'] in ('kiem_song', 'lay_token') and x['tt'] != 'ok' for x in s4['buoc_ket_qua']): s4['tt'] = 'loi_dang_nhap'
        else: s4['tien_do'] = f"{J['xong']}/{J['tong']}"; s4['da_chay_giay'] = round(time.time() - J['bat_dau'])
    elif not chon_dong: s4 = {'tt': 'bo', 'khoa': khoa4, 'ly_do': 'bộ Nhánh 1 không có công cụ động' if n1 else 'không có công cụ động'}
    elif cho_tu_sinh: pass                                   # 11.2: đang chờ trả lời / đang tự soạn hồ sơ
    elif not hs and not dk and cho_phep is not False and (_co_the_tu_sinh or dung_agent): pass   # 11.3 (lỗi lộ 16/12): Docker tắt → chờ, không đánh dấu bỏ (trước: kẹt "bỏ" sau khi bật Docker)
    elif not hs: s4 = {'tt': 'bo', 'khoa': khoa4, 'tu_sinh': tsh, 'ly_do': f"ứng dụng {ung or '(không nêu)'} chưa có hồ sơ quét động (ho_so_ung_dung/<tên>.json theo _mau.json); không quét động được" + (f"; {ts['_ung_dung_tu_doan']}" if not ung and ts.get('_ung_dung_tu_doan') else '')}
    elif cho_phep is False: s4 = {'tt': 'bo', 'khoa': khoa4, 'ly_do': f'bạn không cho phép quét động ({nguon_cp})'}
    elif cho_phep is None:
        hoi.append({'id': 'quet_dong', 'noi_dung': f"Quét động ({', '.join(chon_dong)}) gửi yêu cầu dò tới {hs['host']} (mức dò, trong danh sách cho phép). Bạn cho phép không?",
                    'lua_chon': ['(a) cho phép → cho_phep_quet_dong=true', '(b) không → cho_phep_quet_dong=false (không có L1, D1, D2)']})
    elif not dk: pass                                         # chờ Docker
    else:
        # 10/12: hỏi GỘP các câu của bước quét động trong MỘT lượt (trước đây ZAP quét sâu → AJAX → bật app, mỗi lượt một câu)
        cho_tl = any(h['id'] == 'zap_sau' for h in hoi)
        if ('zap' in chon_dong or cho_tl) and nb['kieu_app'] == 'web' and nb['tin_cay_dieu_huong_js'] == 'suy đoán' and ts.get('zap_ajax') is None:
            hoi.append({'id': 'zap_ajax', 'noi_dung': ('ZAP sẽ chạy. ' if 'zap' in chon_dong else 'Nếu chạy ZAP: ') + f"Điều hướng dựng bằng JS: '{nb['dieu_huong_js']}' (suy đoán: {[x for x in nb['tham_so'] if x['ten'] == 'điều hướng dựng bằng JS'][0]['ly_do']}). Bật spider AJAX (-j) không? Bật thì ZAP chậm hơn nhiều.",
                        'lua_chon': ['(a) bật → zap_ajax=true', '(b) không → zap_ajax=false']}); cho_tl = True
        song, loi_song = F['QD'].kiem_song(hs['host'], giay=5)
        # sửa 09/12 22h: bật app TRƯỚC, rồi mới xét bước chuẩn bị (trước đây app vừa bật thì bỏ qua chuẩn bị)
        if not song and ts.get('bat_app') and ts.get('compose_file') and not s4.get('job_app'):
            r = F['chay_ung_dung'](compose_file=ts['compose_file'], hanh_dong='len', xac_nhan=True); s4['job_app'] = r.get('job_id'); ev.append('bật app')
            _cho(F, s4['job_app'], 90); song, loi_song = F['QD'].kiem_song(hs['host'], giay=30)
        if cho_tl and not song:                               # hỏi bật app cùng lượt với các câu ZAP
            hoi.append({'id': 'bat_app', 'noi_dung': f"App chưa phản hồi ở {hs['host']} ({loi_song[:80]}). Bật app bằng docker compose?",
                        'lua_chon': ['(a) bật → bat_app=true, compose_file="<đường dẫn docker-compose.yml>"', '(b) tự bật rồi gọi lại']})
        cb_cfg = doc_chuan_bi(F.get('THU_MUC_HO_SO'), ung)
        if cho_tl: song = None                                # còn câu chưa trả lời → chưa khởi chạy
        if song and cb_cfg and not s4.get('chuan_bi'):
            if ts.get('cho_phep_chuan_bi') is None:
                hoi.append({'id': 'chuan_bi', 'noi_dung': f"Có bước chuẩn bị app trong hồ sơ ({cb_cfg.get('mo_ta', '')}). Bước này có thể xóa/đặt lại dữ liệu app. Chạy trước khi quét động không?",
                            'lua_chon': ['(a) chạy → cho_phep_chuan_bi=true', '(b) không → cho_phep_chuan_bi=false']})
                song = None
            elif ts.get('cho_phep_chuan_bi'):
                try: s4['chuan_bi'] = {'ket_qua': chay_chuan_bi(cb_cfg, hs['host'], F['QD'].kiem_tra_muc_tieu)}
                except Exception as e: s4['chuan_bi'] = {'loi': str(e)[:160]}
                ev.append('chạy bước chuẩn bị app')
            else: s4['chuan_bi'] = {'bo': True}
        elif song and not cb_cfg and nb['can_thiet_lap'] and not s4.get('canh_bao_tl'):
            s4['canh_bao_tl'] = True
        if song is None: pass
        elif not song:
            hoi.append({'id': 'bat_app', 'noi_dung': f"App chưa phản hồi ở {hs['host']} ({loi_song[:80]}). Bật app bằng docker compose?",
                        'lua_chon': ['(a) bật → bat_app=true, compose_file="<đường dẫn docker-compose.yml>"', '(b) tự bật rồi gọi lại']})
        else:
            zg = int(ts.get('zap_gioi_han_giay') or ZAP_GIAY)
            r = F['chay_quet_dong'](ra_dir=Q, ung_dung=ung, cong_cu=chon_dong, xac_nhan=True, bat_zap=('zap' in chon_dong), zap_timeout_giay=zg,
                                    zap_ajax=(ts['zap_ajax'] if ts.get('zap_ajax') is not None else nb['zap_che_do'] == 'web + ajax'), openapi_spec=spec, timeout_moi_cong_cu_giay=max(900, zg + 200))
            if r.get('loi'): s4 = {'tt': 'loi', 'loi': r['loi']}
            else: s4 = {**s4, 'job': r['job_id'], 'tt': 'dang_chay', 'so_buoc': r.get('so_buoc'), 'bat_dau': time.time(), 'cong_cu': chon_dong, 'nguon_cho_phep': nguon_cp,
                        'zap_giay': zg if 'zap' in chon_dong else None, 'zap_che_do': nb['zap_che_do'] if 'zap' in chon_dong else None}; ev.append('bắt đầu quét động')
    st['G4'] = s4
    cb = s4.get('chuan_bi')
    if cb and cb.get('ket_qua'): chips4.append(_chip('chuẩn bị app', 'xong' if all(x['ok'] for x in cb['ket_qua']) else 'canh_bao', '; '.join(x['path'] + (': đạt' if x['ok'] else ': KHÔNG thấy chữ kiểm') + (' (trang báo: ' + x['thong_diep'] + ')' if x.get('thong_diep') else '') for x in cb['ket_qua'])))
    elif cb and cb.get('loi'): chips4.append(_chip('chuẩn bị app', 'canh_bao', 'lỗi: ' + cb['loi']))
    elif cb and cb.get('bo'): chips4.append(_chip('chuẩn bị app', 'bo', 'bạn chọn không chạy bước chuẩn bị'))
    if s4.get('canh_bao_tl'): chips4.append(_chip('cần thiết lập app', 'canh_bao', 'dự án có dấu hiệu cần thiết lập trước (G1) nhưng hồ sơ không có bước chuẩn bị: nếu đăng nhập lỗi, thiết lập app rồi lam_lai=["G4"]'))
    if s4.get('tt') == 'loi_dang_nhap' and 'dang_nhap' not in da_xem:
        hoi.append({'id': 'dang_nhap', 'noi_dung': f"Quét động không đăng nhập được vào {hs['host'] if hs else ung} nên các công cụ động không chạy. Thường do CSDL của app còn trống (app vừa bật) hoặc hồ sơ đăng nhập sai.",
                    'lua_chon': [('(a) để gateway chạy bước chuẩn bị app trong hồ sơ rồi quét lại → cho_phep_chuan_bi=true, lam_lai=["G4"]' if doc_chuan_bi(F.get('THU_MUC_HO_SO'), ung) else '(a) tự chuẩn bị app (tạo CSDL/tài khoản theo README) rồi gọi lại với lam_lai=["G4"]'), '(b) bỏ quét động lượt này → da_xem=["dang_nhap"]' + _hq(_tc('L1', 'D1', 'D2'), 'phát hiện tĩnh, ' + _tc('L0', 'L2', 'L3', 'L4'))]})
    if 'zap' in (s4.get('cong_cu') or chon_dong) and s4.get('tt') != 'bo':
        zg = s4.get('zap_giay') or int(ts.get('zap_gioi_han_giay') or ZAP_GIAY)
        che_do_zap = nb['zap_che_do'] if ts.get('zap_ajax') is None or nb['kieu_app'] == 'api' else ('web + ajax (bạn chọn)' if ts['zap_ajax'] else 'web (bạn chọn không AJAX)')
        chips4.append(_chip('zap', 'canh_bao', f"chế độ {che_do_zap}{' (suy đoán ở G1)' if che_do_zap == nb['zap_che_do'] else ''}; giới hạn cứng {zg} giây; ZAP tự dừng quét chủ động sau {QD.zap_gioi_han_noi_bo(zg, (ts['zap_ajax'] if ts.get('zap_ajax') is not None else nb['zap_che_do'] == 'web + ajax') and nb['kieu_app'] != 'api', nb['kieu_app'] != 'api') if hasattr(QD, 'zap_gioi_han_noi_bo') else '?'} phút để kịp ghi báo cáo → kết quả có thể chỉ là phần đã quét (phiếu 10.5)"))
    if s4.get('tt') in ('xong', 'loi_dang_nhap'):
        for x in s4['buoc_ket_qua']:
            if x['tt'] != 'ok': chips4.append(_chip(x['id'], 'canh_bao', f"{x['tt']}: {x['cuoi']}"))
        g4 = f"xong {s4.get('giay')} giây; công cụ {', '.join(s4['cong_cu'])}; cho phép: {s4.get('nguon_cho_phep')}"
        tt4 = 'canh_bao' if any(c['trang_thai'] == 'canh_bao' for c in chips4) else 'xong'
        if s4['tt'] == 'loi_dang_nhap': g4, tt4 = ('đăng nhập thất bại, công cụ động không chạy; ' + g4, 'bo' if 'dang_nhap' in da_xem else 'cho')
    elif s4.get('tt') == 'bo': g4, tt4 = s4['ly_do'] + _hq('phát hiện động, ' + _tc('L1', 'D1', 'D2', 'L4'), 'phát hiện tĩnh, ' + _tc('L0', 'L2', 'L3')), 'bo'
    elif s4.get('tt') == 'loi': g4, tt4 = 'lỗi: ' + str(s4.get('loi'))[:200], 'loi'
    elif s4.get('job'): g4, tt4 = f"đang chạy {s4.get('tien_do', '0/' + str(s4.get('so_buoc')))} bước, {s4.get('da_chay_giay', 0)} giây; công cụ {', '.join(s4['cong_cu'])}", 'dang_chay'
    elif tsh.get('dang_dung') is not None and not hoi: g4, tt4 = f"đang dựng/bật app để soạn hồ sơ ({tsh['dang_dung']} giây); công cụ dự kiến: {', '.join(chon_dong)}", 'dang_chay'
    elif any(y['id'] in ('compose', 'ho_so') for y in yeu) and not hoi: g4, tt4 = f"chờ agent soạn {', '.join(y['id'] for y in yeu if y['id'] in ('compose', 'ho_so'))} (xem yeu_cau_soan); công cụ dự kiến: {', '.join(chon_dong)}", 'cho'
    else: g4, tt4 = f"chờ bạn trả lời{': ' + ', '.join(h['id'] for h in hoi) if hoi else ''}; công cụ dự kiến: {', '.join(chon_dong) or 'không'}", 'cho'   # 11.12 (H2)
    buoc.append({'id': 'G4', 'trang_thai': tt4, 'tom_tat': g4, 'chips': chips4})

    # G5 truy vết (chỉ khi G3 xong và G4 xong/bỏ)
    s5 = st.get('G5') or {}
    s4_xong = s4.get('tt') in ('xong', 'bo', 'loi') or (s4.get('tt') == 'loi_dang_nhap' and 'dang_nhap' in da_xem)
    san_sang = s3.get('tt') == 'xong' and not s3.get('chay_lai_job') and s4_xong and s2.get('tt') in ('xong', 'loi')
    if san_sang and s5.get('tt') not in ('xong', 'loi'):
        so_route = s2.get('so_route') or 0
        jid = s5.get('job') if _job(F, s5.get('job')) else None
        if not jid:
            hong = cach_ly_tep_hong(Q)
            if hong: s5['hong'] = s5.get('hong', []) + [list(x) for x in hong]; ev.append('cách ly tệp hỏng: ' + ', '.join(x[0] for x in hong))
        if not jid: jid = F['truy_vet'](quet_tho_dir=Q, ra_file=KQ, route_map=(RM if so_route else None), mot_dich_vu=(None if nb['nhieu_dich_vu'] else (ung or ten_repo.lower())))['job_id']
        r = {'job_id': jid}
        J = _cho(F, jid, 120)
        k = (J or {}).get('ket_qua') or {}
        hong_cu = s5.get('hong', [])
        if not J or J['trang_thai'] != 'xong': s5 = {'tt': 'dang_chay', 'job': r['job_id'], 'hong': hong_cu}
        elif k.get('loi'): s5 = {'tt': 'loi', 'loi': k['loi']}
        else:
            s5 = {'tt': 'xong', 'giay': J.get('giay'), 'tong_phat_hien': k['tong_phat_hien'], 'theo_cong_cu': k['theo_cong_cu'], 'so_canh': k['so_canh'], 'canh_bao': k.get('canh_bao'), 'hong': hong_cu}
            # 11.2 (B1, B2) + 11.3 (S3): truy_vet_dong với route theo chuỗi + route agent soạn (đã kiểm), D2 theo URL
            _dong_bo_sung(F, W, repo, KQ, RM, KD, so_route, ung or TSU.ten_app(repo), nds, yeu, so_an, ev, da_xem, s5)
            ev.append('chạy truy vết')
    elif s5.get('tt') == 'xong' and ('route_bo_sung' in nds or not s5.get('da_xet_agent')):   # 11.3: agent gửi route bổ sung ở lượt sau → tính lại truy vết động + cây
        co_moi = 'route_bo_sung' in nds
        _dong_bo_sung(F, W, repo, KQ, RM, KD, s2.get('so_route') or 0, ung or TSU.ten_app(repo), nds, yeu, so_an, ev, da_xem, s5)
        if co_moi: st['G6'] = {}
    st['G5'] = s5
    if s5.get('tt') == 'xong':
        sc = s5['so_canh']; dg = s5.get('dong') or {}
        ch = [_chip(x, 'canh_bao', x) for x in (s5.get('canh_bao') or [])]
        if dg.get('D1_agent_canh') or s5.get('route_agent'):
            ra = s5.get('route_agent') or {}
            ch.append(_chip('route bổ sung agent soạn', 'xong' if not ra.get('loai') else 'canh_bao', f"D1 qua route agent soạn {dg.get('D1_agent_canh', 0)} cạnh / {dg.get('D1_agent_phat_hien', 0)} phát hiện (AI-analyzed, đã kiểm có trong mã)"
                              + (f"; lần gửi gần nhất {ra.get('hop_le')}/{ra.get('nhan')} mục đạt" + (', bị loại: ' + '; '.join(str(x['ly_do'])[:80] for x in ra['loai'][:3]) if ra.get('loai') else '') if ra else '')))
        if dg.get('D1_theo_chuoi_canh') or dg.get('D2_theo_url_canh'):
            ch.append(_chip('truy vết khi route map thiếu', 'xong', f"{dg.get('khong_khop_route', 0)} phát hiện động có họ không khớp route map → D1 theo chuỗi (suy đoán: đoạn URL tìm thấy dạng chuỗi trong mã) {dg.get('D1_theo_chuoi_canh', 0)} cạnh / {dg.get('D1_theo_chuoi_phat_hien', 0)} phát hiện; D2 theo URL {dg.get('D2_theo_url_cum', 0)} cụm (phiếu 11.2)"))
        elif dg.get('khong_khop_route'):
            ch.append(_chip('truy vết khi route map thiếu', 'canh_bao', f"{dg['khong_khop_route']} phát hiện động có họ không khớp route map và không tìm được đoạn URL nào dạng chuỗi trong mã → không nối về mã"))
        if s5.get('loi_dong'): ch.append(_chip('truy vết động', 'canh_bao', 'lỗi: ' + s5['loi_dong']))
        ch += [_chip(f'tệp hỏng {a}', 'canh_bao', f'{b}; đã chuyển sang quet/_hong/, truy vết chạy không có tệp này') for a, b in (s5.get('hong') or [])]
        buoc.append({'id': 'G5', 'trang_thai': 'canh_bao' if ch else 'xong', 'chips': ch,
                     'tom_tat': f"{s5['tong_phat_hien']} phát hiện; {TEN_CANH['L1']} (L1) {sc.get('L1', 0)}; {TEN_CANH['D2']} (D2) {dg.get('D2_canh', 0)}; {TEN_CANH['D1']} (D1) {dg.get('D1_canh', 0)} cạnh / {dg.get('D1_phat_hien', 0)} phát hiện động; {TEN_CANH['L0']} (L0) {sc.get('L0', 0)}, {TEN_CANH['L2']} (L2) {sc.get('L2', 0)}, {TEN_CANH['L3']} (L3) {sc.get('L3', 0)}, {TEN_CANH['L4']} (L4) {sc.get('L4', 0)}"})
    elif s5.get('tt') == 'loi': buoc.append({'id': 'G5', 'trang_thai': 'loi', 'tom_tat': 'lỗi: ' + str(s5['loi'])[:200], 'chips': []})
    else: buoc.append({'id': 'G5', 'trang_thai': 'chua', 'tom_tat': 'chờ quét tĩnh và quét động xong (hoặc quét động bị bỏ)', 'chips': []})

    # G6 báo cáo
    s6 = st.get('G6') or {}
    if s5.get('tt') == 'xong' and s6.get('tt') != 'xong':
        try: F['bao_cao_vet'](ket_qua_file=KQ, ra_html=BC); s6 = {'tt': 'xong'}; ev.append('sinh báo cáo')
        except Exception as e: s6 = {'tt': 'loi', 'loi': str(e)[:200]}
        if s6.get('tt') == 'xong':                                   # 10/12: cây ưu tiên, lỗi chỉ thành ⚠️
            try:
                c = (F['cay_uu_tien'] if 'cay_uu_tien' in F else _cay_uu_tien)(W, ts.get('trace_nhanh1'))
                s6['cay'] = {'html': os.path.join(W, 'cay_uu_tien.html'), 'tong': c['tong_phat_hien'], 'dong': c['so_dong_cap_1'], **{k: len(v) for k, v in c['nhom'].items()}}
                ev.append('sinh cây ưu tiên')
            except Exception as e: s6['cay_loi'] = f'{type(e).__name__}: {e}'[:200]
    st['G6'] = s6
    if s6.get('tt') == 'xong':
        ch6 = []
        if s6.get('cay'):
            cy = s6['cay']
            ch6.append(_chip('cây ưu tiên', 'xong', f"{cy['html']} — {cy['tong']} phát hiện → {cy['dong']} dòng: sửa ngay {cy['sua_ngay']}, nên xem {cy['nen_xem']}, theo dõi {cy['theo_doi']}, chưa kiểm được {cy['chua_kiem']} (mở bằng trình duyệt; có nút Xuất PDF)"))
        elif s6.get('cay_loi'):
            ch6.append(_chip('cây ưu tiên', 'canh_bao', 'không sinh được: ' + s6['cay_loi'] + _hq('cây ưu tiên', 'báo cáo HTML, trace và mọi kết quả truy vết')))
        buoc.append({'id': 'G6', 'trang_thai': 'xong', 'tom_tat': 'báo cáo HTML: ' + BC, 'chips': ch6})
    elif s6.get('tt') == 'loi': buoc.append({'id': 'G6', 'trang_thai': 'loi', 'tom_tat': 'lỗi: ' + s6['loi'], 'chips': []})
    else: buoc.append({'id': 'G6', 'trang_thai': 'chua', 'tom_tat': 'chờ truy vết', 'chips': []})

    for b in buoc: b['ten'] = TEN_BUOC[b['id']]
    if any(b['trang_thai'] == 'loi' for b in buoc if b['id'] in ('G3', 'G5')) : qd = 'D'
    elif hoi or yeu: qd = 'C'
    elif any(b['trang_thai'] in ('dang_chay', 'chua') for b in buoc): qd = 'R'
    elif any(b['trang_thai'] in ('bo', 'loi', 'canh_bao') for b in buoc if b['id'] in ('G2', 'G3', 'G4', 'G5')): qd = 'B'
    else: qd = 'A'
    if so_an: st.setdefault('nguon_agent', []).extend(so_an)
    return {'luot': luot_so, 'luc': time.strftime('%Y-%m-%d %H:%M:%S'), 'tham_so': {k: (v if k != 'noi_dung_soan' else {i: 'sha256 ' + SA.sha(x) for i, x in (v or {}).items()}) for k, v in ts.items()},
            'quyet_dinh': qd, 'cay': buoc, 'cau_hoi': hoi, 'yeu_cau_soan': yeu, 'agent_soan_luot_nay': so_an,
            'nhan_biet': nb, 'nhanh1': n1, 'trang_thai_buoc': st, 'cau_tra_loi': tl, 'su_kien': [{'luot': luot_so, 'mo_ta': x} for x in (((['làm lại ' + ', '.join(lam_lai)] if lam_lai else []) + ev) or ['xem lại trạng thái'])],
            'tep': {'route_map': RM, 'quet': Q, 'ket_qua_truy_vet': KQ, 'truy_vet_dong': KD, 'bao_cao': BC},
            'phu_de': f"lượt {luot_so} · quyết định {qd} · {QD_TEN[qd]}"}


# ---------------- trình bày ----------------
def trinh_bay_md(L, duong_dan_view):
    n = []
    n.append(f"### Gateway Nhánh 2 · {os.path.basename(os.path.normpath(L['tham_so']['repo_path']))} · lượt {L['luot']}")
    n.append(f"**Quyết định: {L['quyet_dinh']} · {QD_TEN[L['quyet_dinh']]}**" + (f" ({len(L['cau_hoi'])} câu hỏi)" if L['cau_hoi'] else ''))
    n.append('Ký hiệu: ❓ chờ bạn trả lời · ⚠️ cảnh báo · ⏭️ bỏ. Dòng không có ký hiệu là đã xong, đang chạy hoặc chỉ để thông tin.')
    n.append(''); n.append('#### 1. Cây quyết định')
    for b in L['cay']:
        kh = KY_HIEU.get(b['trang_thai'], '')
        nhan = {'dang_chay': ' (đang chạy)', 'chua': ' (chưa tới)', 'loi': ' (lỗi)'}.get(b['trang_thai'], '')
        n.append(f"- {kh + ' ' if kh else ''}**{b['ten']} ({b['id']}){nhan}:** {b['tom_tat']}")
        for c in b['chips']:
            k = KY_HIEU.get(c['trang_thai'], '')
            n.append(f"  - {k + ' ' if k else ''}{c['ten']}" + (f": {c['ly_do']}" if c['ly_do'] and c['ly_do'] != c['ten'] else ''))
    n.append(''); n.append('#### 2. Câu hỏi cho bạn')
    if L['cau_hoi']:
        for i, h in enumerate(L['cau_hoi'], 1):
            n.append(f"{i}. {h['noi_dung']}")
            for x in h['lua_chon']: n.append(f'   - {x}')
    else: n.append('Không có.')
    if L.get('yeu_cau_soan'):
        n.append(''); n.append('**Yêu cầu soạn cho agent (phiếu 11.3)** — agent đọc mã rồi gửi lại `noi_dung_soan`; gateway kiểm trước khi dùng (chi tiết khuôn ở khóa `yeu_cau_soan`):')
        for y in L['yeu_cau_soan']:
            n.append(f"- `{y['id']}` ({y['mode']}): {y['muc_dich']}" + (f" — LẦN TRƯỚC BỊ TỪ CHỐI: {'; '.join(map(str, y.get('loi_lan_truoc') or []))[:200]}" if y.get('loi_lan_truoc') else ''))
    n.append(''); n.append('#### 3. Kết quả truy vết')
    s5 = L['trang_thai_buoc'].get('G5') or {}
    if s5.get('tt') == 'xong':
        sc = s5['so_canh']; dg = s5.get('dong') or {}
        n.append('| Loại liên kết (mạnh → yếu) | Nghĩa là | Số |'); n.append('|---|---|---|')
        n.append(f"| {TEN_CANH['L1']} (L1) | lỗi quét tĩnh thấy trong mã, quét động thấy trên cùng URL, cùng loại lỗi | {sc.get('L1', 0)} cạnh |")
        n.append(f"| {TEN_CANH['D2']} (D2) | hai công cụ quét động khác nhau cùng thấy một loại lỗi trên cùng URL | {dg.get('D2_canh', 0)} cạnh, {dg.get('D2_cum', 0)} cụm |")
        n.append(f"| {TEN_CANH['D1']} (D1) | lỗi quét động thấy, chỉ ngược về hàm xử lý URL đó trong mã | {dg.get('D1_canh', 0)} cạnh, {dg.get('D1_phat_hien', 0)} phát hiện động ({dg.get('D1_phat_hien_chua_co_L1', 0)} chưa được mã xác nhận)" + (f"; trong đó theo chuỗi (suy đoán) {dg.get('D1_theo_chuoi_canh', 0)} cạnh" if dg.get('D1_theo_chuoi_canh') else '') + (f"; qua route agent soạn {dg.get('D1_agent_canh', 0)} cạnh" if dg.get('D1_agent_canh') else '') + " |")
        NGHIA = {'L0': 'hai công cụ quét tĩnh khác nhau thấy cùng loại lỗi ở cùng chỗ trong mã', 'L2': 'cùng một tệp chứa bí mật được thấy ở hai pha khác nhau (ví dụ trong mã và lộ ra khi app chạy)',
                 'L3': 'thư viện có lỗ hổng trong tệp phụ thuộc nối với cùng thư viện trong image Docker', 'L4': 'cấu hình sai (Dockerfile, compose) nối với cảnh báo khi container chạy'}
        for m in ('L0', 'L2', 'L3', 'L4'): n.append(f"| {TEN_CANH[m]} ({m}) | {NGHIA[m]} | {sc.get(m, 0)} cạnh |")
        n.append('Phát hiện theo công cụ: ' + ', '.join(f'{k} {v}' for k, v in sorted(s5['theo_cong_cu'].items())))
    else: n.append('Chưa có (truy vết chưa chạy).')
    n.append(''); n.append('#### 4. Nguồn và trace')
    n.append('- Số trong bảng lấy từ đầu ra truy_vet (lõi, không sửa) và truy_vet_dong (phiếu 9.1); nhận biết dự án theo quy tắc cố định (gateway2.nhan_biet), chỗ ghi "suy đoán" là suy đoán.')
    if L.get('nhanh1'): n.append(f"- Bộ công cụ từ gateway Nhánh 1: `{L['nhanh1']['tep']}` (lượt {L['nhanh1']['luot']})")
    n.append('- Thay đổi ở lượt này: ' + '; '.join(e['mo_ta'] for e in L['su_kien']))
    n.append(f'- Trang xem: hiện trong khung chat (nếu ứng dụng chat hỗ trợ giao diện MCP); bản tệp: `{duong_dan_view}`')
    return '\n'.join(n)


def doc(W):
    p = os.path.join(W, 'gateway2_trace.json')
    return json.load(open(p, encoding='utf-8')) if os.path.exists(p) else None


def ghi(W, L, repo):
    os.makedirs(W, exist_ok=True)
    p = os.path.join(W, 'gateway2_trace.json')
    tr = doc(W) or {'phien_ban_gateway': 'nhanh2-1', 'repo': repo, 'tieu_de': 'Gateway Nhánh 2 · ' + os.path.basename(os.path.normpath(repo)), 'luot': []}
    tr['luot'].append(L); tr['hien_tai'] = L['luot']
    with open(p + '.tmp', 'w', encoding='utf-8') as f: json.dump(tr, f, ensure_ascii=False, indent=1)
    os.replace(p + '.tmp', p)
    v = os.path.join(W, 'gateway2_view.html')
    html = open(MAU_VIEW, encoding='utf-8').read().replace('/*__TRACE__*/null', json.dumps(tr, ensure_ascii=False).replace('</', '<\\/'))
    with open(v + '.tmp', 'w', encoding='utf-8') as f: f.write(html)
    os.replace(v + '.tmp', v)
    return p, v
