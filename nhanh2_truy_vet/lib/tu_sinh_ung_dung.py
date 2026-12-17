# -*- coding: utf-8 -*-
"""Phiếu 11.2 (A3, A4, 15/12/2026): tự soạn compose (từ Dockerfile + lệnh `docker run` trong README) và hồ sơ quét động
KHÔNG ĐĂNG NHẬP (từ container đang chạy + route map) cho repo lạ. Mọi thứ ở đây là SUY ĐOÁN, gateway hỏi người dùng trước khi dùng.
Không viết lệnh quét; chỉ đọc `docker compose ps` / `docker inspect` và ghi tệp."""
import json, os, re, socket, subprocess

TEN_COMPOSE = ('docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml')


def chuan_ten(x):
    return re.sub(r'[^a-z0-9]', '', (x or '').lower())


def ten_app(repo):
    return chuan_ten(re.split(r'[\\/]', repo.rstrip('\\/'))[-1])


def compose_cua_repo(repo):
    for t in TEN_COMPOSE:
        p = os.path.join(repo, t)
        if os.path.isfile(p): return p
    return None


def _cong_trong():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); c = s.getsockname()[1]; s.close(); return c


def doc_readme_docker_run(repo):
    """Lệnh `docker run` đầu tiên có -p trong README*: trả {'cong': cổng container, 'env': {...}} hoặc None."""
    for f in sorted(os.listdir(repo)):
        if not f.lower().startswith('readme'): continue
        try: t = open(os.path.join(repo, f), encoding='utf-8', errors='replace').read()
        except OSError: continue
        for dong in t.splitlines():
            if 'docker run' not in dong or not re.search(r'\s-p\s', dong): continue
            m = re.search(r'\s-p\s+(?:[\d.]+:)?(\d+):(\d+)', dong)
            if not m: continue
            env = dict(re.findall(r'\s-e\s+([A-Za-z_][A-Za-z0-9_]*)=([^\s`"\']+)', dong))
            return {'cong': int(m.group(2)), 'env': env, 'dong': dong.strip()[:200]}
    return None


def soan_compose(repo, ra_thu_muc):
    """A4: compose cho repo chưa có compose. Trả (đường dẫn, mô tả) hoặc (None, lý do)."""
    df = os.path.join(repo, 'Dockerfile')
    if not os.path.isfile(df): return None, 'không có Dockerfile ở gốc repo'
    t = open(df, encoding='utf-8', errors='replace').read()
    ex = re.findall(r'^\s*EXPOSE\s+(\d+)', t, re.M | re.I)
    rd = doc_readme_docker_run(repo)
    cong = (rd or {}).get('cong') or (int(ex[0]) if ex else None)
    if not cong: return None, 'không tìm được cổng app (không có EXPOSE trong Dockerfile, không có `docker run -p` trong README)'
    env = (rd or {}).get('env') or {}
    ten = ten_app(repo); cong_may = _cong_trong()
    os.makedirs(ra_thu_muc, exist_ok=True); p = os.path.join(ra_thu_muc, 'docker-compose.yml')
    q = lambda s: "'" + str(s).replace("'", "''") + "'"
    L = [f'# Tự soạn bởi gateway Nhánh 2 (phiếu 11.2, SUY ĐOÁN) từ Dockerfile' + (' và README' if rd else '') + '. Sửa tay nếu app cần thêm dịch vụ/biến môi trường.',
         f'name: gr2auto_{ten}', 'services:', '  app:', f'    build: {q(repo)}', f'    image: gr2auto/{ten}:latest', f'    container_name: gr2auto-{ten}']
    if env: L += ['    environment:'] + [f'      {k}: {q(v)}' for k, v in env.items()]
    L += [f'    ports: [{q(f"127.0.0.1:{cong_may}:{cong}")}]', f'    networks: [gr2auto_{ten}]', 'networks:', f'  gr2auto_{ten}: {{name: gr2auto_{ten}}}']
    open(p, 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    mo_ta = f"cổng app {cong} ({'README: ' + rd['dong'] if rd else 'EXPOSE trong Dockerfile'}), cổng máy 127.0.0.1:{cong_may}" + (f", biến môi trường {', '.join(env)} (từ README)" if env else '')
    return p, mo_ta


def _chay(lenh, giay=60):
    r = subprocess.run(lenh, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=giay)
    return r.returncode, r.stdout, r.stderr


def container_cua_compose(compose_file):
    """Container đang chạy của compose có cổng công bố ra máy: [{'ten','dich_vu','cong_trong','cong_may','mang':[...]}]."""
    ma, out, err = _chay(['docker', 'compose', '-f', compose_file, 'ps', '--format', 'json'])
    if ma != 0: raise RuntimeError('docker compose ps lỗi: ' + err[-200:])
    ds = []
    txt = out.strip()
    items = json.loads(txt) if txt.startswith('[') else [json.loads(x) for x in txt.splitlines() if x.strip()]
    for it in items:
        pubs = [p for p in (it.get('Publishers') or []) if p.get('PublishedPort')]
        if not pubs: continue
        ma2, o2, _ = _chay(['docker', 'inspect', '-f', '{{json .NetworkSettings.Networks}}', it['Name']])
        mang = sorted(json.loads(o2).keys()) if ma2 == 0 and o2.strip() else []
        ds.append({'ten': it['Name'], 'dich_vu': it.get('Service'), 'cong_trong': pubs[0]['TargetPort'], 'cong_may': pubs[0]['PublishedPort'], 'mang': mang})
    return ds


THAM_SO = [r'req\.query\.(\w+)', r'req\.query\[[\'"](\w+)[\'"]\]', r'request\.args\.get\([\'"](\w+)[\'"]', r'request\.args\[[\'"](\w+)[\'"]\]',
           r'\$_GET\[[\'"](\w+)[\'"]\]', r'Query\(\)\.Get\("(\w+)"\)', r'\.Query\("(\w+)"\)', r'\.FormValue\("(\w+)"\)', r'getParameter\("(\w+)"\)']


def url_tu_route_map(repo, route_map_file, toi_da=40):
    """URL cho nuclei: route GET của route map, tham số đường dẫn → 1; tham số truy vấn lấy từ thân hàm xử lý (mẫu req.query.x, request.args.get('x')…)."""
    try: RM = json.load(open(route_map_file, encoding='utf-8'))
    except Exception: return []
    out = []
    for r in RM:
        if (r.get('method') or 'GET').upper() not in ('GET', 'ALL') or not r.get('route'): continue
        u = re.sub(r'\{[^}]+\}|:[A-Za-z_]\w*', '1', r['route'])
        ts = []
        try:
            L = open(os.path.join(repo, r['file']), encoding='utf-8', errors='replace').read().splitlines()[max(0, r['line_start'] - 1):r['line_end']]
            for pat in THAM_SO:
                for x in re.findall(pat, '\n'.join(L)):
                    if x not in ts: ts.append(x)
        except Exception: pass
        u = u + ('?' + '&'.join(f'{x}=test' for x in ts) if ts else '')
        if u not in out: out.append(u)
    co = [x for x in out if '?' in x]; khong = [x for x in out if '?' not in x]
    return (co + khong)[:toi_da]


def soan_ho_so(ten, ct, kieu_app, urls):
    return {'_ghi_chu': 'Tự soạn bởi gateway Nhánh 2 (phiếu 11.2, SUY ĐOÁN): không đăng nhập; container/cổng/mạng đọc từ docker compose ps; URL nuclei từ route map. '
                        'App có đăng nhập thì quét chỉ chạm trang công khai: sửa "kieu" và "dang_nhap" theo _mau.json.',
            'ten': ten, 'net': f"http://{ct['ten']}:{ct['cong_trong']}", 'host': f"http://localhost:{ct['cong_may']}", 'mang': (ct['mang'] or ['bridge'])[0],
            'kieu': 'khong', 'zap': 'api' if kieu_app == 'api' else 'web', 'container': ct['ten'], 'loai_tru_zap': '.*/logout.*', 'urls': urls, 'tu_sinh': True}


def ghi_ho_so(thu_muc_ho_so, ten, d):
    p = os.path.join(thu_muc_ho_so, f'{ten}.json')
    if os.path.exists(p): raise RuntimeError(f'đã có tệp hồ sơ {p}; không ghi đè')
    json.dump(d, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    return p
