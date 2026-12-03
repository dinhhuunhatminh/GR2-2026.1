"""Nạp repo cho Nhánh 1 (v12): đọc một thư mục repo, tự phát hiện tệp artifact, kiểm tra tối thiểu, và dựng mô tả dự án.
Chỉ đọc: không sửa repo, không chạy mã, không gọi Docker. YAML đọc bằng safe_load. Luật theo NapRepo/TIEU_CHI.md (17/11/2026).
"""
import json, os, re, shutil, stat, subprocess, time

LOP_BO_QUA = {'node_modules', 'vendor', 'test', 'tests', '__tests__', '.git', 'dist', 'build', 'venv', '.venv', '__pycache__',
              'site-packages', 'third_party', 'bower_components', '.tox', '.mypy_cache'}
PHAN_MO_RONG = {'.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.ts': 'typescript', '.tsx': 'typescript',
                '.py': 'python', '.java': 'java', '.go': 'go', '.php': 'php'}
LOCK_TEN = {'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'requirements.txt', 'poetry.lock', 'Pipfile.lock', 'go.mod', 'composer.lock',
            'Gemfile.lock', 'pom.xml', 'gradle.lockfile', 'Cargo.lock', 'packages.lock.json'}
TOI_DA_TEP = 2_000_000          # byte; tệp lớn hơn thì không đọc nội dung
LUA_CHON = ('sua_roi_nap_lai', 'bo_tep_va_tiep_tuc', 'toi_xac_nhan_tep_dung')
LUA_CHON_NHAN = {'sua_roi_nap_lai': 'sua', 'bo_tep_va_tiep_tuc': 'bo', 'toi_xac_nhan_tep_dung': 'xac_nhan'}
TAC_DONG = {
    'dockerfile': 'mất: hadolint, dockle, phần image của grype, phần Dockerfile của kics/checkov/trivy',
    'docker_compose': 'mất: docker_bench, phần compose của kics',
    'gh_actions': 'mất: phần GitHub Actions của checkov',
    'terraform': 'mất: phần Terraform của trivy/checkov/kics',
    'cloudformation': 'mất: phần CloudFormation của trivy/checkov/kics',
    'k8s': 'mất: phần Kubernetes của trivy/checkov/kics',
    'lockfile': 'mất: osv-scanner, phần thư viện của grype',
}


def _doc(p):
    if os.path.getsize(p) > TOI_DA_TEP: return None
    with open(p, 'rb') as f: b = f.read()
    return b.decode('utf-8-sig', errors='replace').replace('\r\n', '\n').replace('\r', '\n')


def _yaml(txt):
    import yaml
    return yaml.safe_load(txt)


# ---------- kiểm tra từng loại: trả (so_goi hoặc None, ly_do_loi hoặc None) ----------
def _kt_dockerfile(txt):
    if txt is None: return None, 'tệp quá lớn để đọc'
    dong = [l.strip() for l in txt.split('\n')]
    if not any(dong): return None, 'Dockerfile rỗng'
    code = [l for l in dong if l and not l.startswith('#')]
    if not code: return None, 'Dockerfile chỉ có chú thích, không có lệnh nào'
    if not any(re.match(r'(?i)^FROM\s+\S', l) for l in code): return None, 'Dockerfile không có dòng FROM'
    return None, None


def _kt_compose(txt):
    if txt is None: return None, 'tệp quá lớn để đọc'
    if not txt.strip(): return None, 'tệp compose rỗng'
    try: d = _yaml(txt)
    except Exception as e: return None, f'không phải YAML hợp lệ ({type(e).__name__})'
    if not isinstance(d, dict): return None, 'YAML không phải dạng khóa-giá trị ở gốc'
    if 'services' not in d and 'include' not in d: return None, 'không có khóa services (cũng không có include)'
    return None, None


def _kt_workflow(txt):
    if txt is None: return None, 'tệp quá lớn để đọc'
    if not txt.strip(): return None, 'workflow rỗng'
    try: d = _yaml(txt)
    except Exception as e: return None, f'không phải YAML hợp lệ ({type(e).__name__})'
    if not isinstance(d, dict): return None, 'YAML không phải dạng khóa-giá trị ở gốc'
    thieu = [k for k, co in (('on', ('on' in d or True in d)), ('jobs', 'jobs' in d)) if not co]   # YAML 1.1 đọc "on" thành True
    if thieu: return None, 'thiếu khóa ' + ', '.join(thieu)
    return None, None


def _yaml_cfn(txt):
    import yaml
    class L(yaml.SafeLoader): pass
    def _tag(loader, suffix, node):
        if isinstance(node, yaml.ScalarNode): return loader.construct_scalar(node)
        if isinstance(node, yaml.SequenceNode): return loader.construct_sequence(node)
        return loader.construct_mapping(node)
    L.add_multi_constructor('!', _tag)
    return yaml.load(txt, Loader=L)


def _kt_terraform(txt):
    if txt is None: return None, 'tệp quá lớn để đọc'
    if not txt.strip(): return None, 'tệp Terraform rỗng'
    if not re.search(r'(?m)^\s*(resource|module|provider|terraform|variable|data|locals|output)\b', txt): return None, 'không có khối Terraform nào (resource, module, provider, terraform, variable, data, locals, output)'
    return None, None


def _kt_cfn(txt, ten):
    if txt is None: return None, 'tệp quá lớn để đọc'
    try: d = json.loads(txt) if ten.lower().endswith('.json') else _yaml_cfn(txt)
    except Exception as e: return None, f'không đọc được (JSON/YAML hỏng: {type(e).__name__})'
    if not isinstance(d, dict): return None, 'không phải dạng khóa-giá trị ở gốc'
    rs = d.get('Resources')
    if not isinstance(rs, dict) or not rs: return None, 'Resources rỗng hoặc không phải dạng khóa-giá trị'
    return None, None


def _kt_k8s(txt):
    if txt is None: return None, 'tệp quá lớn để đọc'
    try: docs = [x for x in __import__('yaml').safe_load_all(txt) if x is not None]
    except Exception as e: return None, f'không phải YAML hợp lệ ({type(e).__name__})'
    if not docs: return None, 'không có tài liệu nào'
    for d in docs:
        if not isinstance(d, dict): return None, 'có tài liệu không phải dạng khóa-giá trị'
        thieu = [k for k in ('apiVersion', 'kind') if k not in d]
        if 'metadata' not in d and d.get('kind') not in ('List', 'Kustomization', 'Component', 'Config'): thieu.append('metadata')
        if thieu: return None, 'thiếu khóa ' + ', '.join(thieu)
    return None, None


def _nhan_dien_noi_dung(ten, txt):
    """Terraform theo đuôi; CloudFormation và Kubernetes theo nội dung. Trả (loại hoặc None, ghi chú hoặc None)."""
    low = ten.lower()
    if low.endswith('.tf'): return 'terraform', None
    if txt is None: return None, None
    if low.endswith(('.yaml', '.yml', '.json', '.template')):
        if 'AWSTemplateFormatVersion' in txt or (re.search(r'(?m)^\s*"?Resources"?\s*:', txt) and 'AWS::' in txt): return 'cloudformation', None
        if low in ('chart.yaml', 'chart.yml'): return None, 'Chart.yaml của Helm, bỏ qua (không phải manifest Kubernetes)'
        if low.endswith(('.yaml', '.yml')) and re.search(r'(?m)^apiVersion:\s*\S+', txt):
            if '{{' in txt: return None, 'Helm template (có {{ }}), bỏ qua'
            return 'k8s', None
    return None, None


def _json(txt):
    try: return json.loads(txt)
    except Exception: return None


def _dem_npm(d, vao=None):
    n = 0
    if isinstance(d.get('packages'), dict):
        n = sum(1 for k, v in d['packages'].items() if k and isinstance(v, dict) and v.get('version'))
        if n: return n
    def rec(m):
        c = 0
        for _, v in (m or {}).items():
            if isinstance(v, dict):
                if v.get('version'): c += 1
                c += rec(v.get('dependencies'))
        return c
    return rec(d.get('dependencies'))


def _kt_lock(ten, txt):
    """Trả (số gói có phiên bản, lý do lỗi)."""
    if txt is None: return None, 'tệp quá lớn để đọc'
    if not txt.strip(): return None, 'lockfile rỗng'
    n = 0
    if ten in ('package-lock.json', 'Pipfile.lock', 'composer.lock', 'packages.lock.json'):
        d = _json(txt)
        if not isinstance(d, dict): return None, 'không phải JSON hợp lệ'
        if ten == 'package-lock.json': n = _dem_npm(d)
        elif ten == 'Pipfile.lock': n = sum(1 for s in ('default', 'develop') for v in (d.get(s) or {}).values() if isinstance(v, dict) and v.get('version'))
        elif ten == 'composer.lock': n = sum(1 for s in ('packages', 'packages-dev') for v in (d.get(s) or []) if isinstance(v, dict) and v.get('version'))
        else: n = sum(1 for fw in (d.get('dependencies') or {}).values() if isinstance(fw, dict) for v in fw.values() if isinstance(v, dict) and (v.get('resolved') or v.get('version')))
    elif ten == 'yarn.lock':
        n = len(re.findall(r'(?m)^\s+version:?\s+"?[^\s"]+', txt))
        if n == 0 and not re.search(r'(?m)^\S.*:\s*$', txt): return None, 'không đúng định dạng yarn.lock'
    elif ten == 'pnpm-lock.yaml':
        try: d = _yaml(txt)
        except Exception as e: return None, f'không phải YAML hợp lệ ({type(e).__name__})'
        if not isinstance(d, dict): return None, 'không đúng định dạng pnpm-lock.yaml'
        n = len(d.get('packages') or {}) or len(d.get('snapshots') or {})
    elif ten == 'requirements.txt':
        n = sum(1 for l in txt.split('\n') if re.match(r'^\s*[A-Za-z0-9_.\-\[\]]+\s*===?\s*[^\s#;]+', l))
    elif ten in ('poetry.lock', 'Cargo.lock'):
        n = len(re.findall(r'(?m)^\[\[package\]\]', txt))
        n = min(n, len(re.findall(r'(?m)^version\s*=\s*"[^"]+"', txt)))
    elif ten == 'go.mod':
        if not re.search(r'(?m)^module\s+\S', txt): return None, 'không đúng định dạng go.mod (thiếu dòng module)'
        n = len(re.findall(r'(?m)^\s*(?:require\s+)?[\w.\-]+(?:/[\w.\-~]+)+\s+v\d[\w.\-+]*', txt))
    elif ten == 'Gemfile.lock':
        n = len(re.findall(r'(?m)^ {4}[\w.\-]+ \(\d[^)]*\)', txt))
    elif ten == 'pom.xml':
        if '<project' not in txt: return None, 'không đúng định dạng pom.xml'
        if '<dependency>' not in txt: return None, 'pom.xml không khai báo phụ thuộc nào'
        # phiên bản có thể kế thừa từ <parent>/BOM nên có thể không ghi trong tệp: không coi là lỗi (sửa sau kiểm repo công khai 17/11/2026)
        return len(re.findall(r'<dependency>(?:(?!</dependency>).)*?<version>[^<$]+</version>', txt, re.S)), None
    elif ten == 'gradle.lockfile':
        n = len(re.findall(r'(?m)^[\w.\-]+:[\w.\-]+:[^=\s]+=', txt))
    if n == 0: return 0, 'không có gói nào có phiên bản cố định'
    return n, None


def quet(duong_dan):
    """Liệt kê và kiểm tra. Trả dict mô tả (chưa áp lựa chọn của người dùng)."""
    goc = os.path.realpath(duong_dan)
    if not os.path.isdir(goc): raise ValueError(f'Không phải thư mục: {duong_dan}')
    tong = 0; bo_qua = {}; kb = {}; sotep = {}; ts = 0; cac = []; co_package_json = False; ghi_chu_quet = []
    for thu_muc, ds_con, ds_tep in os.walk(goc, followlinks=False):
        rel_dir = os.path.relpath(thu_muc, goc)
        bo = [d for d in ds_con if d in LOP_BO_QUA]
        for d in bo:
            n = sum(len(f) for _, _, f in os.walk(os.path.join(thu_muc, d)))
            bo_qua[os.path.normpath(os.path.join(rel_dir, d)).replace(os.sep, '/')] = n
        ds_con[:] = [d for d in ds_con if d not in LOP_BO_QUA]
        for ten in ds_tep:
            p = os.path.join(thu_muc, ten)
            if os.path.islink(p): continue
            rel = os.path.normpath(os.path.join(rel_dir, ten)).replace(os.sep, '/')
            tong += 1
            ext = os.path.splitext(ten)[1].lower()
            if ext in PHAN_MO_RONG and not ten.endswith(('.min.js', '.d.ts')):
                L = PHAN_MO_RONG[ext]; kb[L] = kb.get(L, 0) + os.path.getsize(p) / 1024; sotep[L] = sotep.get(L, 0) + 1
            if ten == 'package.json': co_package_json = True
            loai = None
            low = ten.lower()
            if ten in LOCK_TEN: loai = 'lockfile'
            elif low == 'dockerfile' or low.startswith('dockerfile.') or low.endswith('.dockerfile'): loai = 'dockerfile'
            elif re.match(r'^(docker-)?compose([.\-].+)?\.ya?ml$', low): loai = 'docker_compose'
            elif rel.startswith('.github/workflows/') and rel.count('/') == 2 and low.endswith(('.yml', '.yaml')): loai = 'gh_actions'
            txt = None
            if not loai and (low.endswith(('.tf', '.yaml', '.yml', '.json', '.template'))) and os.path.getsize(p) <= 300_000:
                txt = _doc(p); loai, gc = _nhan_dien_noi_dung(ten, txt)
                if gc: ghi_chu_quet.append(f'{rel}: {gc}')
            if not loai: continue
            if txt is None: txt = _doc(p)
            if loai == 'lockfile': n, ly = _kt_lock(ten, txt)
            elif loai == 'dockerfile': n, ly = _kt_dockerfile(txt)
            elif loai == 'docker_compose': n, ly = _kt_compose(txt)
            elif loai == 'terraform': n, ly = _kt_terraform(txt)
            elif loai == 'cloudformation': n, ly = _kt_cfn(txt, ten)
            elif loai == 'k8s': n, ly = _kt_k8s(txt)
            else: n, ly = _kt_workflow(txt)
            cac.append({'id': rel, 'loai': loai, 'ten': ten, 'so_goi': n if loai == 'lockfile' else None, 'trang_thai': 'loi' if ly else 'hop_le', 'ly_do': ly})
    if any(x['loai'] == 'terraform' and x['trang_thai'] == 'hop_le' for x in cac):   # tệp .tf trống (vd variables.tf giữ chỗ) là bình thường khi repo có .tf thật
        for x in cac:
            if x['loai'] == 'terraform' and x['ly_do'] == 'tệp Terraform rỗng':
                x['trang_thai'] = 'hop_le'; x['ly_do'] = None; ghi_chu_quet.append(f"{x['id']}: tệp Terraform rỗng nhưng repo có tệp .tf hợp lệ khác, không coi là lỗi")
    return {'goc': goc, 'tong_tep': tong, 'ngon_ngu_kb': {L: max(round(v, 2), 0.01) for L, v in kb.items()}, 'so_tep_ma': sotep, 'so_tep_ts': sotep.get('typescript', 0),
            'tep_phat_hien': sorted(cac, key=lambda x: x['id']), 'thu_muc_bo_qua': bo_qua, 'co_package_json': co_package_json, 'ghi_chu_quet': ghi_chu_quet}


def doc_repo(duong_dan, xu_ly_loi=None):
    """Bước nạp repo. Trả dict:
       trang_thai = 'can_xac_nhan' (có tệp lỗi chưa có lựa chọn) | 'cho_sua' (người dùng chọn sửa rồi nạp lại) | 'san_sang'.
       Khi 'san_sang' có thêm: tep, ngon_ngu, so_goi, tong_tep (đưa vào chon_cong_cu), cong_cu_mat, nhan_nguon."""
    q = quet(duong_dan)
    xu_ly_loi = xu_ly_loi or {}
    loi = [t for t in q['tep_phat_hien'] if t['trang_thai'] == 'loi']
    sai = {k: v for k, v in xu_ly_loi.items() if v not in LUA_CHON}
    ket = {'goc': q['goc'], 'tep_phat_hien': q['tep_phat_hien'], 'thu_muc_bo_qua': q['thu_muc_bo_qua'], 'co_package_json': q['co_package_json']}
    if sai:
        ket.update(trang_thai='can_xac_nhan', loi=[f'lựa chọn không hợp lệ: {sai}. Hợp lệ: {list(LUA_CHON)}'])
        ket['tep_loi'] = [{**t, 'lua_chon_hop_le': list(LUA_CHON), 'tac_dong': TAC_DONG[t['loai']]} for t in loi]; return ket
    chua = [t for t in loi if t['id'] not in xu_ly_loi]
    if chua:
        ket.update(trang_thai='can_xac_nhan', thong_bao='Có tệp artifact không đạt kiểm tra tối thiểu. HỎI NGƯỜI DÙNG chọn cho từng tệp (không tự chọn thay họ), rồi gọi lại với xu_ly_loi={tên tệp: lựa chọn}.',
                   tep_loi=[{**t, 'lua_chon_hop_le': list(LUA_CHON), 'lua_chon_mac_dinh': 'sua_roi_nap_lai', 'tac_dong': TAC_DONG[t['loai']]} for t in chua])
        return ket
    sua = [t for t in loi if xu_ly_loi.get(t['id']) == 'sua_roi_nap_lai']
    if sua:
        ket.update(trang_thai='cho_sua', thong_bao='Người dùng chọn sửa rồi nạp lại: chưa chọn công cụ. Sửa các tệp sau rồi gọi lại.', tep_cho_sua=[{'id': t['id'], 'ly_do': t['ly_do']} for t in sua]); return ket
    dung = [t for t in q['tep_phat_hien'] if t['trang_thai'] == 'hop_le' or xu_ly_loi.get(t['id']) == 'toi_xac_nhan_tep_dung']
    bo = [t for t in loi if xu_ly_loi.get(t['id']) == 'bo_tep_va_tiep_tuc']
    tep = {}
    for k in ('dockerfile', 'docker_compose', 'gh_actions', 'terraform', 'cloudformation', 'k8s'):
        tep[k] = sum(1 for t in dung if t['loai'] == k)
    tep['lockfile'] = sorted({t['ten'] for t in dung if t['loai'] == 'lockfile'})
    so_goi = sum((t['so_goi'] or 0) for t in dung if t['loai'] == 'lockfile')
    mat = sorted({TAC_DONG[t['loai']] for t in bo})
    nhan = {t['id']: ('nguoi_dung_xac_nhan' if t['trang_thai'] == 'loi' else 'doc_tu_repo') for t in dung}
    ghi = list(q['ghi_chu_quet'])
    if not tep['lockfile'] and q['co_package_json']: ghi.append('Repo có package.json nhưng không có lockfile hợp lệ: coi là KHÔNG có lockfile.')
    ket.update(trang_thai='san_sang', tep=tep, ngon_ngu={L: v for L, v in q['ngon_ngu_kb'].items()}, so_goi=so_goi or None, tong_tep=q['tong_tep'],
               tep_da_bo=[{'id': t['id'], 'ly_do': t['ly_do']} for t in bo], tac_dong_khi_bo=mat, nhan_nguon=nhan, ghi_chu=ghi,
               lua_chon_da_ap=dict(xu_ly_loi))
    return ket


# ---------- link GitHub (v12, 17/11/2026): chỉ repo công khai, clone nông ----------
_GH = re.compile(r'^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9\-]{0,38}))/([A-Za-z0-9._\-]{1,100}?)(?:\.git)?/?$')
HET_GIO_CLONE = 60    # giây (đổi từ 120 sau khi người dùng gặp quá 80 s trên Windows: Claude Desktop bỏ chờ sau ~80 s)
def gioi_han_mb():
    try:
        v = float(os.environ.get('VSECOPS_GIOI_HAN_MB', '300'))
        return v if v > 0 and v == v else 300.0
    except ValueError:
        return 300.0


def _dung_luong(d):
    n = 0
    for t, _, fs in os.walk(d):
        for f in fs:
            try: n += os.path.getsize(os.path.join(t, f))
            except OSError: pass
    return n


TUOI_TOI_DA = 1800    # giây: gọi lại trong khoảng này thì dùng lại bản đã tải (cổng xác nhận cần gọi 2 lần)


def _xoa(func, path, _):
    os.chmod(path, stat.S_IWRITE); func(path)


def la_link_github(s):
    return isinstance(s, str) and s.startswith(('http://', 'https://', 'git@', 'ssh://', 'file://', 'git://', 'ftp://'))


def tai_github(url, thu_muc_goc):
    """Trả đường dẫn thư mục đã clone. Ném ValueError với thông báo rõ nếu URL không hợp lệ hoặc clone lỗi."""
    m = _GH.match((url or '').strip())
    if not m: raise ValueError('Chỉ nhận link dạng https://github.com/<chủ>/<repo> (repo công khai). Link khác bị từ chối.')
    chu, repo = m.group(1), m.group(2)
    if repo in ('.', '..') or repo.endswith('.'): raise ValueError('Tên repo không hợp lệ.')
    os.makedirs(thu_muc_goc, exist_ok=True)
    dich = os.path.join(thu_muc_goc, f'{chu}__{repo}')
    if os.path.isdir(dich) and time.time() - os.path.getmtime(dich) < TUOI_TOI_DA: return dich
    if os.path.isdir(dich): shutil.rmtree(dich, onerror=_xoa)
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='never')
    import tempfile
    cmd = ['git', '-c', 'credential.helper=', '-c', 'core.symlinks=false', '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always', 'clone', '--depth', '1', '--no-tags',
           '--single-branch', '--quiet', f'https://github.com/{chu}/{repo}.git', dich]
    # Không dùng ống (PIPE): trên Windows tiến trình con của git giữ ống mở nên subprocess.run treo dù đã hết giờ. Ghi ra tệp tạm, hết giờ thì giết cả cây tiến trình.
    with tempfile.TemporaryFile() as ferr:
        try:
            pr = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=ferr, env=env)
        except FileNotFoundError:
            raise ValueError('Máy chưa cài git.')
        han = gioi_han_mb() * 1024 * 1024; t_bd = time.time(); vuot = False; rc = None
        while True:
            try:
                rc = pr.wait(timeout=1); break
            except subprocess.TimeoutExpired:
                if os.path.isdir(dich) and _dung_luong(dich) > han: vuot = True; break
                if time.time() - t_bd > HET_GIO_CLONE: break
        if vuot or rc is None:
            if os.name == 'nt': subprocess.run(['taskkill', '/F', '/T', '/PID', str(pr.pid)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            else: pr.kill()
            try: pr.wait(timeout=5)
            except Exception: pass
            if os.path.isdir(dich): shutil.rmtree(dich, onerror=_xoa)
            if vuot: raise ValueError(f'Repo lớn hơn giới hạn {gioi_han_mb():g} MB, đã hủy và xóa bản tải dở. Dùng repo nhỏ hơn hoặc tải tay rồi đưa đường dẫn trên máy.')
            raise ValueError(f'Tải repo quá {HET_GIO_CLONE} giây, đã hủy (kiểm mạng/git trên máy: chạy tay git clone để xem lỗi).')
        ferr.seek(0); loi = ferr.read().decode('utf-8', 'replace').strip()[:200]
    if rc == 0 and _dung_luong(dich) > gioi_han_mb() * 1024 * 1024:   # tải xong nhanh hơn chu kỳ đo
        shutil.rmtree(dich, onerror=_xoa)
        raise ValueError(f'Repo lớn hơn giới hạn {gioi_han_mb():g} MB, đã xóa bản tải. Dùng repo nhỏ hơn hoặc tải tay rồi đưa đường dẫn trên máy.')
    if rc != 0:
        if os.path.isdir(dich): shutil.rmtree(dich, onerror=_xoa)
        raise ValueError('Không tải được repo (không tồn tại, riêng tư, hoặc lỗi mạng): ' + loi)
    return dich
