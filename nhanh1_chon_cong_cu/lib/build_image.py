"""Phiếu 11.18 (17/12/2026): gateway Nhánh 1 tự build image từ Dockerfile ở gốc repo, chạy nền.
Trạng thái ở <thu_muc_trace>/build_image.json, log ở <thu_muc_trace>/build_image.log."""
import json, os, re, subprocess, time

GIOI_HAN_GIAY = 1800        # số do Claude đặt (phiếu 11.18), chưa kiểm
_JOB = {}                   # đường dẫn tệp trạng thái -> {'p': Popen, 't0': giây, 'log': tệp}


def co_dockerfile(repo):
    return bool(repo) and os.path.isfile(os.path.join(repo, 'Dockerfile'))


def ten_mac_dinh(repo):
    base = re.sub(r'[^a-z0-9_.-]+', '-', os.path.basename(os.path.normpath(repo)).lower()).strip('-.') or 'repo'
    tag = 'cuc-bo'
    try:
        # chỉ lấy commit khi CHÍNH repo là gốc git (bản chép không có .git thì git lần lên thư mục cha → commit sai; lộ ở T9)
        g = subprocess.run(['git', '-C', repo, 'rev-parse', '--show-toplevel'], capture_output=True, text=True, timeout=15)
        if g.returncode == 0 and os.path.normcase(os.path.realpath(g.stdout.strip())) == os.path.normcase(os.path.realpath(repo)):
            r = subprocess.run(['git', '-C', repo, 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True, timeout=15)
            if r.returncode == 0 and re.fullmatch(r'[0-9a-f]{4,40}', r.stdout.strip()): tag = r.stdout.strip()
    except Exception: pass
    return f'gr2/{base}:{tag}'


def co_image(ten):
    try: return subprocess.run(['docker', 'image', 'inspect', ten], capture_output=True, timeout=60).returncode == 0
    except Exception: return False


def _doc(f):
    try: return json.load(open(f, encoding='utf-8'))
    except Exception: return None


def _ghi(f, st):
    json.dump(st, open(f, 'w', encoding='utf-8'), ensure_ascii=False, indent=1); return st


def _cuoi(log, n=600):
    try: return open(log, encoding='utf-8', errors='replace').read()[-n:]
    except Exception: return ''


def xu_ly(tm, repo, da_xem):
    """Trả {'tt': 'xong'|'dang_chay'|'loi'|'khong_dockerfile', 'ten', 'giay', 'cuoi', 'lan', 'san_co'}. Gọi mỗi lượt gateway khi build_image=true."""
    os.makedirs(tm, exist_ok=True)
    f, log = os.path.join(tm, 'build_image.json'), os.path.join(tm, 'build_image.log')
    st = _doc(f) or {}
    ten = st.get('ten') or ten_mac_dinh(repo)
    j = _JOB.get(f)
    if j:
        rc = j['p'].poll(); giay = round(time.time() - j['t0'], 1)
        if rc is None and giay <= GIOI_HAN_GIAY:
            return {**st, 'tt': 'dang_chay', 'ten': ten, 'giay': giay}
        if rc is None:
            try: j['p'].kill()
            except Exception: pass
            rc = 'het_gio'
        try: j['log_f'].close()
        except Exception: pass
        _JOB.pop(f, None)
        ok = rc == 0 and co_image(ten)
        st = _ghi(f, {**st, 'tt': 'xong' if ok else 'loi', 'ten': ten, 'giay': giay, 'ma_thoat': rc,
                      'cuoi': '' if ok else (f'quá {GIOI_HAN_GIAY} giây, đã dừng. ' if rc == 'het_gio' else '') + _cuoi(log)})
        return st
    if st.get('tt') == 'xong': return st
    if st.get('tt') == 'dang_chay':                                      # máy chủ khởi động lại giữa chừng
        st = _ghi(f, {**st, 'tt': 'loi', 'cuoi': 'mất theo dõi tiến trình build (máy chủ MCP khởi động lại?). ' + _cuoi(log, 300)})
    lan = int(st.get('lan', 0))
    if st.get('tt') == 'loi' and f'build_lai:{lan}' not in (da_xem or []): return st
    if co_image(ten) and lan == 0:                                       # đã có sẵn đúng tên → dùng luôn
        return _ghi(f, {'tt': 'xong', 'ten': ten, 'giay': 0, 'san_co': True, 'lan': 0})
    if not co_dockerfile(repo):
        return {'tt': 'khong_dockerfile', 'ten': ten, 'cuoi': 'không có Dockerfile ở gốc repo'}
    lf = open(log, 'w', encoding='utf-8', errors='replace')
    try:
        p = subprocess.Popen(['docker', 'build', '-t', ten, repo], stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    except Exception as e:
        lf.close(); return _ghi(f, {'tt': 'loi', 'ten': ten, 'lan': lan + 1, 'cuoi': f'không chạy được docker build: {e}'})
    _JOB[f] = {'p': p, 't0': time.time(), 'log_f': lf}
    return _ghi(f, {'tt': 'dang_chay', 'ten': ten, 'giay': 0, 'lan': lan + 1, 'bat_dau': time.strftime('%Y-%m-%d %H:%M:%S')})
