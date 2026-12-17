# -*- coding: utf-8 -*-
"""Phiếu 11.2 (B1, 15/12/2026): route bổ sung THEO CHUỖI cho phát hiện động có URL không khớp route map. LỚP NGOÀI LÕI.
Ý tưởng: nhiều app khai báo route bằng dữ liệu (go-test-bench: Base: "cmdInjection", Name: "http.Redirect") nên route_auto không thấy,
nhưng các đoạn của URL vẫn xuất hiện dưới dạng CHUỖI TRONG NGOẶC trong mã. Mỗi chỗ khớp → một mục route bổ sung
(route = URL đã chuẩn hóa; tệp; khoảng dòng = khối cấp cao chứa dòng đó). Nguồn 'tu_sinh:chuoi', tin cậy SUY ĐOÁN, yếu hơn route map.
Số Claude đặt (chưa kiểm độ nhạy): đoạn ≥ 3 ký tự; đoạn khớp > TOI_DA_TEP tệp bị bỏ vì quá chung; khối > KHOI_TOI_DA dòng → ±CUA_SO.
Sửa sau khi thấy dữ liệu go-test-bench (nội mẫu): chỉ dùng đoạn đặc trưng nhất của mỗi URL; bỏ thư mục tên bắt đầu/kết thúc bằng 'test'.
Dùng: python route_chuoi.py <repo> <truy_vet_dong.json> <ra.json>"""
import json, os, re, sys

TOI_DA_TEP = 5
KHOI_TOI_DA = 200   # khối dài hơn → chỉ lấy ±CUA_SO dòng quanh chỗ khớp (số Claude đặt, sau khi thấy embedded_spec.go của go-test-bench)
CUA_SO = 20
TU_CHUNG = {'api', 'v1', 'v2', 'v3', 'www', 'app', 'index', 'home', 'static', 'assets', 'public', 'query', 'body', 'params', 'param', 'cookies', 'cookie',
            'headers', 'header', 'safe', 'unsafe', 'noop', 'true', 'false', 'null', 'none', 'http', 'https', 'html', 'json', 'xml', 'css', 'js',
            'get', 'post', 'put', 'delete', 'patch', 'test', 'input', 'id', 'login', 'logout', 'user', 'users', 'admin', 'search', 'page'}
DUOI = ('.go', '.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx', '.py', '.php', '.java', '.rb', '.kt', '.cs')
BO_THU_MUC = {'.git', 'node_modules', 'vendor', 'dist', 'build', 'static', 'public', 'test', 'tests', '__pycache__', 'venv', '.venv', 'testdata', 'mocks'}
BO_THU_MUC |= {'seeds', 'fixtures', '__fixtures__', '__mocks__', 'mocks', 'samples', 'sample', 'testdata', 'benchmark', 'benchmarks', 'e2e', 'cypress'}   # 11.11: thư mục mã mẫu/dữ liệu thử (Claude đặt theo quy ước phổ biến; 'seeds' lộ ra từ vulnerable-node)


def _tep_ma(repo):
    for goc, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d.lower() not in BO_THU_MUC and not d.startswith('.') and not d.lower().startswith('test') and not d.lower().endswith('test')]
        for f in files:
            fl = f.lower()
            if fl.endswith(DUOI) and not fl.endswith(('_test.go', '.test.js', '.spec.js', '.test.ts', '.spec.ts')) and not fl.startswith('test_') and '.min.' not in fl:
                yield os.path.join(goc, f)


def doan_dinh_danh(url):
    """Các đoạn đường dẫn 'giống định danh' của URL đã chuẩn hóa."""
    out = []
    for d in (url or '').strip('/').split('/'):
        if len(d) < 3 or d.lower() in TU_CHUNG or d.isdigit() or not re.search(r'[A-Za-z]', d) or re.fullmatch(r'[0-9a-fA-F-]{16,}', d): continue
        out.append(d)
    return out


def khoi_cap_cao(dong_tep, i):
    """Khoảng dòng (1-based) của khối cấp cao chứa dòng i (0-based): ngược lên dòng không thụt lề (không phải '}' / ')'),
    xuôi xuống tới dòng không thụt lề tiếp theo. Không phân tích cú pháp: SUY ĐOÁN."""
    n = len(dong_tep); a = i
    while a > 0 and not (dong_tep[a] and not dong_tep[a][0].isspace() and dong_tep[a].strip() not in ('}', ')', '})', '},', '),')): a -= 1
    b = i + 1
    while b < n and not (dong_tep[b] and not dong_tep[b][0].isspace()): b += 1
    if b < n and dong_tep[b].strip() in ('}', ')', '})', '},', '),', ')}'): b += 1
    return a + 1, max(b, i + 1)


def chay(repo, khong_khop, ra_file=None):
    """khong_khop: danh sách {'url': ...} (truy_vet_dong.json['khong_khop_route']). Trả {'muc_route': [...], 'tom_tat': {...}, 'doan': {...}}."""
    urls = sorted({x['url'] for x in khong_khop if x.get('url')})
    doan = sorted({d for u in urls for d in doan_dinh_danh(u)})
    noi_dung = {}
    for p in _tep_ma(repo):
        try: noi_dung[p] = open(p, encoding='utf-8', errors='replace').read().splitlines()
        except OSError: pass
    vi_tri, bo_chung = {}, {}
    for d in doan:
        pat = re.compile(r'''["'`]''' + re.escape(d) + r'''["'`]''')
        kq = [(p, i) for p, L in noi_dung.items() for i, t in enumerate(L) if pat.search(t)]
        tep = {p for p, _ in kq}
        if len(tep) > TOI_DA_TEP: bo_chung[d] = len(tep); continue
        if kq: vi_tri[d] = kq
    muc, da = [], set()
    for u in urls:
        # 11.2 sửa sau khi thấy go-test-bench (nội mẫu): chỉ dùng đoạn ĐẶC TRƯNG NHẤT của URL (khớp ít tệp nhất, > 0); hòa thì dùng tất cả
        co = [(len({p for p, _ in vi_tri[d]}), d) for d in doan_dinh_danh(u) if d in vi_tri]
        if not co: continue
        it = min(n for n, _ in co)
        for d in [d for n, d in co if n == it]:
            for p, i in vi_tri.get(d, []):
                a, b = khoi_cap_cao(noi_dung[p], i)
                if b - a + 1 > KHOI_TOI_DA: a, b = max(1, i + 1 - CUA_SO), min(len(noi_dung[p]), i + 1 + CUA_SO)
                rel = os.path.relpath(p, repo).replace(os.sep, '/')
                k = (u, rel, a, b)
                if k in da: continue
                da.add(k)
                muc.append({'service': None, 'method': 'ALL', 'route': u, 'file': rel, 'line_start': a, 'line_end': b, 'nguon': 'tu_sinh:chuoi',
                            'doan_khop': d, 'dong_khop': i + 1, 'tin_cay': 'suy đoán'})
    out = {'phien_ban': 'route_chuoi 11.2', 'toi_da_tep': TOI_DA_TEP, 'muc_route': muc,
           'tom_tat': {'url_khong_khop': len(urls), 'doan': len(doan), 'doan_khop': len(vi_tri), 'doan_bo_vi_qua_chung': bo_chung, 'muc_route': len(muc),
                       'url_co_muc': len({m['route'] for m in muc})}}
    if ra_file:
        with open(ra_file, 'w', encoding='utf-8') as fo: json.dump(out, fo, ensure_ascii=False, indent=1)
    return out


if __name__ == '__main__':
    kd = json.load(open(sys.argv[2], encoding='utf-8'))
    r = chay(sys.argv[1], kd.get('khong_khop_route', []), sys.argv[3] if len(sys.argv) > 3 else None)
    print(json.dumps(r['tom_tat'], ensure_ascii=False))
    for m in r['muc_route']: print(m['route'], '←', m['doan_khop'], '@', m['file'], m['line_start'], '-', m['line_end'])
