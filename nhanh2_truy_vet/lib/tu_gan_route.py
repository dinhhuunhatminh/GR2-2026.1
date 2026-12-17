# -*- coding: utf-8 -*-
"""Phiếu 3.1: mở rộng route map xuống hàm được gọi (call-graph theo TÊN, tree-sitter). Lớp NGOÀI lõi; không AI.
Dùng: python do_pheu/tu_gan_route.py <repo> <route_map_goc.json> <ra_route_map_mo_rong.json> [ra_bao_cao.json]"""
import json, os, sys
from collections import defaultdict, deque
sys.stdout.reconfigure(encoding='utf-8')
from tree_sitter_language_pack import get_parser
REPO, RM, RA = sys.argv[1:4]; BC = sys.argv[4] if len(sys.argv) > 4 else None
LANG = {'.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.py': 'python', '.php': 'php'}
BO = {'node_modules', 'vendor', 'test', 'tests', 'docs', '.git', 'dist', 'build', 'public'}
BO |= {'seeds', 'fixtures', '__fixtures__', '__mocks__', 'mocks', 'samples', 'sample', 'testdata', 'benchmark', 'benchmarks', 'e2e', 'cypress'}   # 11.11: thư mục mã mẫu/dữ liệu thử (Claude đặt theo quy ước phổ biến; 'seeds' lộ ra từ vulnerable-node)
MAX_HOP, HUB = 3, 3
HUB_ROUTE = int(sys.argv[5]) if len(sys.argv) > 5 else 0  # 0 = tắt (lần 1); 3 = hàm tới từ >3 route là Hub (như lõi v3)
PARS = {}
def parser(l):
    if l not in PARS: PARS[l] = get_parser(l)
    return PARS[l]
def txt(n, src): return src[n.start_byte:n.end_byte].decode('utf-8', 'replace')
def walk(n):
    st = [n]
    while st:
        x = st.pop(); yield x; st.extend(reversed(x.children))
FUNC_T = {'function_declaration', 'function_expression', 'arrow_function', 'method_definition', 'function', 'generator_function_declaration',
          'function_definition', 'method_declaration'}
def parse_file(path):
    ext = os.path.splitext(path)[1]; l = LANG.get(ext)
    if not l: return None
    try: src = open(path, 'rb').read()
    except Exception: return None
    t = parser(l).parse(src); return l, src, t.root_node
def defs_of(l, src, root):
    out = []
    for n in walk(root):
        nm = None; rng = None
        if l == 'javascript':
            if n.type == 'function_declaration':
                c = n.child_by_field_name('name'); nm = txt(c, src) if c else None; rng = n
            elif n.type == 'method_definition':
                c = n.child_by_field_name('name'); nm = txt(c, src) if c else None; rng = n
            elif n.type == 'assignment_expression':
                r = n.child_by_field_name('right'); L = n.child_by_field_name('left')
                if r is not None and r.type in ('arrow_function', 'function_expression', 'function') and L is not None:
                    nm = txt(L.child_by_field_name('property'), src) if L.type == 'member_expression' else txt(L, src); rng = r
            elif n.type == 'variable_declarator':
                r = n.child_by_field_name('value'); c = n.child_by_field_name('name')
                if r is not None and r.type in ('arrow_function', 'function_expression', 'function') and c is not None: nm = txt(c, src); rng = r
        elif l == 'python':
            if n.type == 'function_definition':
                c = n.child_by_field_name('name'); nm = txt(c, src) if c else None; rng = n
        elif l == 'php':
            if n.type in ('function_definition', 'method_declaration'):
                c = n.child_by_field_name('name'); nm = txt(c, src) if c else None; rng = n
        if nm and rng is not None: out.append((nm, rng.start_point[0]+1, rng.end_point[0]+1))
    return out
def calls_in(l, src, root, a, b):
    """tên được gọi trong khoảng dòng [a,b]; bỏ new X(...)."""
    s = set()
    for n in walk(root):
        ln = n.start_point[0]+1
        if ln < a or ln > b: continue
        nm = None
        if l == 'javascript' and n.type == 'call_expression':
            f = n.child_by_field_name('function')
            if f is not None:
                nm = txt(f.child_by_field_name('property'), src) if f.type == 'member_expression' and f.child_by_field_name('property') is not None else (txt(f, src) if f.type == 'identifier' else None)
        elif l == 'python' and n.type == 'call':
            f = n.child_by_field_name('function')
            if f is not None:
                nm = txt(f.child_by_field_name('attribute'), src) if f.type == 'attribute' else (txt(f, src) if f.type == 'identifier' else None)
        elif l == 'php':
            if n.type == 'function_call_expression':
                f = n.child_by_field_name('function'); nm = txt(f, src) if f is not None and f.type == 'name' else None
            elif n.type in ('member_call_expression', 'scoped_call_expression'):
                f = n.child_by_field_name('name'); nm = txt(f, src) if f is not None else None
        if nm: s.add(nm)
    return s
files = {}
for dp, dn, fn in os.walk(REPO):
    dn[:] = [d for d in dn if d not in BO]
    for f in fn:
        p = os.path.join(dp, f)
        r = parse_file(p)
        if r: files[os.path.relpath(p, REPO).replace('\\', '/')] = r
IDX = defaultdict(list)
for rel, (l, src, root) in files.items():
    for nm, a, b in defs_of(l, src, root): IDX[nm].append((rel, a, b))
rmap = json.load(open(RM, encoding='utf-8'))
def duyet(skip):
    novi = []; mo_ho = 0; hub_bo = 0
    for e in rmap:
        if e['file'] not in files: continue
        seen = {(e['file'], e['line_start'], e['line_end'])}
        q = deque([(e['file'], e['line_start'], e['line_end'], 0, None)])
        while q:
            fp, a, b, hop, qua = q.popleft()
            if hop >= MAX_HOP or fp not in files: continue
            l2, src2, root2 = files[fp]
            for nm in sorted(calls_in(l2, src2, root2, a, b)):
                ds = IDX.get(nm, [])
                if not ds: continue
                if len(ds) > HUB: hub_bo += 1; continue
                if len(ds) > 1: mo_ho += 1
                for (df, da, db) in ds:
                    k = (df, da, db)
                    if k in seen or k in skip: continue
                    seen.add(k)
                    ne = dict(service=e['service'], method=e['method'], route=e['route'], file=df, line_start=da, line_end=db, hop=hop+1, qua=nm, nguon='tu_dong_call_graph', mo_ho=len(ds) > 1)
                    novi.append(ne); q.append((df, da, db, hop+1, nm))
    return novi, mo_ho, hub_bo
novi, mo_ho, hub_bo = duyet(set())
hub_ham = []
if HUB_ROUTE:
    cnt = defaultdict(set)
    for x in novi: cnt[(x['file'], x['line_start'], x['line_end'])].add(x['route'])
    skip = {k for k, v in cnt.items() if len(v) > HUB_ROUTE}
    hub_ham = sorted(skip)
    novi, mo_ho, hub_bo = duyet(skip)
# loại mục mới trùng đúng khoảng với mục gốc cùng route
goc = {(e['route'], e['file'], e['line_start'], e['line_end']) for e in rmap}
novi = [x for x in novi if (x['route'], x['file'], x['line_start'], x['line_end']) not in goc]
json.dump(rmap + novi, open(RA, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
rep = dict(hub_theo_route=HUB_ROUTE, so_ham_hub_theo_route=len(hub_ham), ham_hub_theo_route=[list(h) for h in hub_ham], repo=REPO, so_muc_goc=len(rmap), so_muc_moi=len(novi), so_mo_ho=mo_ho, so_ten_hub_bo=hub_bo,
           dai_tb=round(sum(x['line_end']-x['line_start']+1 for x in novi)/max(len(novi), 1), 1), moi=novi)
if BC: json.dump(rep, open(BC, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print("Hub theo route:", HUB_ROUTE, "| hàm Hub bị loại:", len(hub_ham), "| mục gốc:", len(rmap), "| mục mới:", len(novi), "| gọi mơ hồ (2-3 định nghĩa):", mo_ho, "| tên Hub bị bỏ:", hub_bo, "| độ dài TB khoảng mới:", rep['dai_tb'], "dòng")
for x in novi[:40]: print("  ", x['method'], x['route'], '<-', x['file'], x['line_start'], x['line_end'], 'hop', x['hop'], 'qua', x['qua'], '(mơ hồ)' if x['mo_ho'] else '')
