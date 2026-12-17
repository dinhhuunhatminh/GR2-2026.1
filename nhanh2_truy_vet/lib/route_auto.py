# -*- coding: utf-8 -*-
"""route_auto.py: sinh route map (endpoint -> tệp, dòng của hàm xử lý) từ MÃ NGUỒN bằng quy tắc cố định, nhiều ngôn ngữ.
Dùng: python route_auto.py <repo> <ra.json> [ten_dich_vu]
Hỗ trợ: Express/Node, Flask/FastAPI, Django (urls.py), OpenAPI/Swagger (operationId), PHP (tệp = route; Laravel Route::), Java Spring, Go (net/http, gorilla, gin, echo).
KHÔNG đọc đáp án, KHÔNG có nhánh riêng theo tên ứng dụng. Chỉ thư viện chuẩn của Python.
Định dạng ra giống route map tay: [{service, method, route, file, line_start, line_end, nguon}]."""
import json, os, re, sys

SKIP = {'node_modules', '.git', 'vendor', 'external', 'third_party', 'venv', '.venv', 'env', '__pycache__', 'dist', 'build', 'target', 'test', 'tests',
        '__tests__', 'spec', 'docs', 'doc', 'examples', 'example', 'static', 'assets', 'migrations', '.next', 'bower_components', 'site-packages', '.idea', '.vscode'}
SKIP |= {'seeds', 'fixtures', '__fixtures__', '__mocks__', 'mocks', 'samples', 'sample', 'testdata', 'benchmark', 'benchmarks', 'e2e', 'cypress'}   # 11.11: thư mục mã mẫu/dữ liệu thử (Claude đặt theo quy ước phổ biến; 'seeds' lộ ra từ vulnerable-node)
EXT = {'js': ('.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx'), 'py': ('.py',), 'php': ('.php',), 'java': ('.java',), 'go': ('.go',)}
MAXFILE = 600_000


def walk(repo):
    out = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP and not d.startswith('.')]
        for f in files:
            p = os.path.join(root, f)
            try:
                if os.path.getsize(p) > MAXFILE or f.endswith(('.min.js', '.d.ts')): continue
            except OSError: continue
            out.append(p)
    return out


def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''


def rel(repo, p): return os.path.relpath(p, repo).replace('\\', '/')


def join(*parts):
    s = '/'.join(x.strip('/') for x in parts if x and x.strip('/'))
    return '/' + s


def brace_end(text, start_line, maxlines=500):
    """Dòng (1-based) đóng khối { } đầu tiên từ start_line (1-based). Bỏ qua chuỗi và chú thích. Không thấy '{' trong 3 dòng đầu => chính dòng đó."""
    lines = text.split('\n'); depth = 0; opened = False; q = None; blk = False
    for i in range(start_line - 1, min(len(lines), start_line - 1 + maxlines)):
        ln = lines[i]; j = 0
        while j < len(ln):
            c = ln[j]
            if blk:
                if ln.startswith('*/', j): blk = False; j += 1
            elif q:
                if c == '\\': j += 1
                elif c == q: q = None
            else:
                if ln.startswith('//', j) or (c == '#' and False): break
                if ln.startswith('/*', j): blk = True; j += 1
                elif c in '"\'`': q = c
                elif c == '{': depth += 1; opened = True
                elif c == '}':
                    depth -= 1
                    if opened and depth <= 0: return i + 1
            j += 1
        if not opened and i - (start_line - 1) >= 3: return start_line
        if q in ('"', "'"): q = None
    return start_line


def indent_end(text, def_line):
    """Python: dòng cuối của khối def/class bắt đầu ở def_line (1-based)."""
    lines = text.split('\n'); ind = len(lines[def_line - 1]) - len(lines[def_line - 1].lstrip()); last = def_line
    for i in range(def_line, len(lines)):
        s = lines[i]
        if not s.strip(): continue
        if len(s) - len(s.lstrip()) <= ind and not s.lstrip().startswith(('#', ')', ']', '}')): break
        last = i + 1
    return last


def split_args(s):
    """Tách đối số mức cao nhất của chuỗi 'a, b(c, d), function(){...}'."""
    out, d, cur, q = [], 0, '', None
    for c in s:
        if q:
            cur += c
            if c == q: q = None
            continue
        if c in '"\'`': q = c; cur += c
        elif c in '([{': d += 1; cur += c
        elif c in ')]}': d -= 1; cur += c
        elif c == ',' and d == 0: out.append(cur.strip()); cur = ''
        else: cur += c
    if cur.strip(): out.append(cur.strip())
    return out


def call_text(text, open_idx):
    """Từ vị trí dấu '(' trả (nội dung trong ngoặc, vị trí sau ngoặc đóng)."""
    d = 0; q = None; i = open_idx
    while i < len(text):
        c = text[i]
        if q:
            if c == '\\': i += 1
            elif c == q: q = None
        elif c in '"\'`': q = c
        elif c == '(': d += 1
        elif c == ')':
            d -= 1
            if d == 0: return text[open_idx + 1:i], i + 1
        i += 1
    return text[open_idx + 1:], len(text)


def line_of(text, idx): return text.count('\n', 0, idx) + 1


def norm_route(r):
    r = re.sub(r'\^|\$', '', r)
    r = re.sub(r'\(\?P<(\w+)>[^)]*\)', r'{\1}', r)
    r = re.sub(r'<(?:\w+:)?(\w+)>', r'{\1}', r)
    r = re.sub(r':(\w+)', r'{\1}', r)
    r = r.replace('\\', '')
    return '/' + r.strip('/') if r.strip('/') else '/'


# ---------------------------------------------------------------- JS / Express
def js_defs(files, repo):
    idx = {}
    pats = [r'function\s+{n}\s*\(', r'(?:const|let|var)\s+{n}\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)', r'(?:module\.)?exports\.{n}\s*=', r'this\.{n}\s*=\s*(?:async\s*)?function',
            r'\b{n}\s*:\s*(?:async\s*)?function', r'^\s*(?:async\s+)?{n}\s*\([^)]*\)\s*\{{', r'\.prototype\.{n}\s*=', r'(?:^|\s){n}\s*=\s*(?:async\s*)?function']
    allnames = set()
    texts = {p: rd(p) for p in files}
    for p, t in texts.items():
        for m in re.finditer(r'(?:function\s+(\w+)\s*\(|(?:(?:module\.)?exports|this)\.(\w+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)|(?:module\.)?exports\.(\w+)\s*=|\.prototype\.(\w+)\s*=|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)|^\s*(?:async\s+)?(\w+)\s*\([^)]*\)\s*\{|\b(\w+)\s*:\s*(?:async\s*)?function)', t, re.M):
            gi = next(i for i, g in enumerate(m.groups(), 1) if g); n = m.group(gi)
            if n in ('if', 'for', 'while', 'switch', 'catch', 'function', 'return'): continue
            idx.setdefault(n, []).append((p, line_of(t, m.start(gi)), t))
    return idx


def js_routes(repo, files, svc):
    code = [p for p in files if p.endswith(EXT['js'])]
    texts = {p: rd(p) for p in code}
    idx = js_defs(code, repo)
    # tên đối tượng router/app trong từng tệp
    rx = re.compile(r'\b([A-Za-z_$][\w$]*)\.(get|post|put|delete|patch|all|options|head)\s*\(\s*(["\'`])(/[^"\'`]*|\*)\3\s*(,|\))')
    ROUTERISH = re.compile(r'^(app|router|route|routes|server|api|\w*[Rr]outer|\w*[Aa]pp)$')
    # prefix gắn tệp: app.use('/p', require('./x')) hoặc app.use('/p', ident) với ident = require('./x')/import
    prefix = {}
    def resolve_mod(frm, spec):
        base = os.path.normpath(os.path.join(os.path.dirname(frm), spec))
        for c in (base, base + '.js', base + '.ts', base + '.mjs', os.path.join(base, 'index.js'), os.path.join(base, 'index.ts')):
            if c in texts: return c
        return None
    for _ in range(3):
        for p, t in texts.items():
            imp = {}
            for m in re.finditer(r'(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*["\'](\.[^"\']+)["\']\s*\)', t): imp[m.group(1)] = m.group(2)
            for m in re.finditer(r'import\s+(\w+)\s+from\s+["\'](\.[^"\']+)["\']', t): imp[m.group(1)] = m.group(2)
            for m in re.finditer(r'\.use\(\s*["\'](/[^"\']*)["\']\s*,', t):
                body, _e = call_text(t, t.rfind('(', 0, m.end()))
                args = split_args(body)
                for a in args[1:]:
                    rq = re.search(r'require\(\s*["\'](\.[^"\']+)["\']\s*\)', a) or (re.match(r'(\w+)', a) and imp.get(re.match(r'(\w+)', a).group(1)) and re.match(r'(.+)', imp.get(re.match(r'(\w+)', a).group(1))))
                    if rq:
                        spec = rq.group(1)
                        tgt = resolve_mod(p, spec)
                        if tgt: prefix[tgt] = join(prefix.get(p, ''), m.group(1))
    out = []
    for p, t in texts.items():
        for m in rx.finditer(t):
            obj, meth, _q, path = m.group(1), m.group(2), m.group(3), m.group(4)
            if not ROUTERISH.match(obj) and not re.search(r'\b%s\s*=\s*(?:express\.)?Router\(' % re.escape(obj), t): continue
            if path == '*': continue
            op = t.find('(', m.start() + len(obj))
            body, end = call_text(t, op)
            args = split_args(body)[1:]
            if not args: continue
            last = args[-1]; ln0 = line_of(t, m.start()); ln1 = line_of(t, end - 1)
            f, a, b = rel(repo, p), ln0, ln1
            if not re.match(r'(async\s+)?(function|\([^)]*\)\s*=>|\w+\s*=>)', last):
                hm = re.match(r'([\w$]+(?:\.[\w$]+)*)', last)
                if hm:
                    parts = hm.group(1).split('.'); name = parts[-1]; owner = parts[-2].lower() if len(parts) > 1 else ''
                    cands = idx.get(name, [])
                    if cands:
                        def score(c):
                            s = 0
                            if c[0] == p: s += 2
                            if owner and owner.replace('handler', '').replace('controller', '') in os.path.basename(c[0]).lower(): s += 3
                            return -s
                        cp, cl, ct = sorted(cands, key=score)[0]
                        f, a, b = rel(repo, cp), cl, brace_end(ct, cl)
            out.append({'service': svc, 'method': meth.upper(), 'route': norm_route(join(prefix.get(p, ''), path)), 'file': f, 'line_start': a, 'line_end': b, 'nguon': 'tu_sinh:express'})
    return out


# ---------------------------------------------------------------- Python
def py_defs(texts):
    idx = {}
    for p, t in texts.items():
        for m in re.finditer(r'^[ \t]*(?:async\s+)?(?:def|class)\s+(\w+)', t, re.M): idx.setdefault(m.group(1), []).append((p, line_of(t, m.start(1)), t))
    return idx


def py_routes(repo, files, svc):
    code = [p for p in files if p.endswith('.py')]
    texts = {p: rd(p) for p in code}; idx = py_defs(texts); out = []
    # tiền tố blueprint/router, tính THEO TỪNG TỆP (tên biến `router` lặp lại ở nhiều tệp)
    defp, incp = {}, {}
    for p, t in texts.items():
        for m in re.finditer(r'(\w+)\s*=\s*(?:Blueprint|APIRouter)\((.*?)\)', t, re.S):
            pm = re.search(r'(?:url_prefix|prefix)\s*=\s*["\']([^"\']*)["\']', m.group(2)); defp[(p, m.group(1))] = pm.group(1) if pm else ''
    def target(p, t, arg):
        if '.' in arg:
            mod, var = arg.split('.', 1)
            for q in texts:
                if os.path.basename(q) == mod + '.py' or q.replace('\\', '/').endswith('/' + mod + '/__init__.py'): return (q, var)
            return None
        if (p, arg) in defp: return (p, arg)
        mi = re.search(r'from\s+([\w.]+)\s+import\s+[^\n]*\b%s\b' % re.escape(arg), t)
        if mi:
            last = mi.group(1).split('.')[-1]
            for q in texts:
                if os.path.basename(q) == last + '.py' and (q, arg) in defp: return (q, arg)
        return None
    for _ in range(3):
        for p, t in texts.items():
            for m in re.finditer(r'(\w+)\.(?:register_blueprint|include_router)\(\s*([\w.]+)(.*?)\)', t, re.S):
                owner, arg, rest = m.groups(); tg = target(p, t, arg)
                if not tg: continue
                pm = re.search(r'(?:url_prefix|prefix)\s*=\s*["\']([^"\']*)["\']', rest)
                own_total = join(incp.get((p, owner), ''), defp.get((p, owner), ''))
                incp[tg] = join(own_total, pm.group(1) if pm else '')
    rx = re.compile(r'^[ \t]*@(\w+)\.(route|get|post|put|delete|patch|head|options)\(\s*["\']([^"\']*)["\']', re.M)
    for p, t in texts.items():
        for m in rx.finditer(t):
            obj, kind, path = m.groups()
            rest, _endc = call_text(t, t.find('(', m.start()))
            meths = [kind.upper()] if kind != 'route' else [x.upper() for x in re.findall(r'["\'](GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)["\']', rest, re.I)] or ['GET']
            ln = line_of(t, _endc - 1); L = t.split('\n'); j = ln
            while j < len(L) and not re.match(r'\s*(async\s+)?def\s', L[j]): j += 1
            if j >= len(L): continue
            d = j + 1
            for mt in meths:
                out.append({'service': svc, 'method': mt, 'route': norm_route(join(incp.get((p, obj), ''), defp.get((p, obj), ''), path)), 'file': rel(repo, p), 'line_start': d, 'line_end': indent_end(t, d), 'nguon': 'tu_sinh:flask/fastapi'})
    # Django urls
    urlf = {p: t for p, t in texts.items() if re.search(r'urlpatterns\s*=', t)}
    inc_prefix = {}
    def modfile(spec):
        sub = spec.replace('.', '/')
        for c in (sub + '.py', sub + '/__init__.py'):
            for p in texts:
                if p.replace('\\', '/').endswith('/' + c) or p.replace('\\', '/') == c: return p
        return None
    for _ in range(3):
        for p, t in urlf.items():
            for m in re.finditer(r'(?:re_)?path\(\s*r?["\']([^"\']*)["\']\s*,\s*include\(\s*["\']([\w.]+)["\']', t):
                f = modfile(m.group(2))
                if f: inc_prefix[f] = join(inc_prefix.get(p, ''), m.group(1))
    for p, t in urlf.items():
        for m in re.finditer(r'(?:re_)?path\(\s*r?["\']([^"\']*)["\']\s*,\s*([\w.]+)(\.as_view\([^)]*\))?', t):
            path, h, cls = m.group(1), m.group(2), m.group(3)
            if h == 'include': continue
            name = h.split('.')[-1]; c = idx.get(name, [])
            if not c: continue
            pref = [x for x in c if os.path.basename(x[0]).startswith('views')] or c
            cp, cl, ct = pref[0]
            out.append({'service': svc, 'method': 'ALL', 'route': norm_route(join(inc_prefix.get(p, ''), path)), 'file': rel(repo, cp), 'line_start': cl, 'line_end': indent_end(ct, cl), 'nguon': 'tu_sinh:django'})
    return out


# ---------------------------------------------------------------- OpenAPI
def openapi_routes(repo, files, svc, all_texts_idx):
    out = []
    specs = [p for p in files if re.search(r'(openapi|swagger)[\w.-]*\.(json|ya?ml)$', os.path.basename(p), re.I)]
    for p in specs:
        t = rd(p); paths = {}; base = ''
        try:
            if p.endswith('.json'):
                d = json.loads(t); paths = d.get('paths', {}); base = d.get('basePath', '') or (re.sub(r'^https?://[^/]+', '', d['servers'][0]['url']) if d.get('servers') else '')
            else:
                try:
                    import yaml; d = yaml.safe_load(t); paths = d.get('paths', {}); base = d.get('basePath', '') or (re.sub(r'^https?://[^/]+', '', d['servers'][0]['url']) if d.get('servers') else '')
                except ImportError:
                    cur = None; cm = None; paths = {}; pind = mind = None
                    for ln in t.split('\n'):
                        m = re.match(r'^(\s+)(/[^\s:]*):\s*$', ln)
                        if m and (pind is None or len(m.group(1)) == pind): pind = len(m.group(1)); cur = m.group(2); paths[cur] = {}; cm = None; continue
                        m = re.match(r'^(\s+)(get|post|put|delete|patch|head|options):\s*$', ln)
                        if m and cur and pind is not None and len(m.group(1)) > pind and (mind is None or len(m.group(1)) == mind): mind = len(m.group(1)); cm = m.group(2); paths[cur][cm] = {}; continue
                        m = re.match(r'^(\s+)(operationId|x-openapi-router-controller|x-swagger-router-controller):\s*["\']?([\w.]+)', ln)
                        if m and cur and cm and mind is not None and len(m.group(1)) > mind: paths[cur][cm].setdefault(m.group(2), m.group(3))
        except Exception:
            continue
        for route, ops in (paths or {}).items():
            for mt, op in (ops or {}).items():
                if mt.lower() not in ('get', 'post', 'put', 'delete', 'patch', 'head', 'options') or not isinstance(op, dict): continue
                oid = op.get('operationId')
                if not oid: continue
                ctrl = op.get('x-openapi-router-controller') or op.get('x-swagger-router-controller')
                full = (ctrl + '.' + oid) if ctrl and '.' not in oid else oid
                name = full.split('.')[-1]; mod = '.'.join(full.split('.')[:-1])
                c = all_texts_idx.get(name, [])
                if mod:
                    sub = mod.replace('.', '/')
                    cm2 = [x for x in c if rel(repo, x[0]).replace('.py', '').replace('.js', '').endswith(sub)]
                    c = cm2 or c
                if not c: continue
                cp, cl, ct = c[0]
                end = indent_end(ct, cl) if cp.endswith('.py') else brace_end(ct, cl)
                out.append({'service': svc, 'method': mt.upper(), 'route': norm_route(join(base, route)), 'file': rel(repo, cp), 'line_start': cl, 'line_end': end, 'nguon': 'tu_sinh:openapi'})
    return out


# ---------------------------------------------------------------- PHP
def php_routes(repo, files, svc):
    out = []; php = [p for p in files if p.endswith('.php')]
    texts = {p: rd(p) for p in php}
    dirs_index = {os.path.dirname(rel(repo, p)) for p in php if os.path.basename(p) == 'index.php'}
    INC = {'source', 'src', 'inc', 'include', 'includes', 'lib', 'libs', 'classes', 'templates', 'views', 'partials'}
    # Laravel
    has_laravel = False
    defs = {}
    for p, t in texts.items():
        for m in re.finditer(r'function\s+(\w+)\s*\(', t): defs.setdefault(m.group(1), []).append((p, line_of(t, m.start()), t))
    for p, t in texts.items():
        for m in re.finditer(r'Route::(get|post|put|delete|patch|any|match)\(\s*(?:\[[^\]]*\]\s*,\s*)?["\']([^"\']*)["\']\s*,\s*(.*?)\)\s*;', t, re.S):
            has_laravel = True
            h = m.group(3); mm = re.search(r'\[\s*([\w\\]+)::class\s*,\s*["\'](\w+)["\']', h) or re.search(r'["\']([\w\\]+)@(\w+)["\']', h)
            f, a, b = rel(repo, p), line_of(t, m.start()), line_of(t, m.end())
            if mm:
                ctrl = mm.group(1).split('\\')[-1]; fn = mm.group(2)
                for cp, cl, ct in defs.get(fn, []):
                    if os.path.basename(cp) == ctrl + '.php': f, a, b = rel(repo, cp), cl, brace_end(ct, cl); break
            out.append({'service': svc, 'method': 'ALL' if m.group(1) in ('any', 'match') else m.group(1).upper(), 'route': norm_route(m.group(2)), 'file': f, 'line_start': a, 'line_end': b, 'nguon': 'tu_sinh:laravel'})
    if has_laravel: return out
    # tệp .php = route
    for p, t in texts.items():
        r = rel(repo, p); n = len(t.split('\n')); d = os.path.dirname(r); base = os.path.basename(r)
        if r.startswith(('app/', 'config/', 'database/', 'bootstrap/', 'storage/', 'routes/')) and has_laravel: continue
        out.append({'service': svc, 'method': 'ALL', 'route': '/' + r, 'file': r, 'line_start': 1, 'line_end': n, 'nguon': 'tu_sinh:php_tep'})
        if base == 'index.php':
            out.append({'service': svc, 'method': 'ALL', 'route': '/' + d + '/' if d else '/', 'file': r, 'line_start': 1, 'line_end': n, 'nguon': 'tu_sinh:php_index'})
        parts = d.split('/') if d else []
        if base != 'index.php' and parts and parts[-1] in INC:
            anc = '/'.join(parts[:-1])
            while anc and anc not in dirs_index: anc = '/'.join(anc.split('/')[:-1])
            if anc and anc in dirs_index:
                out.append({'service': svc, 'method': 'ALL', 'route': '/' + anc + '/', 'file': r, 'line_start': 1, 'line_end': n, 'nguon': 'tu_sinh:php_include'})
    return out


# ---------------------------------------------------------------- Java Spring
def java_routes(repo, files, svc):
    out = []
    for p in [x for x in files if x.endswith('.java')]:
        t = rd(p)
        if '@RequestMapping' not in t and 'Mapping(' not in t: continue
        L = t.split('\n'); pend = []; cls_prefix = ''; i = 0
        while i < len(L):
            s = L[i].strip()
            if s.startswith('@'):
                ann = s
                while ann.count('(') > ann.count(')') and i + 1 < len(L): i += 1; ann += ' ' + L[i].strip()
                pend.append(ann); i += 1; continue
            if re.match(r'(public\s+|abstract\s+|final\s+)*(class|interface)\s', s):
                cls_prefix = ''
                for a in pend:
                    if a.startswith('@RequestMapping'):
                        m = re.search(r'["\']([^"\']*)["\']', a); cls_prefix = m.group(1) if m else ''
                pend = []; i += 1; continue
            if pend and re.search(r'\w+\s*\(', s) and not s.startswith('@'):
                sig = s; k = i
                while '{' not in sig and ';' not in sig and k + 1 < len(L) and k - i < 6: k += 1; sig += ' ' + L[k].strip()
                for a in pend:
                    m = re.match(r'@(Get|Post|Put|Delete|Patch|Request)Mapping(?:\((.*)\))?$', a)
                    if not m: continue
                    kind, args = m.group(1), m.group(2) or ''
                    pm = re.search(r'(?:value|path)?\s*=?\s*\{?\s*["\']([^"\']*)["\']', args)
                    path = pm.group(1) if pm else ''
                    mt = kind.upper() if kind != 'Request' else (re.search(r'RequestMethod\.(\w+)', args).group(1) if re.search(r'RequestMethod\.(\w+)', args) else 'ALL')
                    out.append({'service': svc, 'method': mt, 'route': norm_route(join(cls_prefix, path)), 'file': rel(repo, p), 'line_start': i + 1, 'line_end': brace_end(t, i + 1), 'nguon': 'tu_sinh:spring'})
                pend = []; i = k + 1; continue
            if s and not s.startswith(('//', '*', '/*')): pend = []
            i += 1
    return out


# ---------------------------------------------------------------- Go
def go_routes(repo, files, svc):
    out = []; gos = [p for p in files if p.endswith('.go')]; texts = {p: rd(p) for p in gos}; defs = {}
    for p, t in texts.items():
        for m in re.finditer(r'^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(', t, re.M): defs.setdefault(m.group(1), []).append((p, line_of(t, m.start()), t))
    grp = {}
    for t in texts.values():
        for _ in range(2):
            for m in re.finditer(r'(\w+)\s*:?=\s*(\w+)\.Group\(\s*"([^"]*)"', t): grp[m.group(1)] = join(grp.get(m.group(2), ''), m.group(3))
    rx = re.compile(r'(\w+)\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Any|Get|Post|Put|Delete|Patch)\(\s*"(/[^"]*)"\s*,')
    for p, t in texts.items():
        for m in rx.finditer(t):
            obj, kind, path = m.groups(); op = t.find('(', m.start() + len(obj))
            body, end = call_text(t, op); args = split_args(body)[1:]
            if not args: continue
            last = args[-1]; ln0 = line_of(t, m.start()); f, a, b = rel(repo, p), ln0, line_of(t, end - 1)
            if not last.startswith('func'):
                hm = re.match(r'([\w.]+)', last)
                if hm:
                    c = defs.get(hm.group(1).split('.')[-1], [])
                    if c: cp, cl, ct = c[0]; f, a, b = rel(repo, cp), cl, brace_end(ct, cl)
            mt = kind.upper() if kind.upper() in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH') else 'ALL'
            mm = re.search(r'\.Methods\(\s*"(\w+)"', t[end:end + 80])
            if mm: mt = mm.group(1).upper()
            out.append({'service': svc, 'method': mt, 'route': norm_route(join(grp.get(obj, ''), path)), 'file': f, 'line_start': a, 'line_end': b, 'nguon': 'tu_sinh:go'})
    return out


def main():
    repo = os.path.abspath(sys.argv[1]); outp = sys.argv[2]; svc = sys.argv[3] if len(sys.argv) > 3 else os.path.basename(repo).lower()
    files = walk(repo); res = []
    res += js_routes(repo, files, svc); res += py_routes(repo, files, svc)
    all_idx = js_defs([p for p in files if p.endswith(EXT['js'])], repo)
    pt = {p: rd(p) for p in files if p.endswith('.py')}
    for k, v in py_defs(pt).items(): all_idx.setdefault(k, []).extend(v)
    res += openapi_routes(repo, files, svc, all_idx)
    res += php_routes(repo, files, svc); res += java_routes(repo, files, svc); res += go_routes(repo, files, svc)
    seen = set(); fin = []
    for r in res:
        k = (r['method'], r['route'], r['file'], r['line_start'])
        if k not in seen: seen.add(k); fin.append(r)
    os.makedirs(os.path.dirname(os.path.abspath(outp)), exist_ok=True)
    json.dump(fin, open(outp, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    by = {}
    for r in fin: by[r['nguon']] = by.get(r['nguon'], 0) + 1
    print(json.dumps({'so_route': len(fin), 'theo_nguon': by}, ensure_ascii=False))


if __name__ == '__main__': main()
