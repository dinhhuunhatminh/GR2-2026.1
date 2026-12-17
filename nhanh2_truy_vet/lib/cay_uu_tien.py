# -*- coding: utf-8 -*-
"""Cây ưu tiên (10/12/2026) — thay cho cây vulnerability xếp theo OWASP (cay_vul.py, giữ nguyên).
Tầng trên là VIỆC CẦN LÀM, quyết định bằng BẰNG CHỨNG truy vết, không bằng mức nghiêm trọng của công cụ:
  Sửa ngay   : (họ lỗi, route) có L1 (mã ↔ quét động) hoặc D2 (hai công cụ động cùng thấy).
  Nên xem    : lỗi trong mã gắn với route (gọi được từ ngoài); lỗi động có họ nhưng chưa có mã xác nhận (D1);
               bí mật trong mã; cấu hình sai thấy cả lúc chạy (L4).
  Theo dõi   : mã không gắn route; cảnh báo động chung (không có họ); cấu hình; thư viện trong image (gộp theo gói nguồn,
               tách có / chưa có bản vá).
  Chưa kiểm được: họ lỗi Nhánh 1 báo là khoảng trống mà không có mục nào ở hai nhóm trên.
Mức nghiêm trọng (do công cụ gán) chỉ dùng để xếp thứ tự TRONG nhóm và vẽ thanh phân bố. Mỗi nhóm hiện tối đa HIEN_TOI_DA dòng.
Chỉ đọc đầu ra có sẵn (ket_qua_truy_vet.json, truy_vet_dong.json, quet/*, trace Nhánh 1). Không AI, không sửa lõi.
Dùng: python cay_uu_tien.py <thu_muc_lam_viec> [gateway_trace_nhanh1.json]  → <thu_muc>/cay_uu_tien.html, .json
"""
import json, os, sys, re, glob, collections, html

HIEN_TOI_DA = 5          # số Claude đặt (10/12): số dòng mỗi nhóm hiện sẵn
MUC = {'Critical': 5, 'High': 4, 'Medium': 3, 'Low': 2, 'Negligible': 1, 'Info': 1, 'Informational': 1, 'Unknown': 0, None: 0}
TEN_MUC = ['Critical', 'High', 'Medium', 'Low', 'Negligible']
TEN_HO = {'sqli': 'SQL injection', 'xss': 'XSS', 'cmd': 'Chèn lệnh', 'path': 'Đọc tệp tùy ý / path traversal', 'open_redirect': 'Open redirect',
          'ssrf': 'SSRF', 'eval': 'Thực thi mã (eval)', 'deserialization': 'Giải tuần tự không an toàn', 'xxe': 'XXE', 'csrf': 'CSRF', 'upload': 'Tải tệp không kiểm soát',
          'jwt_secret': 'Bí mật / khóa trong mã', 'info_exposure': 'Lộ thông tin', 'regex': 'Cạn tài nguyên / từ chối dịch vụ', 'access_control': 'Phân quyền',
          'xac_thuc': 'Xác thực', 'validation': 'Kiểm tra đầu vào', 'cors': 'CORS', 'weak_hash': 'Băm yếu', 'insecure_random': 'Ngẫu nhiên yếu',
          'prototype': 'Prototype pollution', 'nosqli': 'NoSQL injection', 'khac': 'Khác'}


def _j(p):
    try: return json.load(open(p, encoding='utf-8'))
    except Exception: return None


def _bo_html(s): return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', s or '')).strip()


def nhan_tu_tho(Q):
    """Tên dễ đọc + gợi ý sửa lấy NGUYÊN từ đầu ra công cụ (không tự viết)."""
    ten, sua, goc, fix = {}, {}, {}, {}
    for p in glob.glob(os.path.join(Q, 'semgrep_*.json')):
        for r in (_j(p) or {}).get('results', []):
            ten[('semgrep', r['check_id'])] = r['check_id'].split('.')[-1]; sua[('semgrep', r['check_id'])] = r['extra'].get('message', '')[:300]
    for p in glob.glob(os.path.join(Q, 'codeql_*.sarif')):
        for run in (_j(p) or {}).get('runs', []):
            rules = run['tool']['driver'].get('rules') or [x for e in run['tool'].get('extensions', []) for x in e.get('rules', [])]
            for r in rules:
                ten[('codeql', r['id'])] = (r.get('shortDescription') or {}).get('text') or r['id']
                sua[('codeql', r['id'])] = ((r.get('fullDescription') or {}).get('text') or '')[:300]
    for p in glob.glob(os.path.join(Q, 'zap_*.json')):
        for s in (_j(p) or {}).get('site', []):
            for a in s.get('alerts', []):
                ten[('zap', a['pluginid'])] = a.get('alert') or a.get('name'); sua[('zap', a['pluginid'])] = _bo_html(a.get('solution'))[:300]
    k = _j(os.path.join(Q, 'kics.json')) or {}
    for q in k.get('queries', []): ten[('kics', q['query_name'])] = q['query_name']; sua[('kics', q['query_name'])] = (q.get('description') or '')[:300]
    for p in glob.glob(os.path.join(Q, 'grype_*.json')):
        for m in (_j(p) or {}).get('matches', []):
            a, v = m['artifact'], m['vulnerability']
            goc[a['name']] = (a.get('upstreams') or [{}])[0].get('name') or a['name']
            fv = (v.get('fix') or {}).get('versions') or []
            fix[(a['name'], v['id'])] = fv
    return ten, sua, goc, fix


def _vi_tri(f):
    a = f['anchors']
    if a.get('file_path'): return f"{a['file_path'].replace('/src/', '')}:{a.get('line_start')}"
    if a.get('url_route'): return a['url_route']
    return a.get('cis_control_class') or a.get('container_target') or ''


def _phan_bo(ds):
    c = collections.Counter(f['sev'] for f in ds)
    return {m: c.get(m, 0) for m in TEN_MUC if c.get(m)}


def _muc_max(ds): return max((MUC.get(f['sev'], 0) for f in ds), default=0)


def gop(L, quy_tac, gop_ca_khi_mot=False):
    """Gộp các mục cùng loại (và cùng khóa) thành một dòng cha có danh sách con. Mục lẻ giữ nguyên (trừ gop_ca_khi_mot)."""
    ra, nhom_con = [], collections.OrderedDict()
    for x in L:
        q = quy_tac.get(x.get('loai'))
        if not q: ra.append(x); continue
        nhom_con.setdefault((x['loai'], q[0](x)), []).append(x)
    for (lo, h), C in nhom_con.items():
        if len(C) == 1 and not gop_ca_khi_mot: ra.append(C[0]); continue
        pb = collections.Counter()
        for c in C: pb.update(c['phan_bo'])
        ra.append({'tieu_de': quy_tac[lo][1](h, C), 'ho': C[0]['ho'] if lo in ('dong_co_ho', 'ma_route') else lo, 'so': sum(c['so'] for c in C), 'muc_max': max(c['muc_max'] for c in C),
                   'phan_bo': {m: pb[m] for m in TEN_MUC if pb.get(m)}, 'cong_cu': sorted({t for c in C for t in c['cong_cu']}), 'ly_do': quy_tac[lo][2], 'con': C, 'chuoi': {}})
    ra.sort(key=lambda x: (-x['muc_max'], -x['so']))
    return ra


def _route_template(repo, routes):
    """(10/12) Template → route: lời gọi .render('x') nằm trong thân hàm xử lý của route nào (theo khoảng dòng của route map) thì
    template x gắn với route đó. Chỉ đọc mã, không chạy gì. Trả {tên template: {route,...}}."""
    M = collections.defaultdict(set)
    if not repo or not os.path.isdir(repo): return M
    theo_tep = collections.defaultdict(list)
    for r in routes or []:
        if r.get('file') and r.get('line_start'): theo_tep[r['file']].append(r)
    for rel, rs in theo_tep.items():
        try: dong = open(os.path.join(repo, rel), encoding='utf-8', errors='ignore').read().splitlines()
        except Exception: continue
        for i, x in enumerate(dong, 1):
            for m in re.finditer(r"""\.render\(\s*['"]([^'"]+)['"]""", x):
                for r in rs:
                    if r['line_start'] <= i <= r['line_end']: M[m.group(1).strip('/')].add(r['route'])
    return M


def _route_cua_template(f, M):
    tep = re.sub(r'\.[A-Za-z0-9]+$', '', (f['anchors'].get('file_path') or '').replace('\\', '/'))
    return sorted({r for ten, rs in M.items() if tep.endswith('/' + ten) for r in rs})


def dung(W, t1=None):
    K = _j(os.path.join(W, 'ket_qua_truy_vet.json')); Dg = _j(os.path.join(W, 'truy_vet_dong.json')) or {}
    Q = os.path.join(W, 'quet'); ten, sua, goc, fix = nhan_tu_tho(Q)
    P = {f['finding_id']: f for f in K['phat_hien']}
    def nhan(f):
        if f['tool'] in ('docker_bench', 'dockle') and f['anchors'].get('cis_control_class') and f['anchors']['cis_control_class'] != f['raw_rule_id']:
            return re.sub(r'^(WARN|INFO|FATAL)\s*[\d.]*\s*\|\s*', '', f['anchors']['cis_control_class'])[:90]
        return ten.get((f['tool'], f['raw_rule_id'])) or f['raw_rule_id']
    def the(f): return {'cong_cu': f['tool'], 'pha': f['phase'], 'ten': nhan(f), 'vi_tri': _vi_tri(f), 'muc': f['sev'], 'sua': sua.get((f['tool'], f['raw_rule_id']), '')}
    dung_roi = set(); nhom = {'sua_ngay': [], 'nen_xem': [], 'theo_doi': [], 'chua_kiem': []}
    _g2 = _j(os.path.join(W, 'gateway2_trace.json')) or {}
    TPL_R = _route_template(_g2.get('repo'), _j(os.path.join(W, 'route_map.json')))

    # --- Sửa ngay: L1 + D2, gom theo (họ, route) ---
    vd = collections.defaultdict(lambda: {'ma': set(), 'dong': set(), 'bang_chung': set()})
    for c in K['canh']:
        if c['luat'] != 'L1': continue
        a, b = P[c['a']], P[c['b']]; ma, dg = (a, b) if a['phase'] == 'CODE' else (b, a)
        for r in (dg['routes'] or [dg['anchors'].get('url_route')]):
            k = (dg['family'], r); vd[k]['ma'].add(ma['finding_id']); vd[k]['dong'].add(dg['finding_id']); vd[k]['bang_chung'].add('L1 lỗi trong mã được quét động xác nhận')
    for c in Dg.get('D2', []):
        k = (c['ho'], c['route']); vd[k]['dong'].update([c['a'], c['b']]); vd[k]['bang_chung'].add('D2 hai công cụ động cùng thấy' + (' (cùng URL; URL không có trong route map)' if c.get('theo_url') else ''))
    d1 = collections.defaultdict(set); d1_id = collections.defaultdict(set)     # 11.2: d1_id gắn vị trí D1 theo mã phát hiện (D1 theo chuỗi có route = URL)
    for e in Dg.get('D1', []):
        nh = f"{e['tep']}:{e['dong_bat_dau']} " + ("(route do agent soạn, gateway đã kiểm có trong mã)" if e.get('agent_soan') else f"(suy ra theo chuỗi '{e.get('doan_khop')}' trong mã, không có route map)" if e.get('theo_chuoi') else '(suy ra từ route map)')
        d1[(e['ho'], e['route'])].add(nh); d1_id[e['dong']].add(nh)
    for (ho, r), v in vd.items():
        ds = [P[i] for i in v['ma'] | v['dong']]; dung_roi |= v['ma'] | v['dong']
        nhom['sua_ngay'].append({'tieu_de': f"{TEN_HO.get(ho, ho)} · {r}", 'ho': ho, 'route': r, 'so': len(ds), 'muc_max': _muc_max(ds), 'phan_bo': _phan_bo(ds),
                                 'ly_do': '; '.join(sorted(v['bang_chung'])), 'cong_cu': sorted({f['tool'] for f in ds}),
                                 'chuoi': {'Trong mã': [the(P[i]) for i in sorted(v['ma'])], 'Khi app chạy': [the(P[i]) for i in sorted(v['dong'])],
                                           'Hàm xử lý route (suy ra)': [{'vi_tri': x} for x in sorted(d1.get((ho, r), []))]}})

    # --- L4: cấu hình sai thấy cả lúc chạy ---
    l4 = collections.defaultdict(set)
    for c in K['canh']:
        if c['luat'] == 'L4': a, b = P[c['a']], P[c['b']]; cfg, rt = (a, b) if a['phase'] == 'DEPLOY' else (b, a); l4[nhan(cfg)].update([cfg['finding_id'], rt['finding_id']])
    for t, ids in l4.items():
        ds = [P[i] for i in ids]; dung_roi |= ids
        nhom['nen_xem'].append({'loai': 'l4', 'tieu_de': f"{t}", 'ho': 'cau_hinh', 'so': len(ds), 'muc_max': _muc_max(ds), 'phan_bo': _phan_bo(ds),
                                'ly_do': 'L4 cấu hình sai (Dockerfile/compose) được thấy lại khi container chạy', 'cong_cu': sorted({f['tool'] for f in ds}), 'chuoi': {'Bằng chứng': [the(f) for f in ds]}})

    # --- phần còn lại ---
    con = [f for f in K['phat_hien'] if f['finding_id'] not in dung_roi]
    g = collections.defaultdict(list)
    for f in con:
        if f['tool'] == 'grype' or f['tool'] == 'osv-scanner': g[('thu_vien',)].append(f)
        elif f['tool'] in ('gitleaks',) or (f['phase'] == 'CODE' and f['family'] == 'jwt_secret'): g[('bi_mat',)].append(f)
        elif f['phase'] == 'CODE' and f['routes']: g[('ma_route', f['family'], f['routes'][0])].append(f)
        elif f['phase'] == 'CODE' and _route_cua_template(f, TPL_R): g[('ma_template', f['family'], _route_cua_template(f, TPL_R)[0])].append(f)
        elif f['phase'] == 'CODE': g[('ma_khong_route', f['family'])].append(f)
        elif f['phase'] == 'TEST' and f['family'] != 'khac': g[('dong_co_ho', f['family'], (f['routes'] or [f['anchors'].get('url_route')])[0])].append(f)
        elif f['phase'] == 'TEST': g[('dong_chung', nhan(f))].append(f)
        else: g[('cau_hinh', f['tool'], nhan(f))].append(f)
    # (10/12, quy tắc Claude đặt) lỗi trong template + quét động thấy CÙNG họ lỗi trên CÙNG route hiển thị template đó → Sửa ngay (như L1, ghép qua lời gọi render)
    for k in [k for k in g if k[0] == 'ma_template' and ('dong_co_ho', k[1], k[2]) in g]:
        ma, dg = g.pop(k), g.pop(('dong_co_ho', k[1], k[2])); ds = ma + dg
        nhom['sua_ngay'].append({'tieu_de': f"{TEN_HO.get(k[1], k[1])} · {k[2]}", 'ho': k[1], 'route': k[2], 'so': len(ds), 'muc_max': _muc_max(ds), 'phan_bo': _phan_bo(ds),
                                 'ly_do': 'L1 qua template: lỗi trong template do route này hiển thị và quét động thấy cùng họ lỗi trên route này', 'cong_cu': sorted({f['tool'] for f in ds}),
                                 'chuoi': {'Trong mã (template)': [the(f) for f in ma], 'Khi app chạy': [the(f) for f in dg],
                                           'Hàm xử lý route (suy ra)': [{'vi_tri': x} for x in sorted(d1.get((k[1], k[2]), []))]}})
    for k, ds in g.items():
        base = {'so': len(ds), 'muc_max': _muc_max(ds), 'phan_bo': _phan_bo(ds), 'cong_cu': sorted({f['tool'] for f in ds})}
        if k[0] == 'ma_route':
            nhom['nen_xem'].append({**base, 'loai': 'ma_route', 'tieu_de': f"{TEN_HO.get(k[1], k[1])} · {k[2]}", 'ho': k[1], 'ly_do': 'công cụ tĩnh thấy trong mã của hàm xử lý route này (gọi được từ ngoài); quét động chưa xác nhận', 'chuoi': {'Trong mã': [the(f) for f in ds]}})
        elif k[0] == 'ma_template':
            nhom['nen_xem'].append({**base, 'loai': 'ma_route', 'tieu_de': f"{TEN_HO.get(k[1], k[1])} · {k[2]}", 'ho': k[1], 'ly_do': 'lỗi nằm trong template do hàm xử lý route này hiển thị (lời gọi render trong thân hàm, suy ra từ route map); quét động chưa xác nhận', 'chuoi': {'Trong mã': [the(f) for f in ds]}})
        elif k[0] == 'dong_co_ho':
            nhom['nen_xem'].append({**base, 'loai': 'dong_co_ho', 'tieu_de': f"{TEN_HO.get(k[1], k[1])} · {k[2]}", 'ho': k[1], 'ly_do': 'quét động thấy khi app chạy; chưa có lỗi trong mã khớp (D1: vị trí mã chỉ là suy ra)',
                                    'chuoi': {'Khi app chạy': [the(f) for f in ds], 'Hàm xử lý route (suy ra)': [{'vi_tri': x} for x in sorted(set(d1.get((k[1], k[2]), set())).union(*[d1_id.get(f['finding_id'], set()) for f in ds]))]}})
        elif k[0] == 'bi_mat':
            nhom['nen_xem'].append({**base, 'tieu_de': 'Bí mật / khóa viết thẳng trong mã', 'ho': 'jwt_secret', 'ly_do': 'bí mật lộ ra không cần route; ai đọc được mã là có', 'chuoi': {'Trong mã': [the(f) for f in ds]}})
        elif k[0] == 'ma_khong_route':
            nhom['theo_doi'].append({**base, 'loai': 'ma_khong_route', 'tieu_de': f"{TEN_HO.get(k[1], k[1])}", 'ho': k[1], 'ly_do': 'công cụ tĩnh thấy nhưng không thấy route nào dẫn tới đoạn mã này', 'chuoi': {'Trong mã': [the(f) for f in ds]}})
        elif k[0] == 'dong_chung':
            nhom['theo_doi'].append({**base, 'loai': 'dong_chung', 'tieu_de': f"{k[1]}", 'ho': 'khac', 'ly_do': f"cảnh báo chung của công cụ động trên {len({_vi_tri(f) for f in ds})} URL; không gắn họ lỗi cụ thể", 'chuoi': {'Khi app chạy': [the(f) for f in ds[:20]]}})
        elif k[0] == 'cau_hinh':
            nhom['theo_doi'].append({**base, 'loai': 'cau_hinh', 'tieu_de': f"{k[2]}", 'ho': 'cau_hinh', 'ly_do': f"{k[1]} báo; không thấy lại khi chạy", 'chuoi': {'Bằng chứng': [the(f) for f in ds]}})

    # --- thư viện: gộp theo gói nguồn, tách có / chưa có bản vá ---
    tv = g.get(('thu_vien',), [])
    if tv:
        nguon = collections.defaultdict(lambda: {'cve': {}, 'goi': set()})
        for f in tv:
            pk = f['anchors'].get('package_name'); cve = f['anchors'].get('cve_id') or f['raw_rule_id']; n = goc.get(pk, pk)
            o = nguon[n]; o['goi'].add(pk)
            cu = o['cve'].get(cve); fv = fix.get((pk, cve), [])
            if cu is None or MUC.get(f['sev'], 0) > MUC.get(cu['muc'], 0): o['cve'][cve] = {'muc': f['sev'], 'fix': fv or (cu or {}).get('fix', [])}
            elif fv: cu['fix'] = cu['fix'] or fv
        def dong_goi(n, o):
            cves = list(o['cve'].values()); c = collections.Counter(x['muc'] for x in cves)
            co_va = sum(1 for x in cves if x['fix'])
            return {'tieu_de': n, 'so_cve': len(cves), 'so_goi_con': len(o['goi']), 'co_ban_va': co_va, 'chua_ban_va': len(cves) - co_va,
                    'muc_max': max((MUC.get(x['muc'], 0) for x in cves), default=0), 'phan_bo': {m: c.get(m, 0) for m in TEN_MUC if c.get(m)},
                    'goi_con': sorted(o['goi'])[:12]}
        ds_nguon = sorted((dong_goi(n, o) for n, o in nguon.items()), key=lambda x: (-x['muc_max'], -x['so_cve']))
        tong_cve = sum(x['so_cve'] for x in ds_nguon)
        nhom['theo_doi'].insert(0, {'tieu_de': 'Thư viện trong image (gộp theo gói nguồn)', 'ho': 'thu_vien', 'so': len(tv), 'muc_max': _muc_max(tv), 'phan_bo': _phan_bo(tv),
                                    'cong_cu': sorted({f['tool'] for f in tv}), 'ly_do': f"{len(tv)} cảnh báo → {len(ds_nguon)} gói nguồn, {tong_cve} lỗ hổng không trùng; không route nào chạm tới",
                                    'thu_vien': {'co_ban_va': [x for x in ds_nguon if x['co_ban_va']], 'chua_ban_va': [x for x in ds_nguon if not x['co_ban_va']]},
                                    'chuoi': {}})

    # --- Chưa kiểm được: khoảng trống Nhánh 1 ---
    da_co = {x['ho'] for x in nhom['sua_ngay'] + nhom['nen_xem'] + nhom['theo_doi']}
    tr = _j(t1) if t1 else None
    kt = (tr['luot'][-1].get('khoang_trong') or []) if tr else []
    for x in kt:
        if x['ho'] in da_co or x['ho'] == 'khac': continue
        nhom['chua_kiem'].append({'tieu_de': TEN_HO.get(x['ho'], x['ho']), 'ho': x['ho'], 'so': 0, 'muc_max': 0, 'phan_bo': {}, 'cong_cu': [],
                                  'ly_do': f"Nhánh 1 báo khoảng trống (rủi ro còn lại {x['rui_ro_con_lai']}); gợi ý: {x['goi_y']}. Không thấy lỗi ≠ an toàn", 'chuoi': {}})
    for k in ('sua_ngay', 'nen_xem', 'theo_doi'): nhom[k].sort(key=lambda x: (-x['muc_max'], -x['so']))
    so_dong_truoc_gop = sum(len(v) for v in nhom.values())
    nhom['nen_xem'] = gop(nhom['nen_xem'], {
        'dong_co_ho': (lambda x: x['ho'], lambda h, L: f"{TEN_HO.get(h, h)} · {len(L)} route", 'quét động thấy khi app chạy trên các route này; chưa có lỗi trong mã khớp (D1: vị trí mã chỉ là suy ra)'),
        'ma_route': (lambda x: x['ho'], lambda h, L: f"{TEN_HO.get(h, h)} · {len(L)} route", 'công cụ tĩnh thấy trong mã của hàm xử lý các route này (gọi được từ ngoài); quét động chưa xác nhận'),
        'l4': (lambda x: 'l4', lambda h, L: f"Cấu hình sai thấy cả lúc chạy · {len(L)} loại", 'L4: cấu hình sai trong Dockerfile/compose được thấy lại khi container chạy')})
    nhom['theo_doi'] = gop(nhom['theo_doi'], {
        'ma_khong_route': (lambda x: 'mkr', lambda h, L: f"Mã không gắn route · {len(L)} loại lỗi", 'công cụ tĩnh thấy nhưng không thấy route nào dẫn tới các đoạn mã này'),
        'dong_chung': (lambda x: 'dc', lambda h, L: f"Cảnh báo web chung (header, cache, lộ thông tin nhẹ) · {len(L)} loại", 'cảnh báo chung của công cụ quét động, không gắn họ lỗi cụ thể'),
        'cau_hinh': (lambda x: 'ch', lambda h, L: f"Cấu hình container · {len(L)} loại", 'công cụ cấu hình báo, không thấy lại khi chạy')}, gop_ca_khi_mot=True)
    so_dong = sum(len(v) for v in nhom.values())
    g2 = _j(os.path.join(W, 'gateway2_trace.json')) or {}
    ten_app = (g2.get('luot') or [{}])[-1].get('tham_so', {}).get('ung_dung') or re.split(r'[\\/]', (g2.get('repo') or W).rstrip('/\\'))[-1]
    return {'ung_dung': ten_app, 'tong_phat_hien': K['tong_phat_hien'], 'so_dong_cap_1': so_dong, 'so_dong_truoc_gop_tang_2': so_dong_truoc_gop, 'hien_toi_da': HIEN_TOI_DA,
            'nhom': nhom, 'co_trace_nhanh1': bool(tr)}


TPL = r'''<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><title>Cây ưu tiên</title><style>
:root{--bg:#fff;--card:#fff;--tx:#1f1e1d;--tx2:#6b6a66;--bd:#e5e3dc;--rd:#a32d2d;--rdb:#fcebeb;--am:#854f0b;--amb:#faeeda;--gy:#5f5e5a;--gyb:#f1efe8;--hv:#f3f1ea;--sel:#ebe8de}
body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
.w{max-width:1180px;margin:0 auto;padding:22px}h1{font-size:20px;font-weight:500;margin:0 0 4px}.sub{color:var(--tx2);font-size:13px;margin-bottom:16px}
.kpi{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:16px}.k{border-radius:10px;padding:10px 12px}.k .l{font-size:12px}.k .n{font-size:22px;font-weight:500}
.grid{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:14px;align-items:start}
.tree,.det{background:var(--card);border:1px solid var(--bd);border-radius:12px;overflow:hidden}.det{padding:14px 16px;position:sticky;top:12px}
.gh{display:flex;justify-content:space-between;align-items:baseline;padding:12px 12px 6px;font-weight:500}.gh .m{font-weight:400;font-size:12px;color:var(--tx2)}
.r{display:flex;align-items:center;gap:8px;padding:8px 12px;border-top:1px solid var(--bd);cursor:pointer}.r:hover{background:var(--hv)}.r.on{background:var(--sel)}
.r .t{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.cnt{color:var(--tx2);font-size:12px;white-space:nowrap}
.bar{display:flex;width:70px;height:6px;border-radius:3px;overflow:hidden;background:var(--gyb);flex:none}.bar i{display:block;height:100%}
.more{padding:7px 12px;border-top:1px solid var(--bd);color:var(--tx2);font-size:13px;cursor:pointer}.more:hover{color:var(--tx)}
.lg{display:flex;gap:12px;flex-wrap:wrap;font-size:12px;color:var(--tx2);margin:8px 0 0}.lg span{display:inline-flex;align-items:center;gap:4px}.lg b{width:10px;height:6px;border-radius:2px;display:inline-block}
.det h2{font-size:16px;font-weight:500;margin:0 0 6px}.why{color:var(--tx2);margin-bottom:10px}.sec{font-size:12px;color:var(--tx2);margin:12px 0 4px;text-transform:none}
.ev{border-left:2px solid var(--bd);padding:2px 0 2px 10px;margin:4px 0}.ev .a{font-size:13px}.ev .b{font-size:12px;color:var(--tx2)}
table{border-collapse:collapse;width:100%;font-size:12.5px}td,th{text-align:left;padding:4px 6px;border-top:1px solid var(--bd)}th{color:var(--tx2);font-weight:400}
.empty{color:var(--tx2);font-size:13px;padding:8px 12px 12px}.foot{color:var(--tx2);font-size:12px;margin-top:14px}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:12px}.btn{font:inherit;font-size:13px;padding:6px 14px;border:1px solid var(--bd);border-radius:8px;background:#fff;color:var(--tx);cursor:pointer}.btn:hover{background:var(--hv)}
#in{display:none}#in h3{font-size:15px;font-weight:500;margin:18px 0 6px;padding-bottom:4px;border-bottom:1px solid var(--bd);break-after:avoid}#in h3+.s{break-after:avoid}
.pi{break-inside:avoid;margin:0 0 10px;padding:8px 10px;border:1px solid var(--bd);border-radius:8px}.pi .h{font-weight:500}.pi .s{font-size:12px;color:var(--tx2)}.pi .c{margin:4px 0 0 14px;font-size:12.5px}
@media print{@page{size:A4;margin:14mm}body{font-size:12px}.sub .bam{display:none}.w{max-width:none;padding:0}.grid,.btn,.foot{display:none}#in{display:block}.kpi{margin-bottom:8px}.k{border:1px solid var(--bd)}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
</style></head><body><div class="w"><div class="top"><div><h1>Cây ưu tiên · <span id="app"></span></h1><div class="sub" id="sub"></div></div><button class="btn" onclick="window.print()">Xuất PDF</button></div>
<div class="kpi" id="kpi"></div><div class="grid"><div class="tree" id="tree"></div><div class="det" id="det"></div></div><div id="in"></div>
<div class="foot">Nhóm do bằng chứng truy vết quyết định (L1, D2, L4, route map), không do mức nghiêm trọng của công cụ. Mức nghiêm trọng chỉ để xếp thứ tự trong nhóm. Gợi ý sửa lấy nguyên từ công cụ. Mỗi nhóm hiện tối đa <span id="n"></span> dòng (số đặt tạm).</div></div>
<script>const D=__DATA__;
const C={Critical:'#a32d2d',High:'#d85a30',Medium:'#ba7517',Low:'#888780',Negligible:'#d3d1c7'};
const G=[['sua_ngay','Sửa ngay','được xác nhận khi app chạy','var(--rdb)','var(--rd)'],['nen_xem','Nên xem','có đường tới từ ngoài, chưa xác nhận','var(--amb)','var(--am)'],['theo_doi','Theo dõi','thư viện, cấu hình, mã không gắn route','var(--gyb)','var(--gy)'],['chua_kiem','Chưa kiểm được','khoảng trống Nhánh 1','transparent','var(--gy)']];
const $=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e};
document.getElementById('app').textContent=D.ung_dung;document.getElementById('n').textContent=D.hien_toi_da;
const sb=document.getElementById('sub');sb.textContent=D.tong_phat_hien+' phát hiện của các công cụ → '+D.so_dong_cap_1+' dòng ở cấp đầu';const bm=$('span','bam',' (bấm dòng có ▸ để mở chi tiết)');sb.append(bm);
const kp=document.getElementById('kpi');G.forEach(([k,t,m,bg,fg])=>{const d=$('div','k');d.style.background=bg;d.style.color=fg;if(k=='chua_kiem')d.style.border='1px dashed var(--bd)';d.append($('div','l',t),$('div','n',D.nhom[k].length));kp.append(d)});
function bar(pb){const b=$('span','bar');const s=Object.values(pb).reduce((a,c)=>a+c,0);if(!s)return b;for(const[m,v]of Object.entries(pb)){const i=$('i');i.style.width=(100*v/s)+'%';i.style.background=C[m]||'#888';i.title=m+' '+v;b.append(i)}return b}
const tree=document.getElementById('tree');let sel=null;
G.forEach(([k,t,m,bg,fg])=>{const h=$('div','gh');const a=$('span',null,t);a.style.color=fg;h.append(a,$('span','m',m));tree.append(h);const L=D.nhom[k];
 if(!L.length){tree.append($('div','empty','Không có mục nào.'));return}
 function mk(x,lv){const r=$('div','r');r.style.paddingLeft=(12+lv*22)+'px';const cv=$('span','cv',x.con?'▸':'');cv.style.cssText='width:12px;color:var(--tx2);flex:none';r.append(cv,$('span','t',x.tieu_de));if(x.so)r.append($('span','cnt',x.so+' phát hiện'));r.append(bar(x.phan_bo));
  const kids=[];r.onclick=()=>{if(sel)sel.classList.remove('on');r.classList.add('on');sel=r;show(x,k);if(x.con){const mo=cv.textContent=='▸';cv.textContent=mo?'▾':'▸';if(mo&&!kids.length){let a=r;x.con.forEach(c=>{const cr=mk(c,lv+1);a.after(cr);a=cr;kids.push(cr)})}else kids.forEach(c=>c.style.display=mo?'':'none')}};return r}
 const rows=L.map(x=>mk(x,0));
 rows.forEach((r,i)=>{if(i>=D.hien_toi_da)r.style.display='none';tree.append(r)});
 if(rows.length>D.hien_toi_da){const mo=$('div','more','+ '+(rows.length-D.hien_toi_da)+' mục khác');mo.onclick=()=>{rows.forEach(r=>r.style.display='');mo.remove()};tree.append(mo)}});
const lg=$('div','lg');Object.entries(C).forEach(([m,c])=>{const s=$('span');const b=$('b');b.style.background=c;s.append(b,document.createTextNode(m));lg.append(s)});lg.style.padding='0 12px 12px';tree.append(lg);
function show(x,k){const d=document.getElementById('det');d.innerHTML='';d.append($('h2',null,x.tieu_de),$('div','why',x.ly_do));
 if(Object.keys(x.phan_bo).length){d.append($('div','sec','Mức nghiêm trọng do công cụ gán'));const p=$('div');p.textContent=Object.entries(x.phan_bo).map(([m,v])=>m+' '+v).join(' · ');d.append(p)}
 if(x.cong_cu&&x.cong_cu.length){d.append($('div','sec','Công cụ'));d.append($('div',null,x.cong_cu.join(', ')))}
 if(x.thu_vien){for(const[kk,tt]of[['co_ban_va','Có bản vá: nâng gói hoặc image nền'],['chua_ban_va','Chưa có bản vá: chỉ theo dõi']]){const L=x.thu_vien[kk];d.append($('div','sec',tt+' ('+L.length+' gói nguồn)'));if(!L.length)continue;const tb=$('table');const hr=$('tr');['Gói nguồn','Lỗ hổng','Có vá','Gói con'].forEach(h=>hr.append($('th',null,h)));tb.append(hr);
  L.slice(0,8).forEach(y=>{const tr=$('tr');const c1=$('td');c1.append(document.createTextNode(y.tieu_de+' '));c1.append(bar(y.phan_bo));tr.append(c1,$('td',null,y.so_cve),$('td',null,y.co_ban_va),$('td',null,y.so_goi_con));tb.append(tr)});d.append(tb);if(L.length>8)d.append($('div','b','+ '+(L.length-8)+' gói nguồn khác'))}}
 if(x.con){d.append($('div','sec','Gồm '+x.con.length+' mục (bấm dòng ở bên trái để mở)'));x.con.slice(0,10).forEach(c=>{const v=$('div','ev');v.append($('div','a',c.tieu_de),$('div','b',c.so+' phát hiện · '+Object.entries(c.phan_bo).map(([m,n])=>m+' '+n).join(' · ')));d.append(v)});if(x.con.length>10)d.append($('div','b','+ '+(x.con.length-10)+' mục khác'))}
 for(const[sec,L]of Object.entries(x.chuoi||{})){if(!L.length)continue;d.append($('div','sec',sec));L.slice(0,8).forEach(e=>{const v=$('div','ev');v.append($('div','a',(e.cong_cu?e.cong_cu+' · ':'')+(e.ten||'')+(e.vi_tri?'  '+e.vi_tri:'')));if(e.sua)v.append($('div','b','Công cụ gợi ý: '+e.sua));d.append(v)});if(L.length>8)d.append($('div','b','+ '+(L.length-8)+' mục khác'))}}
const f=G.find(([k])=>D.nhom[k].length);if(f){const r=tree.querySelector('.r');r&&r.click()}
const IN=document.getElementById('in');const pb=o=>Object.entries(o||{}).map(([m,n])=>m+' '+n).join(' · ');
G.forEach(([k,t,m,bg,fg])=>{const h=$('h3',null,t+' ('+D.nhom[k].length+')');h.style.color=fg;IN.append(h,$('div','s',m));if(!D.nhom[k].length){IN.append($('div','s','Không có mục nào.'));return}
 D.nhom[k].forEach(x=>{const b=$('div','pi');b.append($('div','h',x.tieu_de));b.append($('div','s',(x.so?x.so+' phát hiện · ':'')+(pb(x.phan_bo)||'')+(x.cong_cu&&x.cong_cu.length?' · '+x.cong_cu.join(', '):'')));b.append($('div',null,x.ly_do));
  (x.con||[]).forEach(c=>b.append($('div','c','• '+c.tieu_de+' — '+c.so+' phát hiện'+(pb(c.phan_bo)?' ('+pb(c.phan_bo)+')':''))));
  if(x.thu_vien)for(const[kk,tt]of[['co_ban_va','Có bản vá'],['chua_ban_va','Chưa có bản vá']]){const L=x.thu_vien[kk];b.append($('div','s',tt+': '+L.length+' gói nguồn'));L.slice(0,10).forEach(y=>b.append($('div','c','• '+y.tieu_de+' — '+y.so_cve+' lỗ hổng ('+pb(y.phan_bo)+'), '+y.co_ban_va+' có vá, '+y.so_goi_con+' gói con')));if(L.length>10)b.append($('div','c','+ '+(L.length-10)+' gói nguồn khác'))}
  for(const[sec,L]of Object.entries(x.chuoi||{})){if(!L.length)continue;b.append($('div','s',sec));L.slice(0,6).forEach(e=>b.append($('div','c','• '+(e.cong_cu?e.cong_cu+' · ':'')+(e.ten||'')+(e.vi_tri?'  '+e.vi_tri:''))));if(L.length>6)b.append($('div','c','+ '+(L.length-6)+' mục khác'))}
  IN.append(b)})});
const nt=$('div','s','Nhóm do bằng chứng truy vết quyết định (L1, D2, L4, route map), không do mức nghiêm trọng của công cụ. Gợi ý sửa xem bản HTML.');nt.style.marginTop='12px';IN.append(nt);
</script></body></html>'''


def xuat(W, t1=None):
    c = dung(W, t1)
    json.dump(c, open(os.path.join(W, 'cay_uu_tien.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    s = json.dumps(c, ensure_ascii=False).replace('</', '<\\/')
    open(os.path.join(W, 'cay_uu_tien.html'), 'w', encoding='utf-8').write(TPL.replace('__DATA__', s))
    return c


if __name__ == '__main__':
    c = xuat(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    print(json.dumps({'tong_phat_hien': c['tong_phat_hien'], 'so_dong_cap_1': c['so_dong_cap_1'], **{k: len(v) for k, v in c['nhom'].items()}}, ensure_ascii=False))
