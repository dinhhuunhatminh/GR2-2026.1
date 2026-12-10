# -*- coding: utf-8 -*-
"""Phiếu 9.1 (08/12/2026): truy vết có phía động tham gia chủ động. LỚP NGOÀI LÕI: đọc đầu ra của truy_vet (lõi v1) + route map,
ghi tệp riêng; KHÔNG sửa lõi, KHÔNG sửa tệp đầu ra của lõi.

D1 (động → mã): phát hiện động (họ khác 'khac') khớp được route mẫu của route map → nối tới hàm xử lý route đó (tệp, khoảng dòng).
    Vị trí mã là SUY RA từ route map, không phải công cụ phát hiện: bằng chứng yếu hơn L1.
D2 (động ↔ động): hai phát hiện động KHÁC nguồn (zap / nuclei / component), cùng họ, cùng route mẫu → xác nhận chéo, không cần phía tĩnh.
Sức nặng bằng chứng: L1 > D2 > D1.

Dùng: python truy_vet_dong.py <ket_qua_truy_vet.json> <route_map.json> <ra.json>
"""
import hashlib, json, re, sys, urllib.parse
from itertools import combinations

PHIEN_BAN = 'truy_vet_dong 1.0 (08/12/2026, phiếu 9.1)'
LUAT = {
    'D1': 'động → mã: phát hiện động khớp route mẫu của route map, nối tới hàm xử lý route (vị trí mã SUY RA từ route map, không phải công cụ phát hiện)',
    'D2': 'động ↔ động: hai phát hiện động khác nguồn, cùng họ lỗi, cùng route mẫu (xác nhận chéo, không cần phía tĩnh)',
    'thu_tu_bang_chung': 'L1 (tĩnh ↔ động, lõi) > D2 > D1',
}


def nguon(f):
    """Nguồn động: component được lõi đọc như nuclei (template-id 'component-...') nên tách riêng."""
    if f['tool'] == 'nuclei' and str(f.get('raw_rule_id') or '').startswith('component-'): return 'component'
    return f['tool']


def chuan_hoa(u):
    """Bỏ host, query, fragment (payload ZAP hay nằm sau '#'), tham số ';', giải mã %xx, bỏ '/' cuối."""
    if not u: return None
    u = re.sub(r'^https?://[^/]+', '', str(u))
    u = u.split('#', 1)[0].split('?', 1)[0].split(';', 1)[0]
    u = urllib.parse.unquote(u)
    return u.rstrip('/') or '/'


def mau(route):
    r = route.rstrip('/') or '/'
    return re.compile('^' + re.sub(r'\\\{[^}]+\\\}', r'[^/]+', re.escape(r)) + '/?$')


def _sha(p):
    with open(p, 'rb') as f: return hashlib.sha256(f.read()).hexdigest()[:16]


def chay(ket_qua, route_map, ra_file=None):
    d = json.load(open(ket_qua, encoding='utf-8'))
    RM = json.load(open(route_map, encoding='utf-8'))
    RP = [(mau(r['route']), r) for r in RM if r.get('route')]
    F = d['phat_hien']
    l1 = set()
    for e in d.get('canh', []):
        if e['luat'] == 'L1': l1.update((e['a'], e['b']))
    dong = [f for f in F if f['phase'] == 'TEST']
    co_ho = [f for f in dong if f.get('family') not in (None, 'khac')]
    T, khong_khop = [], []
    for f in co_ho:
        u = chuan_hoa(f['anchors'].get('url_route'))
        ents = [r for p, r in RP if u and p.match(u)]
        if ents: T.append((f, u, ents))
        else: khong_khop.append({'dong': f['finding_id'], 'nguon': nguon(f), 'ho': f['family'], 'url': u})

    D1, da = [], set()
    for f, u, ents in T:
        for r in ents:
            k = (f['finding_id'], r['route'], r['file'], r['line_start'], r['line_end'])
            if k in da: continue
            da.add(k)
            D1.append({'dong': f['finding_id'], 'nguon': nguon(f), 'ho': f['family'], 'cwe': f.get('raw_cwe') or [], 'url': u,
                       'route': r['route'], 'method_route_map': r.get('method'), 'tep': r['file'], 'dong_bat_dau': r['line_start'],
                       'dong_ket_thuc': r['line_end'], 'nguon_route': r.get('nguon'), 'da_co_L1': f['finding_id'] in l1})
    D1.sort(key=lambda x: (x['dong'], x['route'], x['tep'], x['dong_bat_dau']))

    nhom = {}
    for f, u, ents in T:
        for rt in sorted({r['route'] for r in ents}):
            nhom.setdefault((f['family'], rt), {}).setdefault(nguon(f), set()).add(f['finding_id'])
    D2_cum, D2 = [], []
    for (ho, rt), theo in sorted(nhom.items()):
        if len(theo) < 2: continue
        D2_cum.append({'ho': ho, 'route': rt, 'theo_nguon': {k: sorted(v) for k, v in sorted(theo.items())}})
        for n1, n2 in combinations(sorted(theo), 2):
            for a in sorted(theo[n1]):
                for b in sorted(theo[n2]): D2.append({'a': a, 'b': b, 'nguon': [n1, n2], 'ho': ho, 'route': rt})

    dem = lambda xs, k: {v: sum(1 for x in xs if x[k] == v) for v in sorted({x[k] for x in xs})}
    out = {
        'phien_ban': PHIEN_BAN, 'luat': LUAT,
        'dau_vao': {'ket_qua_truy_vet': ket_qua, 'sha256_ket_qua': _sha(ket_qua), 'route_map': route_map, 'sha256_route_map': _sha(route_map), 'so_route': len(RM)},
        'tom_tat': {
            'phat_hien_dong': len(dong), 'phat_hien_dong_co_ho': len(co_ho), 'khop_route': len(T), 'khong_khop_route': len(khong_khop),
            'theo_nguon_co_ho': dem([{'n': nguon(f)} for f in co_ho], 'n'),
            'D1_canh': len(D1), 'D1_phat_hien': len({x['dong'] for x in D1}),
            'D1_phat_hien_chua_co_L1': len({x['dong'] for x in D1 if not x['da_co_L1']}),
            'D2_cum': len(D2_cum), 'D2_canh': len(D2),
        },
        'D1': D1, 'D2_cum': D2_cum, 'D2': D2, 'khong_khop_route': khong_khop,
    }
    if ra_file:
        with open(ra_file, 'w', encoding='utf-8') as fo: json.dump(out, fo, ensure_ascii=False, indent=1)
    return out


if __name__ == '__main__':
    r = chay(*sys.argv[1:4])
    print(json.dumps(r['tom_tat'], ensure_ascii=False))
