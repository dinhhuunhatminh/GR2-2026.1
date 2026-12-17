# -*- coding: utf-8 -*-
"""(10/12/2026) Giao diện MCP App (phần mở rộng io.modelcontextprotocol/ui): hiện trang theo dõi / cây ưu tiên NGAY TRONG KHUNG CHAT.

Cách làm: một trang "cầu nối" (ui://...) chứa sẵn các khuôn HTML của server (trang gateway, cây ưu tiên). Khi host gửi kết quả tool
(ui/notifications/tool-result), cầu nối lấy structuredContent.giao_dien, thay toàn bộ head/body bằng khuôn tương ứng rồi chạy script
của khuôn với dữ liệu đó. Dữ liệu chỉ lấy từ trace/cây đã ghi trên đĩa, nên cùng trace → cùng hình, không phụ thuộc câu chữ của agent.
Tệp này giống hệt nhau ở hai server (chon-cong-cu-bao-mat và truy-vet-nhanh2-v4).
"""
import json, os, re

MIME = 'text/html;profile=mcp-app'
KHOA_UI = 'io.modelcontextprotocol/ui'


def meta_tool(uri, chi_app=False):
    m = {'ui': {'resourceUri': uri}, 'ui/resourceUri': uri}   # khóa phẳng: bản cũ của đặc tả, giữ cho host cũ
    if chi_app: m['ui']['visibility'] = ['app']
    return m


def chuyen_mau(html):
    """Khuôn trang tệp → khuôn trong khung chat: dữ liệu lấy từ window.__DL, bỏ tự tải lại 3 giây và location.hash."""
    n0 = html
    html = html.replace('/*__TRACE__*/null', 'window.__DL').replace('const D=__DATA__', 'const D=window.__DL')
    html = re.sub(r'setInterval\(\(\)=>\{if\(document\.visibilityState==="visible"\)location\.reload\(\);\},3000\);', '', html)
    html = html.replace('location.hash =', 'window.__hash =').replace(' · tự làm mới mỗi 3 giây', '')
    if html == n0: raise ValueError('khuôn không có chỗ nạp dữ liệu')
    return html


def gon(tr):
    """Trace gọn cho giao diện: lượt cuối đầy đủ, các lượt trước chỉ giữ sự kiện (đủ cho cây + lịch sử thao tác)."""
    if not tr: return None
    L = tr.get('luot') or []
    return {**{k: v for k, v in tr.items() if k != 'luot'},
            'luot': [{'luot': x.get('luot'), 'su_kien': x.get('su_kien', [])} for x in L[:-1]] + L[-1:]}


def client_co_ui(ctx):
    """Client (Claude Desktop…) có khai báo hỗ trợ MCP Apps không. Không đọc được → False."""
    try:
        cp = ctx.session.client_params.capabilities
        ex = dict((getattr(cp, 'model_extra', None) or {}).get('extensions') or {})
        ex.update(getattr(cp, 'experimental', None) or {})
        return KHOA_UI in ex
    except Exception:
        return False


def mo_ta_client(ctx):
    """Để ghi log: tên client và các khóa khả năng (biết host có khai báo MCP Apps hay không)."""
    try:
        cp = ctx.session.client_params
        c = cp.capabilities
        return {'client': getattr(cp.clientInfo, 'name', None), 'extensions': sorted(((getattr(c, 'model_extra', None) or {}).get('extensions') or {}).keys()),
                'experimental': sorted((c.experimental or {}).keys()),
                'elicitation': getattr(c, 'elicitation', None) is not None, 'sampling': getattr(c, 'sampling', None) is not None}   # 11.5 (S3)
    except Exception as e:
        return {'loi': type(e).__name__}


def ket_qua(du_lieu_tra, giao_dien):
    """CallToolResult: content giữ nguyên JSON cũ cho mô hình; structuredContent thêm khóa giao_dien cho khung chat."""
    from mcp.types import CallToolResult, TextContent
    sc = dict(du_lieu_tra); sc['giao_dien'] = giao_dien
    return CallToolResult(content=[TextContent(type='text', text=json.dumps(du_lieu_tra, ensure_ascii=False, indent=2))], structuredContent=sc)


CAU_NOI = r'''<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><title>__TEN__</title></head>
<body><div style="font:13px system-ui,sans-serif;color:#888;padding:14px">Đang chờ kết quả tool…</div>
<script>
(function(){
const MAU = __MAU__;
const TEN_APP = "__TEN__";
let so = 0; const cho = {}; let vao = {}; let gd = null; let dang = null; const kho = {};
const gui = m => window.parent.postMessage(m, '*');
const hoi = (method, params) => new Promise((ok, loi) => { const id = ++so; cho[id] = {ok, loi}; gui({jsonrpc: '2.0', id, method, params: params || {}}); setTimeout(() => { if (cho[id]) { delete cho[id]; loi(new Error('hết giờ: ' + method)); } }, 30000); });
const bao = (method, params) => gui({jsonrpc: '2.0', method, params: params || {}});
function cao(){ try { bao('ui/notifications/size-changed', {width: document.documentElement.scrollWidth, height: document.documentElement.scrollHeight}); } catch(e){} }
try { new ResizeObserver(cao).observe(document.documentElement); } catch(e){}
function thanh(){
  if (!gd || !gd.cay_thu_muc || !gd.du_lieu) return;
  const t = document.createElement('div');
  t.style.cssText = 'position:sticky;top:0;z-index:9;display:flex;gap:6px;padding:8px 12px;background:#f6f5f1;border-bottom:1px solid #ddd;font:13px system-ui,sans-serif';
  [['gateway','Tiến trình gateway'],['cay','Cây ưu tiên']].forEach(([k, nhan]) => {
    const b = document.createElement('button'); b.textContent = nhan;
    b.style.cssText = 'font:inherit;padding:4px 12px;border-radius:6px;cursor:pointer;border:1px solid ' + (dang === k ? '#1f1e1d;background:#1f1e1d;color:#fff' : '#ccc;background:#fff;color:#1f1e1d');
    b.onclick = () => mo(k); t.append(b); });
  document.body.prepend(t);
}
function ve(ten, dl){
  const d = new DOMParser().parseFromString(MAU[ten], 'text/html');
  const code = [...d.querySelectorAll('script')].map(s => s.textContent).join('\n;\n');
  d.querySelectorAll('script').forEach(s => s.remove());
  document.head.innerHTML = d.head.innerHTML; document.body.innerHTML = d.body.innerHTML;
  if (ten === 'cay') { const st = document.createElement('style'); st.textContent = '.top .btn{display:none}'; document.head.append(st); }
  dang = ten; window.__DL = dl;
  window.__LOI = null; window.addEventListener('error', ghi_loi);
  const sc = document.createElement('script');   // script nội tuyến (CSP mặc định cho 'unsafe-inline', không cho eval/new Function)
  sc.textContent = '(function(){\n' + code + '\n})();'; document.body.append(sc);
  window.removeEventListener('error', ghi_loi);
  if (window.__LOI) document.body.insertAdjacentHTML('afterbegin', '<pre style="color:#a32d2d;padding:8px;white-space:pre-wrap">Lỗi vẽ giao diện: ' + String(window.__LOI).replace(/</g,'&lt;') + '</pre>');
  thanh(); cao();
}
function ghi_loi(e){ window.__LOI = e.message || String(e); }
function bao_loi(s){ document.body.innerHTML = '<div style="font:13px system-ui,sans-serif;padding:14px;color:#6b6a66">' + s + '</div>'; cao(); }
async function mo(ten){
  if (ten === 'gateway') return ve('gateway', gd.du_lieu);
  if (gd.cay) return ve('cay', gd.cay);
  if (!kho.cay) {
    try {
      const r = await hoi('tools/call', {name: 'du_lieu_giao_dien', arguments: {thu_muc_lam_viec: gd.cay_thu_muc}});
      let sc = r && r.structuredContent;
      if (!sc && r && r.content && r.content[0]) { try { sc = JSON.parse(r.content[0].text); } catch(e){} }
      if (!sc || !sc.cay) throw new Error((sc && sc.loi) || 'không có dữ liệu cây');
      kho.cay = sc.cay;
    } catch(e) { return bao_loi('Không tải được cây ưu tiên trong khung chat (' + String(e.message || e) + '). Mở tệp: ' + gd.cay_thu_muc + '/cay_uu_tien.html'); }
  }
  ve('cay', kho.cay);
}
function nhan(kq){
  let sc = kq && kq.structuredContent;
  if (!sc && kq && kq.content && kq.content[0]) { try { sc = JSON.parse(kq.content[0].text); } catch(e){} }
  if (!sc || !sc.giao_dien) return bao_loi((sc && sc.loi) ? ('Tool báo lỗi: ' + JSON.stringify(sc.loi)) : 'Kết quả tool không có dữ liệu giao diện.');
  gd = sc.giao_dien; mo(gd.mac_dinh || 'gateway');
}
window.addEventListener('message', ev => {
  const m = ev.data; if (!m || m.jsonrpc !== '2.0') return;
  if (m.id != null && !m.method) { const c = cho[m.id]; if (c) { delete cho[m.id]; m.error ? c.loi(new Error(m.error.message || 'lỗi')) : c.ok(m.result); } return; }
  if (m.method === 'ui/notifications/tool-input') vao = (m.params || {}).arguments || {};
  else if (m.method === 'ui/notifications/tool-result') nhan(m.params || {});
  else if (m.method === 'ui/notifications/tool-cancelled') bao_loi('Lời gọi tool đã bị hủy.');
  if (m.id != null && m.method) gui({jsonrpc: '2.0', id: m.id, result: {}});   // ui/resource-teardown, ping…: trả lời rỗng
});
hoi('ui/initialize', {protocolVersion: '2026-01-26', appInfo: {name: TEN_APP, version: '1.0.0'}, appCapabilities: {availableDisplayModes: ['inline']}})
  .catch(() => null).then(() => bao('ui/notifications/initialized'));
})();
</script></body></html>'''


def trang(ten, cac_mau):
    """Trang cầu nối chứa sẵn các khuôn (đã chuyển bằng chuyen_mau)."""
    s = json.dumps(cac_mau, ensure_ascii=False).replace('</', '<\\/')
    return CAU_NOI.replace('__MAU__', s).replace('__TEN__', ten)
