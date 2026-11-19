"""FastAPI operations console.

Serves a single-page console that can
  * switch the authoritative endpoint's behaviour for the fixed domain
    (A record / NXDOMAIN / delayed A / timeout),
  * fire one real DNS query (or a burst of concurrent queries) at the
    resolver and show the actual reply together with where it came from
    (upstream / cache-fresh / cache-stale / none),
  * open the full correlation chain of any query by its id: what the resolver
    decided (cache vs upstream), the RCODE it emitted, what the authoritative
    endpoint actually received and answered, and any late events,
  * show the resolver cache state (with live countdowns) and the query logs
    of both the resolver and the authoritative endpoint.

Correlation ids are assigned by the resolver to every real UDP query, are
carried to the authoritative endpoint in the query and echoed in the reply.
The console only displays them; it never invents a chain.  When one side has
no record, the chain is marked "evidence incomplete" -- never "did not happen".
"""
from __future__ import annotations

import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor

import uvicorn
from dnslib import QTYPE, RCODE, DNSRecord
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from . import common

app = FastAPI(title="DNS duty console")

PAGE = """<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<title>DNS 值班控制台</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; background:#f6f7f9; color:#222; }
  h1 { font-size: 1.3rem; }
  section { background:#fff; border:1px solid #ddd; border-radius:8px;
            padding:1rem 1.2rem; margin-bottom:1rem; }
  h2 { font-size:1rem; margin-top:0; }
  label { margin-right:1rem; cursor:pointer; }
  input[type=text] { width:9rem; }
  input[type=number] { width:5rem; }
  button { padding:.35rem 1rem; cursor:pointer; }
  table { border-collapse:collapse; width:100%; font-size:.82rem; }
  th, td { border:1px solid #e2e2e2; padding:.25rem .5rem; text-align:left;
           vertical-align:top; }
  th { background:#f0f1f4; }
  tr.clickable { cursor:pointer; } tr.clickable:hover { background:#eef4ff; }
  pre { background:#0d1420; color:#cfe3ff; padding:.7rem; border-radius:6px;
        overflow:auto; font-size:.78rem; }
  code { font-size:.82rem; }
  .pill { display:inline-block; padding:.1rem .55rem; border-radius:1rem;
          background:#e8ecf3; font-size:.8rem; margin-right:.4rem; }
  .ok { color:#0a7a2f; } .bad { color:#b00020; } .warn { color:#9a5b00; }
  .muted { color:#777; }
  .warnbox { background:#fff4e0; border:1px solid #e0b060; border-radius:6px;
             padding:.5rem .7rem; margin:.5rem 0; }
  .chain { border:1px solid #d5dbe5; border-radius:6px; padding:.7rem;
           margin-top:.7rem; }
  #qresult b { font-size:1.05rem; }
</style>
</head>
<body>
<h1>DNS 值班控制台 — <code id="dom">…</code></h1>
<p class="muted" id="params"></p>

<section>
  <h2>1. 权威端行为切换</h2>
  <label><input type="radio" name="mode" value="a"> A 记录</label>
  <label><input type="radio" name="mode" value="nxdomain"> NXDOMAIN</label>
  <label><input type="radio" name="mode" value="delay"> 延迟应答</label>
  <label><input type="radio" name="mode" value="timeout"> 超时（不应答）</label>
  <p>
    A 记录 IP：<input type="text" id="ip" value="192.0.2.10">
    &nbsp; 延迟秒数：<input type="number" id="delay" value="3" min="0" step="0.5">
    &nbsp; <button onclick="applyMode()">应用</button>
    <span id="modemsg"></span>
  </p>
  <p class="muted">当前权威端模式：<b id="curmode">…</b>（每 2 秒自动刷新）</p>
</section>

<section>
  <h2>2. 发起查询（经解析器，每次分配独立编号）</h2>
  <button onclick="doQuery()">查询 A 记录</button>
  &nbsp; 并发数：<input type="number" id="burst" value="4" min="2" max="20">
  <button onclick="doBurst()">并发查询</button>
  <span id="qmsg"></span>
  <div id="qresult"></div>
  <pre id="qraw" style="display:none"></pre>
</section>

<section>
  <h2>3. 解析器缓存状态</h2>
  <div id="cache">…</div>
</section>

<section>
  <h2>4. 查询链路（按编号，最近 15 条）</h2>
  <p class="muted">点击一行查看该编号在解析器与权威端的完整证据。编号由解析器分配，
  与 DNS 事务 ID 无关；同名并发即使复用事务 ID 也各自独立。</p>
  <table id="chains"><thead><tr>
    <th>时间</th><th>编号</th><th>解析器 RCODE</th><th>来源</th>
    <th>决策</th><th>回源状态</th><th>权威端证据</th><th>完整性</th>
  </tr></thead><tbody></tbody></table>
  <div id="chainbox"><p class="muted">尚未选择查询。</p></div>
</section>

<section>
  <h2>5. 解析器查询日志（最近 15 条）</h2>
  <table id="rlog"><thead><tr>
    <th>时间</th><th>编号</th><th>名称</th><th>类型</th><th>状态</th><th>来源</th>
    <th>RCODE</th><th>决策</th><th>答复</th><th>说明</th>
  </tr></thead><tbody></tbody></table>
</section>

<section>
  <h2>6. 权威端接收日志（最近 15 条）</h2>
  <table id="alog"><thead><tr>
    <th>时间</th><th>编号</th><th>DNS ID</th><th>名称</th><th>类型</th>
    <th>模式</th><th>状态</th><th>动作</th><th>实际应答</th><th>延迟</th><th>迟到</th><th>说明</th>
  </tr></thead><tbody></tbody></table>
</section>

<script>
let serverOffset = 0;  // server_now - client_now
let selectedQid = null;

function esc(x) {
  return String(x ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}
function fmtTs(ts) {
  return new Date((ts) * 1000).toLocaleTimeString();
}
function countdown(ts) {
  const left = ts - (Date.now() / 1000 + serverOffset);
  if (left <= 0) return '<span class="bad">已过期</span>';
  return '<span class="ok">剩 ' + left.toFixed(1) + 's</span>';
}
function statusLabel(s) {
  return {done:'完成', received:'未完成', missing:'缺失'}[s] || s;
}
function completeLabel(c) {
  if (c === null || c === undefined) return '<span class="muted">—</span>';
  return c ? '<span class="ok">完整</span>'
           : '<span class="bad">证据不完整</span>';
}

async function refresh() {
  try {
    const s = await (await fetch('/api/state')).json();
    serverOffset = s.now - Date.now() / 1000;
    document.getElementById('dom').textContent = s.domain;
    document.getElementById('params').textContent =
      `成功答复 TTL=${s.params.fresh_ttl}s · 过期后旧 A 最多沿用 ${s.params.stale_window}s` +
      ` · 上游超时 ${s.params.upstream_timeout}s · 迟到观察 ${s.params.late_watch}s`;
    const c = s.control;
    if (c) {
      document.getElementById('curmode').textContent =
        `${c.mode}（A=${c.ip}，延迟=${c.delay_seconds}s，更新于 ${fmtTs(c.updated_at)}）`;
      document.querySelector(`input[name=mode][value=${c.mode}]`).checked = true;
      if (document.activeElement.id !== 'ip') document.getElementById('ip').value = c.ip;
      if (document.activeElement.id !== 'delay')
        document.getElementById('delay').value = c.delay_seconds;
    }
    const k = s.cache;
    document.getElementById('cache').innerHTML = k ?
      `<span class="pill">rcode=${k.rcode}</span>` +
      (k.a_record ? `<span class="pill">A=${k.a_record}</span>` : '<span class="pill">无 A 记录</span>') +
      `<span class="pill">fresh: ${countdown(k.fresh_until)}</span>` +
      (k.stale_until ? `<span class="pill">stale: ${countdown(k.stale_until)}</span>`
                     : '<span class="pill">无 stale 备用</span>') +
      (k.nx_confirmed_at ? `<span class="pill">NXDOMAIN 确认于 ${fmtTs(k.nx_confirmed_at)}</span>` : '')
      : '<span class="muted">（缓存为空）</span>';
    const tb = document.querySelector('#chains tbody');
    tb.innerHTML = s.resolver_log.map(r => {
      const ev = r.evidence || {};
      return `<tr class="clickable" onclick="showChain('${esc(r.qid)}')">` +
        [fmtTs(r.ts), `<code>${esc(r.qid)}</code>`, r.rcode, r.source, r.decision,
         r.upstream_state, ev.auth, completeLabel(ev.complete)]
          .map(x => `<td>${x ?? ''}</td>`).join('') + '</tr>';
    }).join('') || '<tr><td colspan="8" class="muted">（暂无查询）</td></tr>';
    fillLog('rlog', s.resolver_log, r =>
      [fmtTs(r.ts), `<code>${esc(r.qid)}</code>`, r.qname, r.qtype,
       statusLabel(r.status), r.source, r.rcode, r.decision, r.answers, r.detail]);
    fillLog('alog', s.auth_log, r =>
      [fmtTs(r.ts), `<code>${esc(r.qid)}</code>`, r.dns_id, r.qname, r.qtype,
       r.mode, statusLabel(r.status), r.action, r.answers,
       r.delay_s == null ? '' : r.delay_s.toFixed(2) + 's',
       r.late ? '<span class="warn">迟到</span>' : '',
       r.detail]);
  } catch (e) { console.log(e); }
}

function fillLog(id, rows, cols) {
  const tb = document.querySelector('#' + id + ' tbody');
  tb.innerHTML = rows.map(r =>
    '<tr>' + cols(r).map(x => `<td>${x ?? ''}</td>`).join('') + '</tr>').join('');
}

async function applyMode() {
  const mode = document.querySelector('input[name=mode]:checked').value;
  const body = { mode, ip: document.getElementById('ip').value,
                 delay_seconds: parseFloat(document.getElementById('delay').value) };
  const r = await (await fetch('/api/mode', { method: 'POST',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body) })).json();
  document.getElementById('modemsg').textContent = r.ok ? ' ✔ 已切换' : ' ✘ ' + r.error;
  refresh();
}

function renderQueryResult(r) {
  if (!r.ok) {
    return '<b class="bad">查询失败：' + esc(r.error) + '</b>' +
      (r.attempt ? ` <span class="muted">${esc(r.attempt)}</span>` : '');
  }
  const ans = r.answers.length
    ? r.answers.map(a => `${a.type} ${esc(a.data)} <span class="muted">TTL=${a.ttl}s</span>`).join('，')
    : '（无应答记录）';
  return `<p><b>${esc(r.rcode)}</b> &nbsp; ${ans} &nbsp; ` +
    `<span class="pill">编号：${esc(r.qid)}</span> ` +
    `<span class="pill">来源：${esc(r.source)}</span> ` +
    `<span class="pill">决策：${esc(r.decision)}</span> ` +
    `<span class="muted">${r.elapsed_ms}ms · ${esc(r.meta.join(' '))}</span> ` +
    `<button onclick="showChain('${esc(r.qid)}')">查看链路</button></p>`;
}

async function doQuery() {
  document.getElementById('qmsg').textContent = ' 查询中…';
  const r = await (await fetch('/api/query', {method: 'POST'})).json();
  document.getElementById('qmsg').textContent = '';
  document.getElementById('qresult').innerHTML = renderQueryResult(r);
  const raw = document.getElementById('qraw');
  raw.style.display = r.ok && r.raw ? 'block' : 'none';
  raw.textContent = r.ok ? r.raw : '';
  if (r.ok) showChain(r.qid);
  refresh();
}

async function doBurst() {
  const n = Math.max(2, Math.min(20,
    parseInt(document.getElementById('burst').value || '4', 10)));
  document.getElementById('qmsg').textContent = ` 并发 ${n} 个查询中…`;
  const r = await (await fetch('/api/query/burst', { method: 'POST',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify({count: n}) })).json();
  document.getElementById('qmsg').textContent = '';
  const rows = r.results || [];
  const qids = rows.filter(x => x.ok).map(x => x.qid);
  document.getElementById('qresult').innerHTML =
    `<p class="muted">共 ${rows.length} 次真实 UDP 查询，编号互不相同：` +
    `${new Set(qids).size}/${qids.length} 唯一</p>` +
    rows.map(x => `<div class="chain">${renderQueryResult(x)}</div>`).join('');
  document.getElementById('qraw').style.display = 'none';
  if (qids.length) showChain(qids[0]);
  refresh();
}

async function showChain(qid) {
  selectedQid = qid;
  const box = document.getElementById('chainbox');
  box.innerHTML = '<p class="muted">加载中…</p>';
  try {
    const c = await (await fetch('/api/chain/' + encodeURIComponent(qid))).json();
    if (!c.ok) { box.innerHTML = `<p class="bad">${esc(c.error)}</p>`; return; }
    box.innerHTML = renderChain(c);
  } catch (e) {
    box.innerHTML = `<p class="bad">${esc(e)}</p>`;
  }
}

function renderChain(c) {
  const ev = c.evidence;
  let h = `<h3>编号 <code>${esc(c.qid)}</code> ${completeLabel(ev.complete)}</h3>`;
  if (ev.notes.length)
    h += `<div class="warnbox"><b>证据说明</b><ul>` +
      ev.notes.map(n => `<li>${esc(n)}</li>`).join('') + `</ul></div>`;

  h += `<h4>解析器侧 <span class="muted">(${esc(ev.resolver)})</span></h4>`;
  if (c.resolver.length) {
    for (const r of c.resolver) {
      h += `<p><span class="pill">状态：${statusLabel(r.status)}</span>` +
        `<span class="pill">RCODE：${esc(r.rcode)}</span>` +
        `<span class="pill">来源：${esc(r.source)}</span>` +
        `<span class="pill">决策：${esc(r.decision)}</span>` +
        `<span class="pill">回源：${r.upstream ? '是' : '否'}（${esc(r.upstream_state)}）</span>` +
        `<span class="pill">客户端：${esc(r.client)}</span></p>` +
        `<p class="muted">收到于 ${fmtTs(r.ts)} · 应答：${esc(r.answers)} · ${esc(r.detail)}</p>`;
    }
  } else {
    h += `<p class="bad">解析器侧无记录：无法判断该查询是否到达解析器，不等于未发生。</p>`;
  }

  h += `<h4>权威端侧 <span class="muted">(${esc(ev.auth)})</span></h4>`;
  if (c.auth.length) {
    for (const a of c.auth) {
      h += `<p><span class="pill">状态：${statusLabel(a.status)}</span>` +
        `<span class="pill">模式：${esc(a.mode)}</span>` +
        `<span class="pill">动作：${esc(a.action)}</span>` +
        `<span class="pill">DNS ID：${esc(a.dns_id)}</span>` +
        (a.late ? '<span class="pill warn">迟到应答</span>' : '') + `</p>` +
        `<p class="muted">收到于 ${fmtTs(a.ts)} · 来自 ${esc(a.client)} · ` +
        `实际应答：${esc(a.answers || '无')}` +
        (a.rcode ? `（${esc(a.rcode)}）` : '') +
        (a.delay_s != null ? ` · 延迟 ${a.delay_s.toFixed(2)}s` : '') +
        ` · ${esc(a.detail || '')}</p>`;
    }
  } else if (ev.auth === 'not-expected') {
    h += `<p class="muted">该查询由缓存直接答复，未回源，权威端不应有记录。</p>`;
  } else {
    h += `<p class="bad">权威端侧无记录：解析器已尝试回源，但缺少权威端证据，` +
         `不能据此认定权威端未收到。</p>`;
  }

  h += `<h4>迟到/旁路事件</h4>`;
  if (c.events.length) {
    h += `<ul>` + c.events.map(e =>
      `<li><span class="pill">${esc(e.side)}</span>` +
      `<span class="pill">${esc(e.kind)}</span> ${fmtTs(e.ts)} — ${esc(e.detail)}</li>`
    ).join('') + `</ul>`;
  } else {
    h += `<p class="muted">无（或尚未观察到）。原答复结论保持不变。</p>`;
  }
  return h;
}

setInterval(refresh, 2000);
refresh();
</script>
</body>
</html>
"""


class ModeIn(BaseModel):
    mode: str
    ip: str | None = None
    delay_seconds: float | None = None


class BurstIn(BaseModel):
    count: int = 4


# --------------------------------------------------------------------------
# chain evidence
# --------------------------------------------------------------------------
def _evidence(chain: dict) -> dict:
    """Classify what the two sides actually recorded.

    "missing" always means "no evidence", never "the event did not happen".
    A cache-only answer legitimately has no authoritative record and is still
    complete.
    """
    resolver_rows = chain["resolver"]
    auth_rows = chain["auth"]
    notes: list[str] = []

    if not resolver_rows:
        resolver = "missing"
        notes.append("解析器侧无记录：无法确认该查询是否到达解析器，"
                     "不能当作未发生。")
    elif any(r.get("status") != "done" for r in resolver_rows):
        resolver = "incomplete"
        notes.append("解析器侧记录未完成（received 阶段中断）："
                     "缺少最终 RCODE / 来源结论。")
    else:
        resolver = "present"
    if len(resolver_rows) > 1:
        notes.append(f"同一编号出现 {len(resolver_rows)} 条解析器记录，需人工核对。")

    upstream_attempted = any(r.get("upstream") for r in resolver_rows)
    auth_expected = upstream_attempted
    if not auth_rows:
        if resolver not in ("present", "incomplete"):
            # We cannot even tell whether an upstream attempt happened, so we
            # must not claim the authoritative endpoint had nothing to do.
            auth = "missing"
            notes.append("两侧均无该编号的记录：无法判断是否回源、权威端是否"
                         "收到；只能标记证据缺失，不能当作未发生。")
        elif auth_expected:
            auth = "missing"
            notes.append("权威端侧无记录：解析器已发出回源请求，但缺少权威端"
                         "接收/应答证据，不能据此认定权威端未收到。")
        else:
            auth = "not-expected"
    elif any(a.get("status") != "done" for a in auth_rows):
        auth = "incomplete"
        notes.append("权威端侧记录未完成（received 阶段中断）："
                     "缺少实际应答或丢弃结论。")
    else:
        auth = "present"
    if len(auth_rows) > 1:
        notes.append(f"同一编号出现 {len(auth_rows)} 条权威端记录，需人工核对。")

    complete = (resolver == "present" and
                auth in ("present", "not-expected"))
    if not complete and not notes:
        notes.append("证据不完整：请结合两侧日志核对。")
    return {
        "resolver": resolver,
        "auth": auth,
        "upstream_attempted": bool(upstream_attempted),
        "complete": complete,
        "notes": notes,
    }


def _chain(qid: str) -> dict:
    chain = common.get_chain(qid)
    chain["evidence"] = _evidence(chain)
    return chain


def _chain_settled(qid: str | None, settle: float = 0.6) -> dict | None:
    """Fetch a chain, briefly waiting for the authoritative side's log row.

    The resolver can emit its reply a few hundred microseconds before the
    authoritative endpoint finishes its own log write.  We wait only to avoid
    showing a spurious "missing" badge; we never fabricate a row.  If the
    evidence is genuinely absent after `settle` seconds it stays missing.
    """
    if not qid:
        return None
    deadline = time.monotonic() + settle
    chain = _chain(qid)
    while time.monotonic() < deadline:
        ev = chain["evidence"]
        # Wait only for the authoritative side to finish writing its row,
        # which can land just after the resolver's reply.  A genuinely absent
        # row is never fabricated; it stays "missing" after `settle` seconds.
        still_writing = (
            ev["resolver"] in ("missing", "incomplete")
            or (ev["upstream_attempted"] and ev["auth"] in ("missing", "incomplete"))
        )
        if not still_writing:
            break
        time.sleep(0.02)
        chain = _chain(qid)
    return chain


def _evidence_summary(chain: dict) -> dict:
    ev = _evidence(chain)
    labels = {"present": "有记录", "incomplete": "记录未完成",
              "missing": "缺失", "not-expected": "缓存直答"}
    return {"auth": labels.get(ev["auth"], ev["auth"]),
            "complete": ev["complete"], "notes": ev["notes"]}


# --------------------------------------------------------------------------
# query execution (real UDP through the resolver)
# --------------------------------------------------------------------------
def _perform_query() -> dict:
    query = DNSRecord.question(common.FQDN, "A")
    t0 = time.time()
    try:
        data = query.send(common.RESOLVER_HOST, common.RESOLVER_PORT,
                          timeout=common.UPSTREAM_TIMEOUT + 8)
        rep = DNSRecord.parse(data)
    except Exception as exc:  # noqa: BLE001 - report any transport failure
        return {"ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "attempt": "解析器未返回答复，无法取得编号；"
                           "两侧日志缺失不等于查询未发生"}
    answers = [
        {"name": str(rr.rname), "type": QTYPE[rr.rtype], "data": str(rr.rdata),
         "ttl": rr.ttl}
        for rr in rep.rr
    ]
    txts = [str(rr.rdata).strip('"') for rr in rep.ar if rr.rtype == QTYPE.TXT]
    source = next(
        (t.split("=", 1)[1].split()[0] for t in txts if t.startswith("source=")),
        "unknown",
    )
    # The resolver assigns its own id to every real UDP query and echoes it.
    # It is the authority for correlation; we never invent a chain for a
    # reply that did not carry one.
    got_qid = common.extract_qid(rep)
    chain = _chain_settled(got_qid)
    if chain:
        decision = chain["resolver"][0]["decision"] if chain["resolver"] else None
        evidence = chain["evidence"]
    else:
        decision = evidence = None
    return {
        "ok": True,
        "qid": got_qid,
        "rcode": RCODE[rep.header.rcode],
        "answers": answers,
        "source": source,
        "decision": decision,
        "evidence": evidence,
        "meta": txts,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "raw": str(rep),
    }


# --------------------------------------------------------------------------
# routes
# --------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return PAGE


@app.get("/api/state")
def state() -> dict:
    resolver_log = common.recent("query_log")
    chain_map = common.chains_for([r.get("qid") for r in resolver_log])
    for row in resolver_log:
        if row.get("qid"):
            row["evidence"] = _evidence_summary(chain_map[row["qid"]])
    return {
        "now": time.time(),
        "domain": common.FQDN,
        "params": {
            "fresh_ttl": common.FRESH_TTL,
            "stale_window": common.STALE_WINDOW,
            "upstream_timeout": common.UPSTREAM_TIMEOUT,
            "late_watch": common.LATE_WATCH,
        },
        "control": common.get_control(),
        "cache": common.get_cache(),
        "resolver_log": resolver_log,
        "auth_log": common.recent("auth_log"),
    }


@app.get("/api/chain/{qid}")
def chain(qid: str) -> dict:
    if not qid or len(qid) > 128:
        return JSONResponse({"ok": False, "error": "bad qid"}, 400)
    body = _chain(qid)
    body["ok"] = True
    return body


@app.post("/api/mode")
def set_mode(m: ModeIn):
    if m.mode not in ("a", "nxdomain", "delay", "timeout"):
        return JSONResponse({"ok": False, "error": f"unknown mode {m.mode!r}"}, 400)
    cur = common.get_control() or {"ip": common.DEFAULT_IP,
                                   "delay_seconds": common.DEFAULT_DELAY}
    ip = m.ip if m.ip is not None else cur["ip"]
    delay = m.delay_seconds if m.delay_seconds is not None else cur["delay_seconds"]
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return JSONResponse({"ok": False, "error": f"bad IPv4 address {ip!r}"}, 400)
    if not (0 <= float(delay) <= 60):
        return JSONResponse({"ok": False, "error": "delay must be 0..60s"}, 400)
    common.set_control(m.mode, ip, float(delay))
    return {"ok": True, "control": common.get_control()}


@app.post("/api/query")
def do_query() -> dict:
    """Fire one real A query at the resolver and report the actual reply."""
    return _perform_query()


@app.post("/api/query/burst")
def do_burst(b: BurstIn) -> dict:
    """Fire several same-name queries concurrently.

    Each real UDP query gets its own resolver-assigned id; the reply for each
    carries its own id, so concurrent chains stay separate even if the DNS
    transaction IDs collide.
    """
    count = max(1, min(20, int(b.count)))
    with ThreadPoolExecutor(max_workers=count) as pool:
        results = list(pool.map(lambda _: _perform_query(), range(count)))
    return {"ok": True, "results": results}


def main() -> None:
    common.init_db()
    uvicorn.run(app, host="0.0.0.0", port=common.WEB_PORT, log_level="warning")


if __name__ == "__main__":
    main()
