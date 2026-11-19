#!/usr/bin/env python3
"""End-to-end self-test for the serve-stale DNS duty system.

Spawns auth + resolver + web on loopback with the production timing
parameters (fresh TTL 5s, stale window 20s, upstream timeout 2s) and drives
the key interleavings:

  A. basic fetch / fresh-cache hit / TTL countdown / refresh after expiry
  B. upstream timeout after expiry -> stale A (<=20s) -> SERVFAIL beyond
  C. confirmed NXDOMAIN purges the old A; NXDOMAIN is never served stale
  D. a late (delayed) old answer cannot resurrect anything
  E. resolver restart does not extend the old A's validity
  F. web console smoke test (page, mode switch, query, state)

Exits non-zero if any check fails.  Runtime: ~95s.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dnslib import QTYPE, DNSRecord  # noqa: E402

DOMAIN = "service.example"
AUTH_PORT, RES_PORT, WEB_PORT = 15354, 15353, 18000
TMP = tempfile.mkdtemp(prefix="dns-selftest-")
DB = os.path.join(TMP, "app.db")

env = dict(os.environ)
env.update(
    DB_PATH=DB,
    FIXED_DOMAIN=DOMAIN,
    AUTH_HOST="127.0.0.1",
    AUTH_PORT=str(AUTH_PORT),
    RESOLVER_HOST="127.0.0.1",
    RESOLVER_PORT=str(RES_PORT),
    WEB_PORT=str(WEB_PORT),
    FRESH_TTL="5",
    STALE_WINDOW="20",
    UPSTREAM_TIMEOUT="2",
    DEFAULT_IP="192.0.2.10",
    DEFAULT_DELAY="3",
    # Force every upstream query to reuse one DNS transaction ID: correlation
    # must still work purely through the resolver-assigned qid.
    UPSTREAM_FIXED_ID="0x1234",
    LATE_WATCH="8",
    PYTHONPATH=ROOT,
    PYTHONUNBUFFERED="1",
)

procs: dict[str, subprocess.Popen] = {}
FAILS: list[str] = []


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def start(name: str, module: str) -> None:
    log = open(os.path.join(TMP, f"{name}.log"), "ab")
    procs[name] = subprocess.Popen(
        [sys.executable, "-m", module],
        cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
    )


def stop(name: str) -> None:
    p = procs.get(name)
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()


def set_mode(mode: str, ip: str = "192.0.2.10", delay: float = 3.0) -> None:
    conn = sqlite3.connect(DB, timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute(
        "INSERT INTO control(id, mode, ip, delay_seconds, updated_at)"
        " VALUES (1, ?, ?, ?, ?)"
        " ON CONFLICT(id) DO UPDATE SET mode=excluded.mode, ip=excluded.ip,"
        " delay_seconds=excluded.delay_seconds, updated_at=excluded.updated_at",
        (mode, ip, delay, time.time()),
    )
    conn.commit()
    conn.close()


def get_cache() -> dict | None:
    conn = sqlite3.connect(DB, timeout=15)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM cache WHERE id = 1").fetchone()
    conn.close()
    return dict(row) if row else None


def auth_actions() -> list[tuple]:
    conn = sqlite3.connect(DB, timeout=15)
    rows = conn.execute(
        "SELECT mode, action, detail FROM auth_log ORDER BY id"
    ).fetchall()
    conn.close()
    return rows


def clear_cache() -> None:
    conn = sqlite3.connect(DB, timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("DELETE FROM cache WHERE id = 1")
    conn.commit()
    conn.close()


def dns_query() -> tuple[int, list[tuple], str | None]:
    """Returns (rcode, [(type, data, ttl)], source)."""
    rc, ans, src, _qid = dns_query_ex()
    return rc, ans, src


def dns_query_ex() -> tuple[int, list[tuple], str | None, str | None]:
    """Same as dns_query, plus the resolver-assigned correlation id."""
    q = DNSRecord.question(DOMAIN, "A")
    data = q.send("127.0.0.1", RES_PORT, timeout=8)
    rep = DNSRecord.parse(data)
    answers = [(QTYPE[rr.rtype], str(rr.rdata), rr.ttl) for rr in rep.rr]
    src = None
    qid = None
    for rr in rep.ar:
        if rr.rtype == QTYPE.TXT:
            txt = str(rr.rdata).strip('"')
            if txt.startswith("source="):
                src = txt.split("=", 1)[1].split()[0]
            elif txt.startswith("qid="):
                qid = txt.split("=", 1)[1].split()[0]
    return rep.header.rcode, answers, src, qid


def chain(qid: str) -> dict:
    with urllib.request.urlopen(
            f"http://127.0.0.1:{WEB_PORT}/api/chain/{qid}", timeout=5) as r:
        return json.load(r)


def check(name: str, cond: bool, info: str = "") -> None:
    print(f"  [{'PASS' if cond else 'FAIL'}] {name} {info}", flush=True)
    if not cond:
        FAILS.append(name)


def sleep_until(ts: float) -> None:
    time.sleep(max(0.0, ts - time.time()))


def wait_resolver_ready(timeout: float = 25) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            dns_query()
            return True
        except Exception:
            time.sleep(0.3)
    return False


def wait_web_ready(timeout: float = 25) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{WEB_PORT}/api/state", timeout=2
            ) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.3)
    return False


# --------------------------------------------------------------------------
# scenario
# --------------------------------------------------------------------------
def main() -> int:
    print(f"[selftest] workdir={TMP}", flush=True)
    start("auth", "app.auth_server")
    start("resolver", "app.resolver")
    start("web", "app.web")
    try:
        if not (wait_resolver_ready() and wait_web_ready()):
            print("  [FAIL] services did not come up")
            return 1

        # -- A. basic fetch / fresh cache / refresh --------------------------
        print("A. 基本应答与新鲜缓存", flush=True)
        clear_cache()  # the readiness probe already populated the cache
        set_mode("a", "192.0.2.10")
        rc, ans, src = dns_query()
        check("A1 上游取回 A", rc == 0 and ans == [("A", "192.0.2.10", 5)]
              and src == "upstream", f"rcode={rc} ans={ans} src={src}")
        rc, ans, src = dns_query()
        check("A2 命中新鲜缓存", rc == 0 and src == "cache-fresh"
              and ans and ans[0][1] == "192.0.2.10" and 1 <= ans[0][2] <= 5,
              f"ans={ans} src={src}")
        set_mode("a", "192.0.2.20")  # change the A record on the auth side
        rc, ans, src = dns_query()
        check("A3 缓存期内仍给旧 IP", rc == 0 and src == "cache-fresh"
              and ans and ans[0][1] == "192.0.2.10", f"ans={ans} src={src}")
        time.sleep(5.5)
        rc, ans, src = dns_query()
        check("A4 过期后重新取回新 IP", rc == 0 and src == "upstream"
              and ans == [("A", "192.0.2.20", 5)], f"ans={ans} src={src}")
        cache = get_cache()
        fresh_until, stale_until = cache["fresh_until"], cache["stale_until"]

        # -- B. stale on timeout, SERVFAIL beyond the window -----------------
        print("B. 过期+上游超时 -> 旧 A 沿用 <=20s -> SERVFAIL", flush=True)
        set_mode("timeout")
        sleep_until(fresh_until + 0.5)
        t0 = time.time()
        rc, ans, src = dns_query()
        check("B1 上游超时后给旧 A(stale)",
              rc == 0 and src == "cache-stale" and ans
              and ans[0][1] == "192.0.2.20"
              and stale_until - time.time() - 1 <= ans[0][2] <= 20,
              f"ans={ans} src={src} 耗时={time.time()-t0:.1f}s")
        sleep_until(stale_until - 4)
        rc, ans, src = dns_query()
        check("B2 窗口末尾仍是 stale", rc == 0 and src == "cache-stale",
              f"ans={ans} src={src}")
        sleep_until(stale_until + 1)
        rc, ans, src = dns_query()
        check("B3 超过 20s 返回 SERVFAIL", rc == 2 and not ans and src == "none",
              f"rcode={rc} ans={ans} src={src}")

        # -- C. NXDOMAIN purges old A; NXDOMAIN never served stale -----------
        print("C. 确认 NXDOMAIN 清除旧 A；NXDOMAIN 不作过期备用", flush=True)
        set_mode("a", "192.0.2.30")
        rc, ans, src = dns_query()
        assert rc == 0 and src == "upstream", f"setup failed: {rc} {src}"
        set_mode("nxdomain")
        time.sleep(5.5)  # let the fresh A expire
        rc, ans, src = dns_query()
        check("C1 上游确认 NXDOMAIN", rc == 3 and not ans and src == "upstream",
              f"rcode={rc} ans={ans} src={src}")
        cache = get_cache()
        check("C2 旧 A 已被持久清除",
              cache["rcode"] == "NXDOMAIN" and cache["a_record"] is None
              and cache["stale_until"] is None,
              f"cache={cache}")
        set_mode("timeout")
        time.sleep(5.5)  # let the fresh NXDOMAIN expire
        rc, ans, src = dns_query()
        check("C3 NXDOMAIN 不作 stale 备用 -> SERVFAIL",
              rc == 2 and not ans and src == "none",
              f"rcode={rc} ans={ans} src={src}")

        # -- D. late old answer cannot resurrect -----------------------------
        print("D. 超时后迟到的旧答复不能复活记录", flush=True)
        set_mode("a", "192.0.2.40")
        rc, ans, src = dns_query()
        assert rc == 0 and src == "upstream", f"setup failed: {rc} {src}"
        set_mode("delay", "192.0.2.40", 3.0)  # 3s delay > 2s upstream timeout
        time.sleep(5.5)  # fresh A expires
        t0 = time.time()
        rc, ans, src = dns_query()  # upstream times out at 2s; delayed A lands ~1s later
        check("D1 延迟模式下先按超时处理 -> stale",
              rc == 0 and src == "cache-stale" and 1.8 <= time.time() - t0 <= 4,
              f"ans={ans} src={src} 耗时={time.time()-t0:.1f}s")
        time.sleep(1.5)  # the delayed A has now arrived at a closed socket
        set_mode("nxdomain")
        rc, ans, src = dns_query()
        check("D2 随后确认 NXDOMAIN", rc == 3 and src == "upstream",
              f"rcode={rc} src={src}")
        set_mode("timeout")
        time.sleep(5.5)  # past NXDOMAIN freshness; delayed A long arrived
        rc, ans, src = dns_query()
        check("D3 迟到旧 A 未复活任何记录 -> SERVFAIL",
              rc == 2 and not ans, f"rcode={rc} ans={ans} src={src}")
        cache = get_cache()
        check("D4 缓存中仍无 A 记录", cache["a_record"] is None,
              f"cache={cache}")
        delayed = [r for r in auth_actions() if r[0] == "delay" and r[1] == "answered"]
        check("D5 权威端确实发出过延迟应答（被解析器丢弃）", len(delayed) >= 1,
              f"delay 应答次数={len(delayed)}")

        # -- E. restart does not extend validity -----------------------------
        print("E. 重启不延长旧 A 有效期", flush=True)
        set_mode("a", "192.0.2.50")
        rc, ans, src = dns_query()
        assert rc == 0 and src == "upstream", f"setup failed: {rc} {src}"
        stale_until = get_cache()["stale_until"]
        time.sleep(4)
        stop("resolver")
        time.sleep(1)
        start("resolver", "app.resolver")  # restart with the same DB
        set_mode("timeout")
        assert wait_resolver_ready(), "resolver did not come back"
        sleep_until(stale_until - 4)
        rc, ans, src = dns_query()
        check("E1 重启后窗口内仍可用旧 A(绝对期限未变)",
              rc == 0 and src == "cache-stale" and ans
              and ans[0][1] == "192.0.2.50", f"ans={ans} src={src}")
        sleep_until(stale_until + 2)
        rc, ans, src = dns_query()
        check("E2 到达原绝对期限即 SERVFAIL（未被重启延长）",
              rc == 2 and not ans, f"rcode={rc} ans={ans} src={src}")

        # -- F. web console smoke test ---------------------------------------
        print("F. 网页控制台冒烟", flush=True)
        with urllib.request.urlopen(f"http://127.0.0.1:{WEB_PORT}/", timeout=5) as r:
            body = r.read().decode()
        check("F1 主页可访问", r.status == 200 and "DNS" in body)
        req = urllib.request.Request(
            f"http://127.0.0.1:{WEB_PORT}/api/mode",
            data=json.dumps({"mode": "a", "ip": "192.0.2.60"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            ok = json.load(r)["ok"]
        check("F2 网页切换模式生效", ok and get_control_mode() == "a")
        req = urllib.request.Request(f"http://127.0.0.1:{WEB_PORT}/api/query",
                                     method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            res = json.load(r)
        check("F3 网页发起查询并显示来源",
              res["ok"] and res["rcode"] == "NOERROR"
              and res["source"] in ("upstream", "cache-fresh")
              and res["answers"] and res["answers"][0]["data"] == "192.0.2.60",
              f"res={res.get('rcode')} src={res.get('source')}")
        with urllib.request.urlopen(
                f"http://127.0.0.1:{WEB_PORT}/api/state", timeout=5) as r:
            st = json.load(r)
        check("F4 状态接口含控制/缓存/日志",
              st["control"]["mode"] == "a" and st["cache"]
              and len(st["resolver_log"]) > 0 and len(st["auth_log"]) > 0)
        req = urllib.request.Request(
            f"http://127.0.0.1:{WEB_PORT}/api/mode",
            data=json.dumps({"mode": "bogus"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
            check("F5 非法模式被拒绝", False)
        except urllib.error.HTTPError as e:
            check("F5 非法模式被拒绝", e.code == 400)

        # -- G. per-query correlation id across both sides -------------------
        print("G. 查询编号贯通两侧、并发同名不串链", flush=True)
        set_mode("a", "192.0.2.70")
        clear_cache()
        rc, ans, src, qid = dns_query_ex()
        check("G1 解析器为真实查询分配编号并随答复带回",
              bool(qid) and src == "upstream", f"qid={qid} src={src}")
        c = chain(qid)
        check("G2 编号可查到解析器结论与回源决策",
              bool(c["resolver"]) and c["resolver"][0]["rcode"] == "NOERROR"
              and c["resolver"][0]["decision"] == "upstream-fetch"
              and c["resolver"][0]["upstream"] == 1,
              f"resolver={c['resolver']}")
        check("G3 权威端在同一编号下记录实际请求与应答",
              len(c["auth"]) == 1 and c["auth"][0]["action"] == "answered"
              and c["auth"][0]["rcode"] == "NOERROR"
              and c["auth"][0]["dns_id"] == 0x1234
              and "192.0.2.70" in (c["auth"][0]["answers"] or ""),
              f"auth={c['auth']}")
        check("G4 两侧证据齐全 -> 完整",
              c["evidence"]["complete"] and c["evidence"]["resolver"] == "present"
              and c["evidence"]["auth"] == "present")

        # cache hit: no upstream -> auth side legitimately absent
        rc, ans, src, qid2 = dns_query_ex()
        check("G5 缓存命中编号不同且不回源", qid2 and qid2 != qid
              and src == "cache-fresh", f"{qid} vs {qid2} src={src}")
        c2 = chain(qid2)
        check("G6 缓存直答不要求权威端记录，仍判为完整",
              not c2["auth"] and c2["evidence"]["auth"] == "not-expected"
              and c2["evidence"]["complete"], f"ev={c2['evidence']}")

        # concurrent same-name burst from the console, fixed DNS ID upstream
        set_mode("a", "192.0.2.71")
        clear_cache()  # force every burst member to consider an upstream fetch
        req = urllib.request.Request(
            f"http://127.0.0.1:{WEB_PORT}/api/query/burst",
            data=json.dumps({"count": 6}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as r:
            burst = json.load(r)
        results = [x for x in burst["results"] if x["ok"]]
        qids = [x["qid"] for x in results if x["qid"]]
        check("G7 并发 6 次同名查询各自带回编号且互不相同",
              len(results) == 6 and len(set(qids)) == 6,
              f"qids={qids}")
        chains = [chain(q) for q in qids]
        auth_rows = [a for c in chains for a in c["auth"]]
        check("G8 每个并发链路只含自己的权威端请求（DNS ID 全都相同也不串链）",
              all(len(c["auth"]) <= 1 for c in chains)
              and all(len(c["resolver"]) == 1 for c in chains)
              and bool(auth_rows)
              and {a["dns_id"] for a in auth_rows} == {0x1234}
              and all(any(a["qid"] == c["qid"] for a in c["auth"])
                      for c in chains if c["auth"]),
              f"auth_counts={[len(c['auth']) for c in chains]} "
              f"dns_ids={[a['dns_id'] for a in auth_rows]}")

        # -- H. late answer after timeout keeps the original conclusion ------
        print("H. 权威端超时后才回包：原结论保留并另记迟到事件", flush=True)
        set_mode("a", "192.0.2.80")
        clear_cache()
        rc, ans, src, _ = dns_query_ex()
        assert rc == 0 and src == "upstream", f"setup failed: {rc} {src}"
        set_mode("delay", "192.0.2.80", 3.0)  # > UPSTREAM_TIMEOUT=2s
        time.sleep(5.5)  # fresh A expires; next query times out upstream
        rc, ans, src, qidL = dns_query_ex()
        check("H1 超时后按原结论答复（stale），编号随答复带回",
              rc == 0 and src == "cache-stale" and bool(qidL),
              f"rcode={rc} src={src} qid={qidL}")
        time.sleep(1.8)  # the delayed upstream answer has now landed
        cL = chain(qidL)
        late_auth = [a for a in cL["auth"] if a["late"]]
        kinds = {e["kind"] for e in cL["events"]}
        check("H2 权威端记录迟到应答（时间戳/延迟可查）",
              bool(late_auth) and late_auth[0]["delay_s"] >= 2.5,
              f"auth={late_auth}")
        check("H3 原答复结论未被迟到应答改写（仍 cache-stale/NOERROR）",
              cL["resolver"] and cL["resolver"][0]["source"] == "cache-stale"
              and cL["resolver"][0]["rcode"] == "NOERROR"
              and cL["evidence"]["complete"], f"resolver={cL['resolver']}")
        check("H4 页面链路另记迟到事件（解析器侧观察到迟到包）",
              "late-answer-sent" in kinds and "late-answer-received" in kinds,
              f"kinds={kinds}")
        get_cache_row = get_cache()
        check("H5 迟到应答未污染缓存（旧值/时间戳不变）",
              get_cache_row["a_record"] == "192.0.2.80",
              f"cache={get_cache_row}")
        set_mode("timeout")

        # -- I. missing evidence is flagged, not treated as "did not happen" -
        print("I. 记录缺失标为证据不完整", flush=True)
        conn = sqlite3.connect(DB, timeout=15)
        orphan = "q" + "0" * 11
        conn.execute(
            "INSERT INTO query_log(ts, qname, qtype, qid, client, status,"
            " upstream, upstream_state) VALUES (?, ?, 'A', ?, 'test:1',"
            " 'done', 1, 'timeout')",
            (time.time(), DOMAIN + ".", orphan),
        )
        conn.commit()
        conn.close()
        cI = chain(orphan)
        check("I1 解析器有回源但权威端无记录 -> 标证据不完整",
              cI["evidence"]["auth"] == "missing"
              and not cI["evidence"]["complete"]
              and any("不能据此认定" in n for n in cI["evidence"]["notes"]),
              f"ev={cI['evidence']}")

        checked = 0
        stalled = "q" + "1" * 11
        conn = sqlite3.connect(DB, timeout=15)
        conn.execute(
            "INSERT INTO query_log(ts, qname, qtype, qid, client, rcode, source,"
            " decision, upstream, upstream_state, status) VALUES"
            " (?, ?, 'A', ?, 'test:1', 'NOERROR', 'cache-stale', 'serve-stale',"
            " 1, 'timeout', 'done')",
            (time.time(), DOMAIN + ".", stalled),
        )
        conn.execute(
            "INSERT INTO auth_log(ts, qname, qtype, mode, action, qid, dns_id,"
            " client, status) VALUES (?, ?, 'A', 'delay', 'received', ?, 4660,"
            " 'test:2', 'received')",
            (time.time(), DOMAIN + ".", stalled),
        )
        conn.commit()
        conn.close()
        cI2 = chain(stalled)
        check("I2 权威端记录未完成 -> 标记录不完整而非未发生",
              cI2["evidence"]["auth"] == "incomplete"
              and not cI2["evidence"]["complete"]
              and any("未完成" in n for n in cI2["evidence"]["notes"]),
              f"ev={cI2['evidence']}")
        checked = 1
    finally:
        for name in list(procs):
            stop(name)
        print(f"[selftest] logs in {TMP}", flush=True)

    print(f"\n{'=' * 60}\n结果: {len(FAILS)} 项失败" if FAILS
          else f"\n{'=' * 60}\n结果: 全部通过", flush=True)
    return 1 if FAILS else 0


def get_control_mode() -> str:
    conn = sqlite3.connect(DB, timeout=15)
    mode = conn.execute("SELECT mode FROM control WHERE id = 1").fetchone()[0]
    conn.close()
    return mode


if __name__ == "__main__":
    sys.exit(main())
