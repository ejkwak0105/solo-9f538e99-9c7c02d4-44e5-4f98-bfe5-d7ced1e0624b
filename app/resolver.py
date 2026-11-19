"""Caching UDP DNS resolver for one fixed internal domain.

Behaviour (all timings from app.common, defaults are the spec values):

  * a successful A answer is cached fresh for FRESH_TTL (5s) and served from
    cache with the remaining TTL;
  * after expiry the resolver re-fetches.  If the upstream times out (or its
    reply is unusable) the old A record may be served stale for at most
    STALE_WINDOW (20s) past expiry; beyond that the answer is SERVFAIL;
  * NXDOMAIN is cached fresh only -- it is never used as stale backup;
  * confirming NXDOMAIN purges the old A record durably (SQLite), so no later
    answer contains the old A again;
  * every upstream attempt uses a dedicated socket with a random transaction
    ID and matches the question section AND the query correlation id, so a
    late answer to an already-timed-out query is never read as the answer to
    another query, even if two concurrent queries happen to reuse a DNS ID;
  * cache deadlines are absolute epochs persisted in SQLite, so a restart does
    not extend the validity of an old A record.

Correlation
-----------
Every real UDP query that reaches the resolver is assigned a fresh ``qid``
(opaque, never the DNS transaction ID).  The qid is put in the additional
section of the upstream query (_qid.<domain> TXT "qid=...") so the
authoritative endpoint can record exactly what it received and what it
answered under the same id, and it is echoed in the resolver's own reply so
the caller (console, dig, tests) can open the whole chain.  Both sides write
a two-phase log row: `received` on arrival, `done` with the conclusion.  A
query awaiting a late upstream answer keeps its original conclusion; the late
answer is attached as a separate chain_event instead of rewriting history.

The resolver also reports where each answer came from in an additional-section
TXT record (_src.<domain> TXT "source=upstream|cache-fresh|cache-stale|none
qid=...").
"""
from __future__ import annotations

import random
import socket
import threading
import time
import traceback

from dnslib import A, CLASS, QTYPE, RCODE, RR, TXT, DNSHeader, DNSRecord

from . import common


def _same_name(a, b) -> bool:
    return str(a).rstrip(".").lower() == str(b).rstrip(".").lower()


def _describe(record: DNSRecord) -> str:
    """Compact textual form of a DNS message for the logs."""
    parts = [RCODE[record.header.rcode]]
    for rr in record.rr:
        parts.append(f"{QTYPE[rr.rtype]}({rr.rname})={rr.rdata} ttl={rr.ttl}")
    return " ".join(parts)


def upstream_query(qid: str, timeout: float | None = None) -> DNSRecord | None:
    """One-shot upstream A query for the fixed domain, tagged with `qid`.

    A dedicated UDP socket per attempt means a late answer to an earlier,
    already timed-out query is never read back here.  Within the wait we match
    DNS ID, question and qid, so a concurrent query cannot be aliased even if
    its DNS transaction ID happens to be identical.

    On timeout the socket is deliberately kept open for `common.LATE_WATCH`
    seconds by a detached watcher, which reports a late answer under the same
    qid without touching the cache or the original conclusion.
    """
    timeout = common.UPSTREAM_TIMEOUT if timeout is None else timeout
    query = DNSRecord.question(common.FQDN, "A")
    if common.UPSTREAM_FIXED_ID:
        query.header.id = int(common.UPSTREAM_FIXED_ID, 0) & 0xFFFF
    else:
        query.header.id = random.randint(0, 0xFFFF)
    common.add_qid(query, qid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    keep_for_watcher = False
    try:
        try:
            sock.sendto(query.pack(), (common.AUTH_HOST, common.AUTH_PORT))
        except OSError:
            return None
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                keep_for_watcher = True
                return None
            sock.settimeout(remaining)
            try:
                data, _addr = sock.recvfrom(4096)
            except socket.timeout:
                keep_for_watcher = True
                return None
            except OSError:
                return None
            try:
                resp = DNSRecord.parse(data)
            except Exception:
                continue  # unparsable stray datagram: keep waiting
            if resp.header.id != query.header.id:
                continue  # stray/late packet for someone else: ignore
            if not _same_name(resp.q.qname, query.q.qname):
                continue
            if common.extract_qid(resp) != qid:
                continue  # correlated to another query: never accept it
            return resp
    finally:
        if keep_for_watcher:
            threading.Thread(
                target=_watch_late, args=(sock, qid, query.header.id, timeout),
                daemon=True,
            ).start()
        else:
            sock.close()


def _watch_late(sock: socket.socket, qid: str, dns_id: int, timeout: float) -> None:
    """Keep the timed-out upstream socket open briefly and record a late answer
    as out-of-band evidence.

    The original conclusion has already been returned to the client; nothing
    here may change the cache or rewrite that conclusion.  The event is keyed
    by qid, so it is attributed to exactly the query that caused it even if
    another query reused the DNS transaction ID.
    """
    try:
        deadline = time.monotonic() + min(common.LATE_WATCH,
                                          max(1.0, timeout + 8.0))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            sock.settimeout(remaining)
            try:
                data, _addr = sock.recvfrom(4096)
            except (socket.timeout, OSError):
                return
            try:
                resp = DNSRecord.parse(data)
            except Exception:
                continue
            if resp.header.id != dns_id or common.extract_qid(resp) != qid:
                continue  # not the late answer for this query
            common.log_event(
                qid, "resolver", "late-answer-received",
                f"upstream answered after the {common.UPSTREAM_TIMEOUT:g}s timeout "
                f"({_describe(resp)}); ignored, original conclusion retained",
            )
            return
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _a_rr(ip: str, ttl: int) -> RR:
    return RR(common.FQDN, QTYPE.A, CLASS.IN, ttl, A(ip))


def _reply(query: DNSRecord, rcode: int, answers=(), source="none",
           detail="", qid: str | None = None) -> DNSRecord:
    rep = DNSRecord(
        DNSHeader(
            id=query.header.id, qr=1, aa=0, ra=1, rd=query.header.rd, rcode=rcode
        ),
        q=query.q,
    )
    for rr in answers:
        rep.add_answer(rr)
    meta = f"source={source}" + (f" {detail}" if detail else "")
    rep.add_ar(RR(f"_src.{common.FQDN}", QTYPE.TXT, CLASS.IN, 0, TXT(meta)))
    common.add_qid(rep, qid)
    return rep


def resolve_a(query: DNSRecord, qid: str, upstream_state: dict) -> tuple[DNSRecord, str, str, str]:
    """Resolve the fixed domain's A record.

    Returns (reply, source, detail, decision).  `upstream_state` is filled in
    place with {"attempted": bool, "state": str} so the log can distinguish
    "answered from cache" from "asked upstream and got X".
    """
    now = time.time()
    row = common.get_cache()

    # 1) fresh cache hits
    if row and row["rcode"] == "NOERROR" and row["a_record"] and now < row["fresh_until"]:
        ttl = max(1, int(row["fresh_until"] - now + 0.999))
        return (
            _reply(query, RCODE.NOERROR, [_a_rr(row["a_record"], ttl)], "cache-fresh",
                   f"fresh_left={row['fresh_until'] - now:.1f}", qid),
            "cache-fresh",
            "fresh A from cache",
            "cache-fresh",
        )
    if row and row["rcode"] == "NXDOMAIN" and now < row["fresh_until"]:
        return (
            _reply(query, RCODE.NXDOMAIN, [], "cache-fresh",
                   f"fresh_left={row['fresh_until'] - now:.1f}", qid),
            "cache-fresh",
            "fresh NXDOMAIN from cache",
            "cache-fresh",
        )

    # 2) expired: ask the authoritative endpoint
    upstream_state["attempted"] = True
    resp = upstream_query(qid)
    now2 = time.time()

    if resp is not None and resp.header.rcode == RCODE.NOERROR:
        ips = [str(rr.rdata) for rr in resp.rr if rr.rtype == QTYPE.A]
        if ips:
            upstream_state["state"] = "answered"
            common.put_cache_a(ips[0], now2)
            return (
                _reply(query, RCODE.NOERROR, [_a_rr(ips[0], int(common.FRESH_TTL))],
                       "upstream", "", qid),
                "upstream",
                f"fetched A={ips[0]}",
                "upstream-fetch",
            )

    if resp is not None and resp.header.rcode == RCODE.NXDOMAIN:
        upstream_state["state"] = "nxdomain"
        # Confirming NXDOMAIN purges the old A record (durably, in SQLite).
        common.put_cache_nxdomain(now2)
        return (
            _reply(query, RCODE.NXDOMAIN, [], "upstream", "nxdomain-confirmed", qid),
            "upstream",
            "NXDOMAIN confirmed; old A purged",
            "upstream-nxdomain",
        )

    upstream_state["state"] = "timeout" if resp is None else "unusable"

    # 3) upstream timeout / unusable reply: maybe serve the stale A record
    #    (NXDOMAIN is never served stale).
    row = common.get_cache()
    if (
        row
        and row["rcode"] == "NOERROR"
        and row["a_record"]
        and row["stale_until"]
        and now2 < row["stale_until"]
    ):
        ttl = max(1, int(row["stale_until"] - now2 + 0.999))
        return (
            _reply(query, RCODE.NOERROR, [_a_rr(row["a_record"], ttl)], "cache-stale",
                   f"stale_left={row['stale_until'] - now2:.1f}", qid),
            "cache-stale",
            "upstream timeout; serving stale A",
            "serve-stale",
        )

    return (
        _reply(query, RCODE.SERVFAIL, [], "none",
               "upstream-timeout" if resp is None else "upstream-unusable", qid),
        "none",
        "upstream timeout; no usable cache" if resp is None
        else "upstream reply unusable; no usable cache",
        "servfail",
    )


def handle_packet(data: bytes, addr, sock: socket.socket) -> None:
    qname = qtype = "?"
    client = f"{addr[0]}:{addr[1]}"
    row_id = None
    qid = common.new_qid()
    try:
        query = DNSRecord.parse(data)
        qname = str(query.q.qname)
        qtype = QTYPE[query.q.qtype]
        row_id = common.start_query_log(qid, qname, qtype, client)

        upstream_state = {"attempted": False, "state": "not-attempted"}
        if not _same_name(query.q.qname, common.FQDN):
            rep = _reply(query, RCODE.REFUSED, [], "none", "out-of-scope", qid)
            source, detail, decision = "none", "out-of-scope", "refused"
        elif query.q.qtype == QTYPE.A:
            rep, source, detail, decision = resolve_a(query, qid, upstream_state)
        else:
            rep = _reply(query, RCODE.NOERROR, [], "none", "nodata", qid)
            source, detail, decision = "none", "nodata", "nodata"

        answers = ";".join(
            f"{QTYPE[rr.rtype]}={rr.rdata}(ttl={rr.ttl})" for rr in rep.rr
        ) or "-"
        sock.sendto(rep.pack(), addr)
        common.finish_query_log(
            row_id, source=source, rcode=RCODE[rep.header.rcode], answers=answers,
            detail=detail, decision=decision,
            upstream=1 if upstream_state["attempted"] else 0,
            upstream_state=upstream_state["state"],
        )
    except Exception:
        if row_id is not None:
            common.finish_query_log(
                row_id, source="error", rcode="SERVFAIL", answers="-",
                detail=traceback.format_exc(limit=3), decision="error",
                upstream=0, upstream_state="unknown",
            )
        else:
            common.log_query(qname, qtype, "error", "SERVFAIL", "-",
                             traceback.format_exc(limit=3), qid=qid,
                             decision="error", upstream_state="unknown",
                             client=client)


def main() -> None:
    common.init_db()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", common.RESOLVER_PORT))
    print(
        f"[resolver] {common.FQDN} on udp/{common.RESOLVER_PORT}, "
        f"upstream {common.AUTH_HOST}:{common.AUTH_PORT}, "
        f"fresh={common.FRESH_TTL}s stale={common.STALE_WINDOW}s "
        f"timeout={common.UPSTREAM_TIMEOUT}s",
        flush=True,
    )
    while True:
        data, addr = sock.recvfrom(4096)
        threading.Thread(target=handle_packet, args=(data, addr, sock),
                         daemon=True).start()


if __name__ == "__main__":
    main()
