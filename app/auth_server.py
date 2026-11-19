"""Local authoritative endpoint for the fixed domain.

Its behaviour is switched at runtime from the web console via the shared
control table (read on every query, so changes take effect immediately):

  a        -- answer the configured A record (TTL = FRESH_TTL)
  nxdomain -- answer NXDOMAIN
  delay    -- answer the A record only after `delay_seconds` (longer than the
              resolver's upstream timeout, to exercise late-answer handling)
  timeout  -- never answer (simulates the authoritative endpoint being lost)

Every received query is logged to auth_log under the resolver's correlation id
(qid), with the request as it actually arrived (name/qtype/DNS transaction
ID/peer) and the reply it actually produced (rcode/answers/delay).  A reply
sent later than the resolver's upstream timeout is flagged `late` and also
recorded as a chain event, so the console can show a late answer without
pretending the original conclusion changed.
"""
from __future__ import annotations

import socket
import threading
import time
import traceback

from dnslib import A, QTYPE, RCODE, RR, DNSRecord

from . import common


def _answers_text(rep: DNSRecord) -> str:
    return ";".join(
        f"{QTYPE[rr.rtype]}={rr.rdata}(ttl={rr.ttl})" for rr in rep.rr
    ) or "-"


def _send_and_log(row_id: int, rep: DNSRecord, addr, sock: socket.socket, *,
                  qid: str | None, detail: str,
                  recv_ts: float, action: str = "answered") -> None:
    """Send the reply, then finalise the auth_log row with what was sent.

    `late` means: the reply left after the resolver would already have given
    up on us.  It is only an annotation -- the authoritative endpoint does not
    know or care whether the resolver still kept the old conclusion.
    """
    common.add_qid(rep, qid)
    sock.sendto(rep.pack(), addr)
    sent = time.time()
    delay = sent - recv_ts
    late = 1 if delay > common.UPSTREAM_TIMEOUT else 0
    common.finish_auth_log(
        row_id, action=action, detail=detail,
        rcode=RCODE[rep.header.rcode], answers=_answers_text(rep),
        reply_ts=sent, delay_s=delay, late=late,
    )
    if late and qid:
        common.log_event(
            qid, "auth", "late-answer-sent",
            f"replied {delay:.1f}s after receipt, past the resolver's "
            f"{common.UPSTREAM_TIMEOUT:g}s upstream timeout "
            f"(rcode={RCODE[rep.header.rcode]}, {_answers_text(rep)})",
        )


def handle(data: bytes, addr, sock: socket.socket) -> None:
    qname = qtype = "?"
    mode = "?"
    client = f"{addr[0]}:{addr[1]}"
    recv_ts = time.time()
    dns_id = None
    qid = None
    row_id = None
    try:
        query = DNSRecord.parse(data)
        qname = str(query.q.qname)
        qtype = QTYPE[query.q.qtype]
        dns_id = query.header.id
        qid = common.extract_qid(query)
        ctl = common.get_control() or {
            "mode": "a", "ip": common.DEFAULT_IP, "delay_seconds": common.DEFAULT_DELAY
        }
        mode = ctl["mode"]
        row_id = common.start_auth_log(qid, qname, qtype, mode, dns_id, client,
                                       recv_ts)

        in_scope = (
            str(query.q.qname).rstrip(".").lower() == common.FIXED_DOMAIN.lower()
            and query.q.qtype in (QTYPE.A, QTYPE.ANY)
        )
        if not in_scope:
            rep = query.reply()
            rep.header.rcode = RCODE.NXDOMAIN
            _send_and_log(row_id, rep, addr, sock, qid=qid,
                          detail="out-of-scope name/qtype", recv_ts=recv_ts,
                          action="nxdomain")
            return

        if mode == "timeout":
            common.finish_auth_log(
                row_id, action="dropped",
                detail="simulating lost authoritative endpoint; no reply sent",
            )
            return  # no answer at all -> the resolver's upstream times out

        if mode == "delay":
            time.sleep(max(0.0, float(ctl["delay_seconds"])))

        if mode == "nxdomain":
            rep = query.reply()
            rep.header.rcode = RCODE.NXDOMAIN
            _send_and_log(row_id, rep, addr, sock, qid=qid,
                          detail="confirmed negative", recv_ts=recv_ts,
                          action="nxdomain")
            return

        # modes "a" and "delay": answer the configured A record
        rep = query.reply()
        rep.add_answer(
            RR(common.FQDN, QTYPE.A, rdata=A(ctl["ip"]), ttl=int(common.FRESH_TTL))
        )
        suffix = (f" after {ctl['delay_seconds']}s delay" if mode == "delay" else "")
        _send_and_log(row_id, rep, addr, sock, qid=qid,
                      detail=f"A={ctl['ip']}{suffix}", recv_ts=recv_ts)
    except Exception:
        exc = traceback.format_exc(limit=3)
        if row_id is not None:
            common.finish_auth_log(row_id, action="error", detail=exc)
        else:
            common.log_auth(qname, qtype, mode, "error", exc, qid=qid,
                            dns_id=dns_id, client=client)


def main() -> None:
    common.init_db()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", common.AUTH_PORT))
    print(f"[auth] authoritative for {common.FQDN} on udp/{common.AUTH_PORT}",
          flush=True)
    while True:
        data, addr = sock.recvfrom(4096)
        threading.Thread(target=handle, args=(data, addr, sock), daemon=True).start()


if __name__ == "__main__":
    main()
