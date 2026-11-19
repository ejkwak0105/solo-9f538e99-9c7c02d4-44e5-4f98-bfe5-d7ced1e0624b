"""Shared configuration and the SQLite state plane.

Three processes (web console / resolver / authoritative endpoint) share one
SQLite database in WAL mode:

  control     -- desired behaviour of the authoritative endpoint, written by
                 the web console, read by the authoritative endpoint per query.
  cache       -- the resolver's cache.  Absolute epoch deadlines are stored, so
                 a resolver restart can never extend the validity of an old A
                 record; the stale window simply keeps counting down.
  query_log   -- every client query the resolver received, with the qid, the
                 answer it produced and the cache/upstream decision.  The row
                 is created as soon as the query arrives (status=received) and
                 finalised once the conclusion is known (status=done), so a
                 missing conclusion is visible as incomplete evidence.
  auth_log    -- every query the authoritative endpoint received, keyed by the
                 same qid, including the request fields and the actual reply
                 (or that it was deliberately dropped).  Also two-phase.
  chain_event -- out-of-band evidence, currently late upstream answers that
                 arrived after the resolver had already answered.
"""
from __future__ import annotations

import os
import secrets
import sqlite3
import time

from dnslib import CLASS, QTYPE, RR, TXT

# --------------------------------------------------------------------------
# Configuration (environment overridable; defaults are the spec values).
# --------------------------------------------------------------------------
FIXED_DOMAIN = os.environ.get("FIXED_DOMAIN", "service.example").strip().rstrip(".")
FQDN = FIXED_DOMAIN + "."

DB_PATH = os.environ.get("DB_PATH", "/data/app.db")

FRESH_TTL = float(os.environ.get("FRESH_TTL", "5"))        # successful answers are fresh for 5s
STALE_WINDOW = float(os.environ.get("STALE_WINDOW", "20"))  # stale A usable <=20s after expiry
UPSTREAM_TIMEOUT = float(os.environ.get("UPSTREAM_TIMEOUT", "2.0"))
LATE_WATCH = float(os.environ.get("LATE_WATCH", "30"))      # how long to watch for late upstream replies
UPSTREAM_FIXED_ID = os.environ.get("UPSTREAM_FIXED_ID", "").strip()  # drill/test knob

AUTH_HOST = os.environ.get("AUTH_HOST", "127.0.0.1")
AUTH_PORT = int(os.environ.get("AUTH_PORT", "5354"))
RESOLVER_HOST = os.environ.get("RESOLVER_HOST", "127.0.0.1")
RESOLVER_PORT = int(os.environ.get("RESOLVER_PORT", "5353"))
WEB_PORT = int(os.environ.get("WEB_PORT", "8000"))

DEFAULT_IP = os.environ.get("DEFAULT_IP", "192.0.2.10")
DEFAULT_DELAY = float(os.environ.get("DEFAULT_DELAY", "3.0"))

# Correlation ID carried in the additional section.  It is deliberately
# independent of the DNS transaction ID: two concurrent queries for the same
# name may reuse a DNS ID but never a qid.
QID_NAME = "_qid." + FQDN

SCHEMA = """
CREATE TABLE IF NOT EXISTS control (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  mode TEXT NOT NULL,              -- a | nxdomain | delay | timeout
  ip TEXT NOT NULL,
  delay_seconds REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS cache (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  qname TEXT NOT NULL,
  rcode TEXT NOT NULL,             -- NOERROR | NXDOMAIN
  a_record TEXT,                   -- NULL once NXDOMAIN is confirmed (old A purged)
  fetched_at REAL NOT NULL,        -- last successful upstream answer (epoch)
  fresh_until REAL NOT NULL,       -- serve-fresh deadline (epoch)
  stale_until REAL,                -- A only: last moment a stale A may be served
  nx_confirmed_at REAL
);
CREATE TABLE IF NOT EXISTS query_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,                -- when the resolver received the query
  qname TEXT, qtype TEXT, source TEXT, rcode TEXT, answers TEXT, detail TEXT,
  qid TEXT,                        -- correlation id assigned to this UDP query
  decision TEXT,                   -- cache-fresh / upstream / ... / servfail
  upstream INTEGER DEFAULT 0,      -- did this query attempt an upstream fetch?
  upstream_state TEXT,             -- answered | nxdomain | timeout | unusable | not-attempted
  status TEXT DEFAULT 'done',      -- received | done
  client TEXT                      -- UDP peer that asked the resolver
);
CREATE TABLE IF NOT EXISTS auth_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,                -- when the authoritative endpoint received it
  qname TEXT, qtype TEXT, mode TEXT, action TEXT, detail TEXT,
  qid TEXT,                        -- correlation id echoed by the resolver
  dns_id INTEGER,                  -- DNS transaction ID (may repeat, not an identity)
  client TEXT,                     -- UDP peer (the resolver)
  rcode TEXT, answers TEXT,        -- what the authoritative endpoint actually replied
  reply_ts REAL,                   -- when the reply was sent (NULL if dropped)
  delay_s REAL,                    -- actual receive -> reply delay
  late INTEGER DEFAULT 0,          -- reply sent after the resolver's upstream timeout
  status TEXT DEFAULT 'done'       -- received | done
);
CREATE TABLE IF NOT EXISTS chain_event (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  qid TEXT NOT NULL,
  side TEXT NOT NULL,              -- resolver | auth
  kind TEXT NOT NULL,              -- late-answer-received | ...
  detail TEXT
);
"""

# Created after migrations so an existing (pre-qid) volume can be upgraded.
_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_query_log_qid ON query_log(qid);
CREATE INDEX IF NOT EXISTS idx_auth_log_qid ON auth_log(qid);
CREATE INDEX IF NOT EXISTS idx_chain_event_qid ON chain_event(qid);
"""

# Columns added after the first release.  init_db() migrates an existing
# shared volume in place instead of requiring a wipe.
_MIGRATIONS: dict[str, dict[str, str]] = {
    "query_log": {
        "qid": "TEXT",
        "decision": "TEXT",
        "upstream": "INTEGER DEFAULT 0",
        "upstream_state": "TEXT",
        "status": "TEXT DEFAULT 'done'",
        "client": "TEXT",
    },
    "auth_log": {
        "qid": "TEXT",
        "dns_id": "INTEGER",
        "client": "TEXT",
        "rcode": "TEXT",
        "answers": "TEXT",
        "reply_ts": "REAL",
        "delay_s": "REAL",
        "late": "INTEGER DEFAULT 0",
        "status": "TEXT DEFAULT 'done'",
    },
}

_LOG_TABLES = ("query_log", "auth_log", "chain_event")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def init_db() -> None:
    directory = os.path.dirname(DB_PATH)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with _connect() as c:
        c.executescript(SCHEMA)
        for table, columns in _MIGRATIONS.items():
            existing = {row["name"] for row in c.execute(f"PRAGMA table_info({table})")}
            for name, ddl in columns.items():
                if name not in existing:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
        c.executescript(_INDEXES)
        c.execute(
            "INSERT OR IGNORE INTO control(id, mode, ip, delay_seconds, updated_at)"
            " VALUES (1, 'a', ?, ?, ?)",
            (DEFAULT_IP, DEFAULT_DELAY, time.time()),
        )


# --------------------------------------------------------------------------
# correlation id helpers
# --------------------------------------------------------------------------
def new_qid() -> str:
    """A fresh, opaque id for one real UDP query.  Never derived from the DNS
    transaction ID, so ID reuse cannot alias two concurrent queries."""
    return "q" + secrets.token_hex(6)


def qid_rr(qid: str) -> RR:
    return RR(QID_NAME, QTYPE.TXT, CLASS.IN, 0, TXT(f"qid={qid}"))


def add_qid(record, qid: str | None) -> None:
    if qid:
        record.add_ar(qid_rr(qid))


def extract_qid(record) -> str | None:
    """Read the correlation id from the additional section, if present."""
    wanted = QID_NAME.rstrip(".").lower()
    for rr in getattr(record, "ar", ()):
        if rr.rtype != QTYPE.TXT:
            continue
        if str(rr.rname).rstrip(".").lower() != wanted:
            continue
        txt = str(rr.rdata)
        if isinstance(rr.rdata, TXT):
            try:
                txt = b"".join(rr.rdata.data).decode("utf-8", "replace")
            except Exception:
                pass
        txt = txt.strip('"')
        if txt.startswith("qid="):
            return txt.split("=", 1)[1].split()[0] or None
    return None


# --------------------------------------------------------------------------
# control table (web writes, authoritative endpoint reads)
# --------------------------------------------------------------------------
def get_control() -> dict | None:
    with _connect() as c:
        row = c.execute("SELECT * FROM control WHERE id = 1").fetchone()
        return dict(row) if row else None


def set_control(mode: str, ip: str, delay_seconds: float) -> None:
    with _connect() as c:
        c.execute(
            "UPDATE control SET mode = ?, ip = ?, delay_seconds = ?, updated_at = ?"
            " WHERE id = 1",
            (mode, ip, float(delay_seconds), time.time()),
        )


# --------------------------------------------------------------------------
# cache table (resolver only)
# --------------------------------------------------------------------------
def get_cache() -> dict | None:
    with _connect() as c:
        row = c.execute("SELECT * FROM cache WHERE id = 1").fetchone()
        return dict(row) if row else None


def put_cache_a(ip: str, now: float) -> None:
    """Store a freshly fetched A record: fresh for FRESH_TTL, then stale-usable
    for STALE_WINDOW more seconds.  Absolute epochs are persisted, so a restart
    does not extend either deadline."""
    with _connect() as c:
        c.execute(
            "INSERT INTO cache(id, qname, rcode, a_record, fetched_at, fresh_until,"
            "                 stale_until, nx_confirmed_at)"
            " VALUES (1, ?, 'NOERROR', ?, ?, ?, ?, NULL)"
            " ON CONFLICT(id) DO UPDATE SET"
            "   qname = excluded.qname, rcode = 'NOERROR',"
            "   a_record = excluded.a_record, fetched_at = excluded.fetched_at,"
            "   fresh_until = excluded.fresh_until, stale_until = excluded.stale_until,"
            "   nx_confirmed_at = NULL",
            (FQDN, ip, now, now + FRESH_TTL, now + FRESH_TTL + STALE_WINDOW),
        )


def put_cache_nxdomain(now: float) -> None:
    """Confirm NXDOMAIN.  Any old A record is purged immediately and durably:
    from this moment no answer may contain the old A again, and NXDOMAIN itself
    is only cached fresh (never used as stale backup)."""
    with _connect() as c:
        c.execute(
            "INSERT INTO cache(id, qname, rcode, a_record, fetched_at, fresh_until,"
            "                 stale_until, nx_confirmed_at)"
            " VALUES (1, ?, 'NXDOMAIN', NULL, ?, ?, NULL, ?)"
            " ON CONFLICT(id) DO UPDATE SET"
            "   qname = excluded.qname, rcode = 'NXDOMAIN', a_record = NULL,"
            "   fetched_at = excluded.fetched_at, fresh_until = excluded.fresh_until,"
            "   stale_until = NULL, nx_confirmed_at = excluded.nx_confirmed_at",
            (FQDN, now, now + FRESH_TTL, now),
        )


# --------------------------------------------------------------------------
# logs
# --------------------------------------------------------------------------
def _trim(c: sqlite3.Connection, table: str) -> None:
    c.execute(
        f"DELETE FROM {table} WHERE id NOT IN"
        f" (SELECT id FROM {table} ORDER BY id DESC LIMIT 300)"
    )


# -- resolver query log ----------------------------------------------------
def start_query_log(qid: str, qname: str, qtype: str, client: str | None,
                    ts: float | None = None) -> int:
    """Record that the resolver received a real UDP query, before doing any
    cache lookup or upstream I/O.  If the process dies mid-query the row stays
    status=received, which the console reports as missing evidence rather than
    as a query that never happened."""
    ts = time.time() if ts is None else ts
    with _connect() as c:
        cur = c.execute(
            "INSERT INTO query_log(ts, qname, qtype, qid, client, status, upstream)"
            " VALUES (?, ?, ?, ?, ?, 'received', 0)",
            (ts, qname, qtype, qid, client),
        )
        _trim(c, "query_log")
        return int(cur.lastrowid)


def finish_query_log(row_id: int, *, source: str, rcode: str, answers: str,
                     detail: str, decision: str, upstream: int,
                     upstream_state: str) -> None:
    with _connect() as c:
        c.execute(
            "UPDATE query_log SET source = ?, rcode = ?, answers = ?, detail = ?,"
            " decision = ?, upstream = ?, upstream_state = ?, status = 'done'"
            " WHERE id = ?",
            (source, rcode, answers, detail, decision, int(bool(upstream)),
             upstream_state, row_id),
        )


def log_query(qname, qtype, source, rcode, answers, detail, *, qid=None,
              decision=None, upstream=0, upstream_state=None, client=None,
              ts=None) -> None:
    """One-shot resolver log row (used for queries that fail before the
    two-phase row can be opened, e.g. unparsable datagrams)."""
    with _connect() as c:
        c.execute(
            "INSERT INTO query_log(ts, qname, qtype, source, rcode, answers, detail,"
            " qid, decision, upstream, upstream_state, status, client)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'done', ?)",
            (time.time() if ts is None else ts, qname, qtype, source, rcode,
             answers, detail, qid, decision, int(bool(upstream)),
             upstream_state, client),
        )
        _trim(c, "query_log")


# -- authoritative endpoint log -------------------------------------------
def start_auth_log(qid: str | None, qname: str, qtype: str, mode: str,
                   dns_id: int | None, client: str | None,
                   recv_ts: float | None = None) -> int:
    """Record the request the authoritative endpoint actually received, before
    it applies delay/timeout behaviour.  Finalised by finish_auth_log()."""
    ts = time.time() if recv_ts is None else recv_ts
    with _connect() as c:
        cur = c.execute(
            "INSERT INTO auth_log(ts, qname, qtype, mode, action, qid, dns_id,"
            " client, status) VALUES (?, ?, ?, ?, 'received', ?, ?, ?, 'received')",
            (ts, qname, qtype, mode, qid, dns_id, client),
        )
        _trim(c, "auth_log")
        return int(cur.lastrowid)


def finish_auth_log(row_id: int, *, action: str, detail: str,
                    rcode: str | None = None, answers: str | None = None,
                    reply_ts: float | None = None, delay_s: float | None = None,
                    late: int = 0) -> None:
    with _connect() as c:
        c.execute(
            "UPDATE auth_log SET action = ?, detail = ?, rcode = ?, answers = ?,"
            " reply_ts = ?, delay_s = ?, late = ?, status = 'done' WHERE id = ?",
            (action, detail, rcode, answers, reply_ts, delay_s, int(bool(late)),
             row_id),
        )


def log_auth(qname, qtype, mode, action, detail, *, qid=None, dns_id=None,
             client=None, rcode=None, answers=None, reply_ts=None,
             delay_s=None, late=0, ts=None) -> None:
    """One-shot authoritative log row (e.g. unparsable datagram)."""
    with _connect() as c:
        c.execute(
            "INSERT INTO auth_log(ts, qname, qtype, mode, action, detail, qid,"
            " dns_id, client, rcode, answers, reply_ts, delay_s, late, status)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'done')",
            (time.time() if ts is None else ts, qname, qtype, mode, action,
             detail, qid, dns_id, client, rcode, answers, reply_ts, delay_s,
             int(bool(late))),
        )
        _trim(c, "auth_log")


# -- out-of-band events ----------------------------------------------------
def log_event(qid: str, side: str, kind: str, detail: str) -> None:
    with _connect() as c:
        c.execute(
            "INSERT INTO chain_event(ts, qid, side, kind, detail)"
            " VALUES (?, ?, ?, ?, ?)",
            (time.time(), qid, side, kind, detail),
        )
        _trim(c, "chain_event")


def recent(table: str, limit: int = 15) -> list[dict]:
    assert table in _LOG_TABLES
    with _connect() as c:
        rows = c.execute(
            f"SELECT * FROM {table} ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_chain(qid: str) -> dict:
    """All evidence for one correlation id, from both sides."""
    with _connect() as c:
        resolver = [dict(r) for r in c.execute(
            "SELECT * FROM query_log WHERE qid = ? ORDER BY id", (qid,)
        )]
        auth = [dict(r) for r in c.execute(
            "SELECT * FROM auth_log WHERE qid = ? ORDER BY id", (qid,)
        )]
        events = [dict(r) for r in c.execute(
            "SELECT * FROM chain_event WHERE qid = ? ORDER BY id", (qid,)
        )]
    return {"qid": qid, "resolver": resolver, "auth": auth, "events": events}


def chains_for(qids: list[str]) -> dict[str, dict]:
    """Batch version of get_chain() for the console's log table."""
    qids = [q for q in dict.fromkeys(qids) if q]
    result = {q: {"qid": q, "resolver": [], "auth": [], "events": []} for q in qids}
    if not qids:
        return result
    marks = ", ".join("?" for _ in qids)
    with _connect() as c:
        for table, key in (("query_log", "resolver"), ("auth_log", "auth"),
                           ("chain_event", "events")):
            rows = c.execute(
                f"SELECT * FROM {table} WHERE qid IN ({marks}) ORDER BY id",
                qids,
            ).fetchall()
            for row in rows:
                row = dict(row)
                result[row["qid"]][key].append(row)
    return result
