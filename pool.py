#!/usr/bin/env python3
"""kind-pool: PPLNS mining pool server for Kindelia (SPEC.md §1.11, §4, §7, §9).

Zero third-party dependencies (Python 3 stdlib + sqlite3 + hashlib.sha3_256).
Speaks a compact binary UDP job/share protocol to workers, polls a local
patched Kindelia node (GET /work, POST /submit), batches share writes off the
UDP hot path into SQLite WAL with exact-integer PPLNS conservation, and pays
out sequentially with WOTS one-time-signature key-rotation verification.
"""

import argparse
import hashlib
import json
import os
import re
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))

# Protocol constants (binary UDP, little-endian)
# Nonce partitioning: top 16 bits = worker nonce_prefix (1..65535),
# low 48 bits = worker local counter (281 trillion nonces/job -> GPU-safe at 100+ TH/s).
MAGIC = b"KP"
PROTO_VER = 1
MSG_HELLO = 0x01      # <2sBB 32s 8s        (44 bytes; ver byte high 6 bits = optional diff hint 2^k)
MSG_JOB = 0x02        # <2sBB I 32s I Q I i (60 bytes)
MSG_SHARE = 0x03      # <2sBB I Q           (16 bytes)
MSG_ACK = 0x04        # <2sBB I Q I         (20 bytes)
MSG_KEEPALIVE = 0x05  # <2sBB               (4 bytes; pool replies with 4-byte pong)
WOTS_KEY_WARN_AT = 800_000  # clang/kindelia.c:481 stops scanning at 2^20 (1,048,576)

FMT_HELLO = "<2sBB32s8s"
FMT_JOB = "<2sBBI32sIQIi"
FMT_SHARE = "<2sBBIQ"
FMT_ACK = "<2sBBIQI"
FMT_KEEPALIVE = "<2sBB"

ACK_OK = 0
ACK_BLOCK = 1
ACK_STALE = 2
ACK_LOW_DIFF = 3
ACK_DUP = 4
ACK_UNKNOWN = 5

# Kindelia consensus constants (SPEC.md §2, §9)
UNITS = 1_000_000
REWARD_KI = 10
HALVE_SHIFT = 26
TWO_256 = 1 << 256
TX_BYTES = 1128
BLOCK_SIZE = 1 << 14
BLOCK_WORK = 1 << 28
SIZE_USER = 10
ZERO_ADDR = "0" * 64
ADDR_RE = re.compile(r"^[0-9a-fA-F]{64}$")
HTTP_PAGE = 32  # clang/http.c HTTP_PAGE

# Pool operational defaults
JOB_HISTORY = 24
STALE_GRACE_SEC = 2.5
WORKER_TIMEOUT_SEC = 45.0
VARDIFF_TARGET_SEC = 4.0
VARDIFF_WINDOW = 8
SHARE_FLUSH_INTERVAL_SEC = 1.0
SHARE_FLUSH_BATCH = 500


# ---------------------------------------------------------------------------
# Exact Kindelia PoW math (byte-for-byte parity with clang/block.c & hash.c)
# ---------------------------------------------------------------------------

def core_hash(core32: bytes, nonc: int) -> bytes:
    """SHA3-256(core32 || le64(nonc))."""
    return hashlib.sha3_256(core32 + struct.pack("<Q", nonc & 0xFFFFFFFFFFFFFFFF)).digest()


def diff_work(mant: int, expo: int) -> int:
    """Exact match to clang/block.c:diff_work."""
    if expo >= 0:
        return (1 << 127) if expo > 116 else (mant << expo)
    n = (mant >> (-expo)) if expo > -64 else 0
    return n if n else 1


def diff_meets(mant: int, expo: int, digest: bytes) -> bool:
    """Exact match to clang/block.c:diff_meets (hash * difficulty < 2^256)."""
    h_int = int.from_bytes(digest, "little")
    if expo >= 0:
        bits = 256 - expo
        if bits <= 0:
            return h_int == 0
        return (h_int * mant) < (1 << bits)
    mult = diff_work(mant, expo)
    return (h_int * mult) < TWO_256


def share_meets(share_diff: int, digest: bytes) -> bool:
    """Whether hash * share_diff < 2^256 (exact integer check)."""
    if share_diff <= 1:
        return True
    h_int = int.from_bytes(digest, "little")
    return (h_int * share_diff) < TWO_256


def block_reward(height: int) -> int:
    """Exact match to clang/block.c:block_reward (in units, 1 Ki = 10^6)."""
    era = height >> HALVE_SHIFT
    return ((REWARD_KI * UNITS) >> era) if era < 64 else 0


def normalize_addr(raw: str) -> str:
    if not raw or not ADDR_RE.match(raw):
        return ""
    addr = raw.lower()
    return "" if addr == ZERO_ADDR else addr


def addr_to_nb_tuple(addr_hex: str) -> str:
    """Encodes a 64-hex address as NanoBend's 4-U64 tuple (clang/kindelia.c:547)."""
    w0, w1, w2, w3 = struct.unpack("<4Q", bytes.fromhex(addr_hex))
    return f"({w0}, {w1}, {w2}, {w3})"


def build_batch_send_nb(recipients: list) -> str:
    """Builds an exact NanoBend IO state-machine body sending to N recipients in 1 Tx.

    recipients: list of (addr_hex, units). For N=1 this matches clang/kindelia.c
    BODY_HEAD + Send + BODY_TAIL byte-for-byte.
    """
    n = len(recipients)
    if n < 1:
        raise ValueError("recipients must be non-empty")
    # S = ⊤ | (⊤ | ... (⊤ | ⊤)) with n+1 leaves
    s_type = "⊤"
    for _ in range(n):
        s_type = f"⊤ | ({s_type})" if "|" in s_type else f"⊤ | {s_type}"

    lines = [
        f"S = {s_type};",
        "main : S & @0 & U64 & U64 & @1 → (S & @1) | (@2 & S) = λ! λ{",
    ]
    for i, (addr, units) in enumerate(recipients):
        indent = "  " * (i + 1)
        nxt = ("+" * (i + 1) + "-$") if i < n - 1 else ("+" * n + "$")
        actn = f"++-({addr_to_nb_tuple(addr)}, {int(units)}, -$)"
        lines.append(f"{indent}-: λ$ λ-x. +({actn}, {nxt});")
        if i < n - 1:
            lines.append(f"{indent}+: λ{{")
        else:
            lines.append(f"{indent}+: λ$ λ-x. -(-$, -$);")
    for i in range(n - 2, -1, -1):
        indent = "  " * (i + 1)
        lines.append(f"{indent}}};")
    lines.append("};")
    return "\n".join(lines) + "\n"


def info_tip_height(info: dict) -> int:
    """Extracts canonical tip height from clang/http.c /info JSON.

    Real /info nests the tip under info["best"]["height"]; returns -1 when
    the chain has no blocks yet.
    """
    best = info.get("best")
    if isinstance(best, dict) and "height" in best:
        return int(best["height"])
    if "height" in info and best is None:
        return int(info["height"])
    return -1


# ---------------------------------------------------------------------------
# SQLite crash-safe ledger (WAL mode, exact integer accounting)
# ---------------------------------------------------------------------------

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS shares (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     REAL    NOT NULL,
    addr   TEXT    NOT NULL,
    worker TEXT    NOT NULL,
    job_id INTEGER NOT NULL,
    diff   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shares_ts   ON shares(ts);
CREATE INDEX IF NOT EXISTS idx_shares_addr ON shares(addr);

CREATE TABLE IF NOT EXISTS blocks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    height        INTEGER NOT NULL,
    hash          TEXT    NOT NULL UNIQUE,
    turn          INTEGER NOT NULL,
    finder_addr   TEXT    NOT NULL,
    finder_worker TEXT    NOT NULL,
    reward        INTEGER NOT NULL,
    fees          INTEGER NOT NULL,
    diff_work     INTEGER NOT NULL,
    status        TEXT    NOT NULL,  -- pending | confirmed | orphaned
    found_at      REAL    NOT NULL,
    settled_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_blocks_status ON blocks(status);
CREATE INDEX IF NOT EXISTS idx_blocks_height ON blocks(height);

CREATE TABLE IF NOT EXISTS balances (
    addr            TEXT PRIMARY KEY,
    confirmed_units INTEGER NOT NULL DEFAULT 0,
    paid_units      INTEGER NOT NULL DEFAULT 0,
    shares_accepted INTEGER NOT NULL DEFAULT 0,
    shares_stale    INTEGER NOT NULL DEFAULT 0,
    shares_invalid  INTEGER NOT NULL DEFAULT 0,
    blocks_found    INTEGER NOT NULL DEFAULT 0,
    last_seen       REAL    NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS payouts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id     TEXT,
    addr         TEXT    NOT NULL,
    amount       INTEGER NOT NULL,
    fee          INTEGER NOT NULL,
    tx_hash      TEXT,
    pre_key      TEXT,
    status       TEXT    NOT NULL,  -- sent | confirmed | failed | halted
    created_at   REAL    NOT NULL,
    confirmed_at REAL,
    error        TEXT
);
CREATE INDEX IF NOT EXISTS idx_payouts_status ON payouts(status);
CREATE INDEX IF NOT EXISTS idx_payouts_addr   ON payouts(addr);

CREATE TABLE IF NOT EXISTS block_allocations (
    block_id INTEGER NOT NULL,
    addr     TEXT    NOT NULL,
    amount   INTEGER NOT NULL,
    PRIMARY KEY (block_id, addr)
);

CREATE TABLE IF NOT EXISTS pool_revenue (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    block_id   INTEGER NOT NULL UNIQUE,
    fee_units  INTEGER NOT NULL,
    created_at REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS pool_halts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    reason      TEXT    NOT NULL,
    created_at  REAL    NOT NULL,
    resolved_at REAL
);
"""


class Ledger:
    """Thread-safe SQLite ledger with batched share writes and exact-integer PPLNS."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        # Forward-compatible migration for DBs created before pre_key/batch_id existed
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(payouts)").fetchall()}
        if "pre_key" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN pre_key TEXT")
        if "batch_id" not in cols:
            self.conn.execute("ALTER TABLE payouts ADD COLUMN batch_id TEXT")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_payouts_batch ON payouts(batch_id)")

    def close(self):
        with self.lock:
            self.conn.close()

    def record_shares_batch(self, batch: list):
        """Writes a batch of (ts, addr, worker, job_id, diff, kind) in one transaction.

        kind: 0 = accepted, 1 = stale, 2 = invalid.
        """
        if not batch:
            return
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                valid_rows = []
                bal_agg = {}  # addr -> [acc, stale, inv, last_seen]
                for ts, addr, worker, job_id, diff, kind in batch:
                    a = bal_agg.get(addr)
                    if a is None:
                        a = [0, 0, 0, ts]
                        bal_agg[addr] = a
                    if ts > a[3]:
                        a[3] = ts
                    if kind == 0:
                        valid_rows.append((ts, addr, worker, job_id, diff))
                        a[0] += 1
                    elif kind == 1:
                        a[1] += 1
                    else:
                        a[2] += 1

                if valid_rows:
                    c.executemany(
                        "INSERT INTO shares(ts, addr, worker, job_id, diff) VALUES (?, ?, ?, ?, ?)",
                        valid_rows,
                    )
                c.executemany(
                    """INSERT INTO balances(addr, shares_accepted, shares_stale, shares_invalid, last_seen)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(addr) DO UPDATE SET
                         shares_accepted = shares_accepted + excluded.shares_accepted,
                         shares_stale    = shares_stale    + excluded.shares_stale,
                         shares_invalid  = shares_invalid  + excluded.shares_invalid,
                         last_seen       = MAX(last_seen, excluded.last_seen)""",
                    [(addr, a[0], a[1], a[2], a[3]) for addr, a in bal_agg.items()],
                )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def record_share(self, ts: float, addr: str, worker: str, job_id: int, diff: int,
                     stale: bool = False, invalid: bool = False):
        kind = 1 if stale else (2 if invalid else 0)
        self.record_shares_batch([(ts, addr, worker, job_id, diff, kind)])

    def record_block(self, height: int, block_hash: str, turn: int, finder_addr: str,
                     finder_worker: str, reward: int, fees: int, d_work: int, found_at: float) -> int:
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                cur = c.execute(
                    """INSERT OR IGNORE INTO blocks
                       (height, hash, turn, finder_addr, finder_worker, reward, fees, diff_work, status, found_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)""",
                    (height, block_hash, turn, finder_addr, finder_worker, reward, fees, d_work, found_at),
                )
                block_id = cur.lastrowid if cur.rowcount else 0
                if block_id:
                    c.execute(
                        """INSERT INTO balances(addr, blocks_found, last_seen)
                           VALUES (?, 1, ?)
                           ON CONFLICT(addr) DO UPDATE SET
                             blocks_found = blocks_found + 1,
                             last_seen = MAX(last_seen, excluded.last_seen)""",
                        (finder_addr, found_at),
                    )
                c.execute("COMMIT")
                return block_id
            except Exception:
                c.execute("ROLLBACK")
                raise

    def pending_blocks(self):
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT * FROM blocks WHERE status = 'pending' ORDER BY height ASC"
            ).fetchall()]

    def confirmed_blocks_since(self, min_height: int):
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT * FROM blocks WHERE status = 'confirmed' AND height >= ? ORDER BY height DESC",
                (min_height,),
            ).fetchall()]

    def active_halt(self):
        """Returns the latest unresolved durable pool halt, or None."""
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM pool_halts WHERE resolved_at IS NULL ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def record_halt(self, reason: str, now: float):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute(
                    "INSERT INTO pool_halts(reason, created_at) VALUES (?, ?)",
                    (reason[:240], now),
                )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def reverse_confirmed_block(self, block_id: int, now: float) -> dict:
        """Reverses a confirmed block that was replaced by a deeper reorg.

        Deducts each miner's persisted allocation from confirmed_units; any
        shortfall (funds already paid out or pre-upgrade block lacking
        block_allocations rows) is recorded as a durable halt in pool_halts
        within the same SQLite transaction so payouts stop even across restarts.
        """
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                row = c.execute(
                    "SELECT * FROM blocks WHERE id = ? AND status = 'confirmed'", (block_id,)
                ).fetchone()
                if not row:
                    c.execute("ROLLBACK")
                    return {"reversed": 0, "deficit": 0, "deficits": []}
                allocs = c.execute(
                    "SELECT addr, amount FROM block_allocations WHERE block_id = ?", (block_id,)
                ).fetchall()
                total_reversed = 0
                total_deficit = 0
                deficits = []
                if not allocs:
                    # Legacy confirmed block without persisted allocations: fail closed
                    gross = int(row["reward"]) + int(row["fees"])
                    total_deficit = max(1, gross)
                    deficits.append(("legacy_untracked", total_deficit))
                else:
                    for a in allocs:
                        addr = a["addr"]
                        amt = int(a["amount"])
                        bal_row = c.execute(
                            "SELECT confirmed_units FROM balances WHERE addr = ?", (addr,)
                        ).fetchone()
                        avail = int(bal_row["confirmed_units"]) if bal_row else 0
                        deduct = min(avail, amt)
                        if deduct > 0:
                            c.execute(
                                "UPDATE balances SET confirmed_units = confirmed_units - ? WHERE addr = ?",
                                (deduct, addr),
                            )
                            total_reversed += deduct
                        if deduct < amt:
                            short = amt - deduct
                            total_deficit += short
                            deficits.append((addr, short))
                c.execute("DELETE FROM block_allocations WHERE block_id = ?", (block_id,))
                c.execute("DELETE FROM pool_revenue WHERE block_id = ?", (block_id,))
                c.execute(
                    "UPDATE blocks SET status = 'orphaned', settled_at = ? WHERE id = ?",
                    (now, block_id),
                )
                if total_deficit > 0:
                    reason = (
                        f"confirmed block #{block_id} at height {int(row['height'])} reorged out "
                        f"with {total_deficit} units unrecovered; operator reconciliation required"
                    )
                    c.execute(
                        "INSERT INTO pool_halts(reason, created_at) VALUES (?, ?)",
                        (reason[:240], now),
                    )
                c.execute("COMMIT")
                return {"reversed": total_reversed, "deficit": total_deficit, "deficits": deficits}
            except Exception:
                c.execute("ROLLBACK")
                raise

    def mark_block_orphaned(self, block_id: int, now: float):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute(
                    "UPDATE blocks SET status = 'orphaned', settled_at = ? WHERE id = ? AND status = 'pending'",
                    (now, block_id),
                )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def settle_block_pplns(self, block_id: int, fees: int, fee_bps: int,
                           pplns_mult: float, now: float) -> dict:
        """Atomically confirms a pending block and distributes (reward + fees) via PPLNS.

        Conservation invariant:
            sum(miner_credits.values()) + pool_fee == reward + fees
        """
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                row = c.execute(
                    "SELECT * FROM blocks WHERE id = ? AND status = 'pending'", (block_id,)
                ).fetchone()
                if not row:
                    c.execute("ROLLBACK")
                    return {}

                reward = int(row["reward"])
                gross = reward + int(fees)
                pool_fee = (gross * fee_bps) // 10_000
                distributable = gross - pool_fee
                window_target = max(1, int(int(row["diff_work"]) * pplns_mult))
                found_at = float(row["found_at"])
                finder = row["finder_addr"]

                weights = {}
                accum = 0
                cur = c.execute(
                    "SELECT addr, diff FROM shares WHERE ts <= ? ORDER BY id DESC",
                    (found_at,),
                )
                for s in cur:
                    d = int(s["diff"])
                    if accum + d > window_target and accum > 0:
                        take = window_target - accum
                        if take > 0:
                            weights[s["addr"]] = weights.get(s["addr"], 0) + take
                            accum += take
                        break
                    weights[s["addr"]] = weights.get(s["addr"], 0) + d
                    accum += d
                    if accum >= window_target:
                        break

                credits = {}
                if accum == 0:
                    credits[finder] = distributable
                else:
                    assigned = 0
                    for addr, w in weights.items():
                        amt = (distributable * w) // accum
                        if amt > 0:
                            credits[addr] = amt
                            assigned += amt
                    rem = distributable - assigned
                    if rem > 0:
                        recipient = finder if finder in weights else max(weights, key=weights.get)
                        credits[recipient] = credits.get(recipient, 0) + rem

                assert sum(credits.values()) + pool_fee == gross, "PPLNS conservation violated"

                for addr, amt in credits.items():
                    c.execute(
                        """INSERT INTO balances(addr, confirmed_units, last_seen)
                           VALUES (?, ?, ?)
                           ON CONFLICT(addr) DO UPDATE SET
                             confirmed_units = confirmed_units + excluded.confirmed_units""",
                        (addr, amt, now),
                    )
                    c.execute(
                        "INSERT OR REPLACE INTO block_allocations(block_id, addr, amount) VALUES (?, ?, ?)",
                        (block_id, addr, amt),
                    )
                c.execute(
                    "INSERT INTO pool_revenue(block_id, fee_units, created_at) VALUES (?, ?, ?)",
                    (block_id, pool_fee, now),
                )
                c.execute(
                    "UPDATE blocks SET status = 'confirmed', fees = ?, settled_at = ? WHERE id = ?",
                    (int(fees), now, block_id),
                )
                c.execute("COMMIT")
                return {"gross": gross, "pool_fee": pool_fee, "credits": credits}
            except Exception:
                c.execute("ROLLBACK")
                raise

    def blocking_payout(self):
        """Returns any payout in 'sent' or 'halted' state that blocks new signing."""
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM payouts WHERE status IN ('sent', 'halted') ORDER BY id ASC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def next_payable_miners(self, min_payout: int, limit: int = 16) -> list:
        with self.lock:
            rows = self.conn.execute(
                """SELECT addr, confirmed_units FROM balances
                   WHERE confirmed_units >= ?
                   ORDER BY confirmed_units DESC LIMIT ?""",
                (min_payout, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def reserve_payout_batch(self, items: list, pre_key: str, now: float) -> tuple[str, list]:
        """Atomically reserves a batch of (addr, amount, fee_share) under one batch_id."""
        if not items:
            return "", []
        batch_id = f"b{int(now * 1_000_000)}_{os.urandom(4).hex()}"
        ids = []
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                for addr, amount, fee in items:
                    total = amount + fee
                    bal = c.execute(
                        "SELECT confirmed_units FROM balances WHERE addr = ?", (addr,)
                    ).fetchone()
                    if not bal or int(bal["confirmed_units"]) < total:
                        c.execute("ROLLBACK")
                        return "", []
                    c.execute(
                        "UPDATE balances SET confirmed_units = confirmed_units - ? WHERE addr = ?",
                        (total, addr),
                    )
                    cur = c.execute(
                        """INSERT INTO payouts(batch_id, addr, amount, fee, pre_key, status, created_at)
                           VALUES (?, ?, ?, ?, ?, 'sent', ?)""",
                        (batch_id, addr, amount, fee, pre_key, now),
                    )
                    ids.append(cur.lastrowid)
                c.execute("COMMIT")
                return batch_id, ids
            except Exception:
                c.execute("ROLLBACK")
                raise

    def batch_rows(self, payout_row: dict) -> list:
        bid = payout_row.get("batch_id")
        with self.lock:
            if bid:
                return [dict(r) for r in self.conn.execute(
                    "SELECT * FROM payouts WHERE batch_id = ? ORDER BY id ASC", (bid,)
                ).fetchall()]
            return [payout_row]

    def set_batch_tx(self, payout_ids: list, tx_hash: str):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                c.executemany(
                    "UPDATE payouts SET tx_hash = ? WHERE id = ?",
                    [(tx_hash, pid) for pid in payout_ids],
                )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def confirm_batch(self, payout_ids: list, now: float, note: str = ""):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                for pid in payout_ids:
                    row = c.execute(
                        "SELECT addr, amount FROM payouts WHERE id = ? AND status IN ('sent', 'halted')",
                        (pid,),
                    ).fetchone()
                    if row:
                        c.execute(
                            "UPDATE payouts SET status = 'confirmed', confirmed_at = ?, error = ? WHERE id = ?",
                            (now, note[:240] if note else None, pid),
                        )
                        c.execute(
                            "UPDATE balances SET paid_units = paid_units + ? WHERE addr = ?",
                            (int(row["amount"]), row["addr"]),
                        )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def halt_batch(self, payout_ids: list, reason: str):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                c.executemany(
                    "UPDATE payouts SET status = 'halted', error = ? WHERE id = ? AND status = 'sent'",
                    [(reason[:240], pid) for pid in payout_ids],
                )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def fail_batch(self, payout_ids: list, err: str, refund_amount: bool = True, refund_fee: bool = True):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                for pid in payout_ids:
                    row = c.execute(
                        "SELECT addr, amount, fee FROM payouts WHERE id = ? AND status IN ('sent', 'halted')",
                        (pid,),
                    ).fetchone()
                    if row:
                        c.execute(
                            "UPDATE payouts SET status = 'failed', error = ? WHERE id = ?",
                            (err[:240], pid),
                        )
                        back = (int(row["amount"]) if refund_amount else 0) + (int(row["fee"]) if refund_fee else 0)
                        if back > 0:
                            c.execute(
                                "UPDATE balances SET confirmed_units = confirmed_units + ? WHERE addr = ?",
                                (back, row["addr"]),
                            )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def next_payable_miner(self, min_payout: int):
        rows = self.next_payable_miners(min_payout, limit=1)
        return rows[0] if rows else None

    def reserve_payout(self, addr: str, amount: int, fee: int, pre_key: str, now: float) -> int:
        """Atomically deducts (amount + fee) and inserts a 'sent' payout with pre_key."""
        total = amount + fee
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                bal = c.execute(
                    "SELECT confirmed_units FROM balances WHERE addr = ?", (addr,)
                ).fetchone()
                if not bal or int(bal["confirmed_units"]) < total:
                    c.execute("ROLLBACK")
                    return 0
                c.execute(
                    "UPDATE balances SET confirmed_units = confirmed_units - ? WHERE addr = ?",
                    (total, addr),
                )
                cur = c.execute(
                    """INSERT INTO payouts(addr, amount, fee, pre_key, status, created_at)
                       VALUES (?, ?, ?, ?, 'sent', ?)""",
                    (addr, amount, fee, pre_key, now),
                )
                pid = cur.lastrowid
                c.execute("COMMIT")
                return pid
            except Exception:
                c.execute("ROLLBACK")
                raise

    def set_payout_tx(self, payout_id: int, tx_hash: str):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute("UPDATE payouts SET tx_hash = ? WHERE id = ?", (tx_hash, payout_id))
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def confirm_payout(self, payout_id: int, now: float, note: str = ""):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                row = c.execute(
                    "SELECT addr, amount FROM payouts WHERE id = ? AND status IN ('sent', 'halted')",
                    (payout_id,),
                ).fetchone()
                if row:
                    c.execute(
                        "UPDATE payouts SET status = 'confirmed', confirmed_at = ?, error = ? WHERE id = ?",
                        (now, note[:240] if note else None, payout_id),
                    )
                    c.execute(
                        "UPDATE balances SET paid_units = paid_units + ? WHERE addr = ?",
                        (int(row["amount"]), row["addr"]),
                    )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def halt_payout(self, payout_id: int, reason: str):
        """Marks a payout 'halted' without refunding so WOTS state cannot double-pay."""
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                c.execute(
                    "UPDATE payouts SET status = 'halted', error = ? WHERE id = ? AND status = 'sent'",
                    (reason[:240], payout_id),
                )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def fail_payout(self, payout_id: int, err: str, refund_amount: bool = True, refund_fee: bool = True):
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                row = c.execute(
                    "SELECT addr, amount, fee FROM payouts WHERE id = ? AND status IN ('sent', 'halted')",
                    (payout_id,),
                ).fetchone()
                if row:
                    c.execute(
                        "UPDATE payouts SET status = 'failed', error = ? WHERE id = ?",
                        (err[:240], payout_id),
                    )
                    back = (int(row["amount"]) if refund_amount else 0) + (int(row["fee"]) if refund_fee else 0)
                    if back > 0:
                        c.execute(
                            "UPDATE balances SET confirmed_units = confirmed_units + ? WHERE addr = ?",
                            (back, row["addr"]),
                        )
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def prune_old_shares(self, keep_after_ts: float, min_work_window: int = 0, pplns_mult: float = 2.0):
        """Prunes old shares while preserving every pending block's PPLNS window and the active tip window."""
        with self.lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                def sql_window_min_id(max_ts, target_work: int):
                    if target_work <= 0:
                        return None
                    if max_ts is None:
                        row = c.execute(
                            """SELECT id FROM (
                                   SELECT id, SUM(diff) OVER (ORDER BY id DESC) AS cum
                                   FROM shares
                               ) WHERE cum >= ? ORDER BY id DESC LIMIT 1""",
                            (target_work,),
                        ).fetchone()
                    else:
                        row = c.execute(
                            """SELECT id FROM (
                                   SELECT id, SUM(diff) OVER (ORDER BY id DESC) AS cum
                                   FROM shares WHERE ts <= ?
                               ) WHERE cum >= ? ORDER BY id DESC LIMIT 1""",
                            (max_ts, target_work),
                        ).fetchone()
                    # If cumulative work never reaches target_work, keep all shares (id >= 0)
                    return int(row["id"]) if row else 0

                bounds = []
                pend_rows = c.execute(
                    "SELECT found_at, diff_work FROM blocks WHERE status = 'pending'"
                ).fetchall()
                for pb in pend_rows:
                    wt = max(1, int(int(pb["diff_work"]) * pplns_mult))
                    bid = sql_window_min_id(float(pb["found_at"]), wt)
                    if bid is not None:
                        bounds.append(bid)

                if min_work_window > 0:
                    tid = sql_window_min_id(None, min_work_window)
                    if tid is not None:
                        bounds.append(tid)

                min_keep_id = min(bounds) if bounds else None
                if min_keep_id == 0:
                    c.execute("COMMIT")
                    return
                if min_keep_id is not None:
                    c.execute("DELETE FROM shares WHERE ts < ? AND id < ?", (keep_after_ts, min_keep_id))
                else:
                    c.execute("DELETE FROM shares WHERE ts < ?", (keep_after_ts,))
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def hashrate_window(self, seconds: float, addr: str = None) -> float:
        cutoff = time.time() - seconds
        with self.lock:
            if addr:
                row = self.conn.execute(
                    "SELECT COALESCE(SUM(diff), 0) AS s FROM shares WHERE ts >= ? AND addr = ?",
                    (cutoff, addr),
                ).fetchone()
            else:
                row = self.conn.execute(
                    "SELECT COALESCE(SUM(diff), 0) AS s FROM shares WHERE ts >= ?",
                    (cutoff,),
                ).fetchone()
            return float(row["s"]) / seconds if seconds > 0 else 0.0

    def summary_counts(self) -> dict:
        with self.lock:
            blocks = {}
            for r in self.conn.execute("SELECT status, COUNT(*) AS n FROM blocks GROUP BY status"):
                blocks[r["status"]] = int(r["n"])
            rev = self.conn.execute("SELECT COALESCE(SUM(fee_units), 0) AS s FROM pool_revenue").fetchone()["s"]
            paid = self.conn.execute(
                "SELECT COALESCE(SUM(amount), 0) AS s FROM payouts WHERE status = 'confirmed'"
            ).fetchone()["s"]
            unpaid = self.conn.execute(
                "SELECT COALESCE(SUM(confirmed_units), 0) AS s FROM balances"
            ).fetchone()["s"]
            paid_count = self.conn.execute(
                "SELECT COUNT(*) AS n FROM payouts WHERE status IN ('sent', 'confirmed', 'halted')"
            ).fetchone()["n"]
            return {
                "blocks_pending": blocks.get("pending", 0),
                "blocks_confirmed": blocks.get("confirmed", 0),
                "blocks_orphaned": blocks.get("orphaned", 0),
                "pool_fee_units": int(rev),
                "total_paid_units": int(paid),
                "total_unpaid_units": int(unpaid),
                "payout_tx_count": int(paid_count),
                "wots_key_warn": int(paid_count) >= WOTS_KEY_WARN_AT,
            }

    def recent_blocks(self, limit: int = 50):
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT * FROM blocks ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()]

    def recent_payouts(self, limit: int = 50, addr: str = None):
        with self.lock:
            if addr:
                rows = self.conn.execute(
                    "SELECT * FROM payouts WHERE addr = ? ORDER BY id DESC LIMIT ?", (addr, limit)
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM payouts ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def top_miners(self, limit: int = 100):
        with self.lock:
            return [dict(r) for r in self.conn.execute(
                "SELECT * FROM balances ORDER BY last_seen DESC LIMIT ?", (limit,)
            ).fetchall()]

    def miner_balance(self, addr: str):
        with self.lock:
            r = self.conn.execute("SELECT * FROM balances WHERE addr = ?", (addr,)).fetchone()
            return dict(r) if r else None


# ---------------------------------------------------------------------------
# Node HTTP client (matches exact clang/http.c endpoints and JSON schemas)
# ---------------------------------------------------------------------------

class NodeClient:
    def __init__(self, base_url: str, timeout: float = 3.0):
        self.base = base_url.rstrip("/")
        if not self.base.startswith("http://") and not self.base.startswith("https://"):
            self.base = "http://" + self.base
        self.timeout = timeout

    def get_json(self, path: str):
        req = urllib.request.Request(self.base + path, method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def post_text(self, path: str, body: str) -> dict:
        data = body.encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_work(self) -> dict:
        return self.get_json("/work")

    def submit_nonce(self, turn: int, nonc: int) -> dict:
        return self.post_text("/submit", f"{turn}:{nonc:016x}")

    def get_info(self) -> dict:
        return self.get_json("/info")

    def get_block(self, height: int) -> dict:
        return self.get_json(f"/block/{height}")

    def get_tx(self, tx_hash: str) -> dict:
        return self.get_json(f"/tx/{tx_hash}")

    def get_entry(self, addr: str) -> dict:
        return self.get_json(f"/entry/{addr}")

    def get_pool_all(self, max_pages: int = 64) -> list:
        """Paginates /pool?from=K (HTTP_PAGE=32) so no pending tx is missed."""
        all_txs = []
        offset = 0
        for _ in range(max_pages):
            page = self.get_json(f"/pool?from={offset}")
            if not isinstance(page, list) or not page:
                break
            all_txs.extend(page)
            if len(page) < HTTP_PAGE:
                break
            offset += len(page)
        return all_txs


# ---------------------------------------------------------------------------
# Mock node (matches exact clang/http.c JSON schemas for honest testing)
# ---------------------------------------------------------------------------

class MockNodeClient:
    """In-memory Kindelia node matching clang/http.c JSON schemas."""

    def __init__(self, pool_addr: str, mant: int = 1024, expo: int = 4):
        self.lock = threading.Lock()
        self.pool_addr = pool_addr.lower()
        self.mant = mant
        self.expo = expo
        self.turn = 1
        self.height = 0
        self.prev = "0" * 64
        self.blocks = {}
        self.txs = {}
        self.pool_txs = []
        self.entries = {
            self.pool_addr: {
                "addr": self.pool_addr,
                "coin": 100_000_000,
                "kind": "account",
                "key": "a0" * 32,
            }
        }
        self.core = self._make_core()

    def _make_core(self) -> bytes:
        seed = f"mock:{self.height}:{self.prev}:{self.pool_addr}:{self.turn}".encode()
        return hashlib.sha3_256(seed).digest()

    def get_work(self) -> dict:
        with self.lock:
            return {
                "ok": 1,
                "turn": self.turn,
                "height": self.height,
                "prev": self.prev,
                "time": int(time.time()),
                "mine": self.pool_addr,
                "core": self.core.hex(),
                "mant": self.mant,
                "expo": self.expo,
                "reward": block_reward(self.height),
                "txns": 0,
                "stale": 0,
                "bytes": 88,
            }

    def submit_nonce(self, turn: int, nonc: int) -> dict:
        with self.lock:
            if turn != self.turn:
                return {"ok": 0, "why": "stale turn"}
            h = core_hash(self.core, nonc)
            if not diff_meets(self.mant, self.expo, h):
                return {"ok": 0, "why": "insufficient work"}
            h_hex = h.hex()
            self.blocks[self.height] = {
                "height": self.height,
                "hash": h_hex,
                "prev": self.prev,
                "time": int(time.time()),
                "nonc": str(nonc),
                "mine": self.pool_addr,
                "count": 0,
                "bytes": 88,
                "difficulty": float(diff_work(self.mant, self.expo)),
                "reward": block_reward(self.height),
                "bad": 0,
                "line": 1,
                "txns": [],
            }
            self.prev = h_hex
            self.height += 1
            self.turn += 1
            self.core = self._make_core()
            return {"ok": 1, "hash": h_hex, "height": self.height}

    def get_info(self) -> dict:
        """Matches clang/http.c:173-186 exactly (height nested under best)."""
        with self.lock:
            out = {
                "start": 0,
                "level": 14,
                "clock": int(time.time()),
                "blocks": len(self.blocks),
                "book": 0,
                "pool": len(self.pool_txs),
                "peers": 0,
                "mining": 1,
                "mine": self.pool_addr,
            }
            if self.height > 0:
                best_h = self.height - 1
                best_blk = self.blocks.get(best_h, {"height": best_h, "hash": self.prev})
                out["best"] = {
                    "height": best_blk["height"],
                    "hash": best_blk["hash"],
                    "mine": self.pool_addr,
                }
            return out

    def get_block(self, height: int) -> dict:
        with self.lock:
            if height in self.blocks:
                return self.blocks[height]
            raise urllib.error.HTTPError(f"/block/{height}", 404, "not found", {}, None)

    def get_tx(self, tx_hash: str) -> dict:
        with self.lock:
            if tx_hash in self.txs:
                return self.txs[tx_hash]
            raise urllib.error.HTTPError(f"/tx/{tx_hash}", 404, "not found", {}, None)

    def get_entry(self, addr: str) -> dict:
        with self.lock:
            return self.entries.get(addr.lower(), {"addr": addr.lower(), "coin": 0, "kind": "none"})

    def get_pool_all(self, max_pages: int = 64) -> list:
        with self.lock:
            return list(self.pool_txs)


# ---------------------------------------------------------------------------
# Per-IP token-bucket rate limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    def __init__(self, rate: float, burst: float):
        self.rate = rate
        self.burst = burst
        self.buckets = {}  # ip -> [tokens, last_ts]
        self.last_gc = time.time()

    def allow(self, ip: str, now: float, cost: float = 1.0) -> bool:
        if now - self.last_gc > 60.0:
            cutoff = now - 120.0
            self.buckets = {k: v for k, v in self.buckets.items() if v[1] >= cutoff}
            self.last_gc = now
        b = self.buckets.get(ip)
        if b is None:
            tokens = self.burst - cost
            if tokens < 0:
                return False
            self.buckets[ip] = [tokens, now]
            return True
        tokens = min(self.burst, b[0] + (now - b[1]) * self.rate)
        b[1] = now
        if tokens < cost:
            b[0] = tokens
            return False
        b[0] = tokens - cost
        return True


# ---------------------------------------------------------------------------
# Worker & Job state
# ---------------------------------------------------------------------------

class Job:
    __slots__ = (
        "job_id", "turn", "height", "prev", "core", "mant", "expo",
        "block_diff_work", "reward", "created_at", "seen_nonces",
    )

    def __init__(self, job_id: int, w: dict, now: float):
        self.job_id = job_id
        self.turn = int(w["turn"])
        self.height = int(w["height"])
        self.prev = w["prev"]
        self.core = bytes.fromhex(w["core"])
        self.mant = int(w["mant"])
        self.expo = int(w["expo"])
        self.block_diff_work = diff_work(self.mant, self.expo)
        self.reward = int(w["reward"])
        self.created_at = now
        self.seen_nonces = set()


class Worker:
    __slots__ = (
        "endpoint", "addr", "tag", "nonce_prefix", "share_diff",
        "prev_share_diff", "diff_changed_at",
        "connected_at", "last_seen", "share_times", "accepted", "stale", "invalid",
        "verified",
    )

    def __init__(self, endpoint, addr: str, tag: str, nonce_prefix: int, init_diff: int, now: float):
        self.endpoint = endpoint
        self.addr = addr
        self.tag = tag
        self.nonce_prefix = nonce_prefix
        self.share_diff = init_diff
        self.prev_share_diff = init_diff
        self.diff_changed_at = 0.0
        self.connected_at = now
        self.last_seen = now
        self.share_times = deque(maxlen=VARDIFF_WINDOW)
        self.accepted = 0
        self.stale = 0
        self.invalid = 0
        self.verified = False

    def adjust_vardiff(self, now: float, min_diff: int, max_diff: int):
        """Proportional vardiff (0.25x..16x per step) with prev_share_diff grace for in-flight GPU batches."""
        self.share_times.append(now)
        if len(self.share_times) < 3:
            return
        elapsed = self.share_times[-1] - self.share_times[0]
        if elapsed <= 0:
            new_diff = min(max_diff, max(min_diff, int(self.share_diff * 16)))
            if new_diff != self.share_diff:
                self.prev_share_diff = self.share_diff
                self.diff_changed_at = now
                self.share_diff = new_diff
            self.share_times.clear()
            return
        avg_dt = elapsed / (len(self.share_times) - 1)
        ratio = VARDIFF_TARGET_SEC / avg_dt
        if ratio > 1.5 or ratio < 0.6:
            factor = max(0.25, min(16.0, ratio))
            new_diff = min(max_diff, max(min_diff, max(1, int(self.share_diff * factor))))
            if new_diff != self.share_diff:
                self.prev_share_diff = self.share_diff
                self.diff_changed_at = now
                self.share_diff = new_diff
            self.share_times.clear()


# ---------------------------------------------------------------------------
# Pool Core (UDP dispatcher + batched flusher + node poller + maturity/payout)
# ---------------------------------------------------------------------------

class KindPool:
    def __init__(self, args, node, ledger: Ledger):
        self.args = args
        self.node = node
        self.ledger = ledger
        self.stop_event = threading.Event()
        self.lock = threading.RLock()

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((args.udp_host, args.udp_port))
        self.sock.settimeout(0.25)
        self.udp_port = self.sock.getsockname()[1]

        self.next_job_id = 1
        self.next_prefix = 1
        self.current_job = None
        self.jobs = {}          # job_id -> Job
        self.job_order = deque(maxlen=JOB_HISTORY)
        self.workers = {}       # (ip, port) -> Worker

        # Share batch buffer (keeps disk fsync completely off _udp_loop)
        self.share_buf_lock = threading.Lock()
        self.share_buf = []

        # Per-IP DoS protection
        self.pkt_limiter = RateLimiter(rate=float(args.max_pps_per_ip), burst=float(args.max_pps_per_ip * 2))
        self.hello_limiter = RateLimiter(rate=4.0, burst=8.0)

        self.node_online = False
        self.node_error = ""
        self.pool_addr = ""
        self.payout_halted = False
        self.payout_halt_reason = ""
        self.started_at = time.time()
        self.last_work_turn = -1
        self.last_work_core = b""
        self.dropped_packets = 0
        self.share_flush_errors = 0

        # Check if a prior run left a halted payout or durable reorg halt in DB
        halt = self.ledger.active_halt()
        if halt:
            self.payout_halted = True
            self.payout_halt_reason = halt["reason"]
        blk = self.ledger.blocking_payout()
        if blk and blk["status"] == "halted":
            self.payout_halted = True
            self.payout_halt_reason = blk.get("error") or f"payout #{blk['id']} halted"

        self.threads = []

    def start(self):
        targets = [
            ("udp-loop", self._udp_loop),
            ("share-flusher", self._share_flush_loop),
            ("work-poller", self._work_poll_loop),
            ("maturity-loop", self._maturity_loop),
            ("payout-loop", self._payout_loop),
        ]
        for name, fn in targets:
            t = threading.Thread(target=fn, name=name, daemon=True)
            t.start()
            self.threads.append(t)

    def stop(self):
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        for t in self.threads:
            t.join(timeout=2.0)
        self.flush_shares()

    def _enqueue_share(self, ts: float, addr: str, worker: str, job_id: int, diff: int, kind: int):
        should_flush = False
        with self.share_buf_lock:
            self.share_buf.append((ts, addr, worker, job_id, diff, kind))
            if len(self.share_buf) >= SHARE_FLUSH_BATCH:
                should_flush = True
        if should_flush:
            self.flush_shares()

    def flush_shares(self):
        with self.share_buf_lock:
            if not self.share_buf:
                return
            batch = self.share_buf
            self.share_buf = []
        try:
            self.ledger.record_shares_batch(batch)
        except Exception:
            with self.share_buf_lock:
                self.share_buf = batch + self.share_buf
                self.share_flush_errors += 1
            raise

    def _share_flush_loop(self):
        while not self.stop_event.is_set():
            self.stop_event.wait(SHARE_FLUSH_INTERVAL_SEC)
            try:
                self.flush_shares()
            except Exception as e:
                print(f"[pool] share flush error (retained for retry): {e}", file=sys.stderr)

    def _pack_job(self, job: Job, worker: Worker) -> bytes:
        s_diff = min(worker.share_diff, max(1, job.block_diff_work))
        return struct.pack(
            FMT_JOB,
            MAGIC, MSG_JOB, 0,
            job.job_id,
            job.core,
            worker.nonce_prefix,
            s_diff,
            job.mant,
            job.expo,
        )

    def _send_ack(self, endpoint, status: int, job_id: int, next_diff: int, accepted: int):
        pkt = struct.pack(
            FMT_ACK,
            MAGIC, MSG_ACK, status & 0xFF,
            job_id & 0xFFFFFFFF,
            next_diff & 0xFFFFFFFFFFFFFFFF,
            accepted & 0xFFFFFFFF,
        )
        try:
            self.sock.sendto(pkt, endpoint)
        except OSError:
            pass

    def _evict_dead_workers_locked(self, now: float):
        dead = [
            ep for ep, w in self.workers.items()
            if now - w.last_seen > (WORKER_TIMEOUT_SEC if w.verified else 15.0)
        ]
        for ep in dead:
            del self.workers[ep]

    def _broadcast_job(self, job: Job):
        with self.lock:
            self._evict_dead_workers_locked(time.time())
            # Only push unsolicited job updates to workers that proved return-path reachability
            targets = [w for w in self.workers.values() if w.verified]
        for w in targets:
            try:
                self.sock.sendto(self._pack_job(job, w), w.endpoint)
            except OSError:
                pass

    def _install_work(self, w: dict):
        if not w.get("ok"):
            return
        turn = int(w["turn"])
        core = bytes.fromhex(w["core"])
        now = time.time()
        with self.lock:
            self.node_online = True
            self.node_error = ""
            if w.get("mine"):
                self.pool_addr = w["mine"].lower()
            if turn == self.last_work_turn and core == self.last_work_core:
                return
            self.last_work_turn = turn
            self.last_work_core = core
            job_id = self.next_job_id
            self.next_job_id = (self.next_job_id + 1) & 0xFFFFFFFF
            if self.next_job_id == 0:
                self.next_job_id = 1
            job = Job(job_id, w, now)
            if len(self.job_order) == self.job_order.maxlen:
                evict = self.job_order[0]
                self.jobs.pop(evict, None)
            self.job_order.append(job_id)
            self.jobs[job_id] = job
            self.current_job = job
        self._broadcast_job(job)

    def _work_poll_loop(self):
        interval = max(0.05, self.args.poll_ms / 1000.0)
        while not self.stop_event.is_set():
            try:
                w = self.node.get_work()
                if w.get("ok"):
                    self._install_work(w)
                else:
                    with self.lock:
                        self.node_online = True
                        self.node_error = w.get("why", "node not mining")
            except Exception as e:
                with self.lock:
                    self.node_online = False
                    self.node_error = str(e)
            self.stop_event.wait(interval)

    def _udp_loop(self):
        while not self.stop_event.is_set():
            try:
                data, endpoint = self.sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            now = time.time()
            ip = endpoint[0]
            if not self.pkt_limiter.allow(ip, now):
                self.dropped_packets += 1
                continue
            if len(data) < 4 or data[:2] != MAGIC:
                self.dropped_packets += 1
                continue
            msg_type = data[2]
            if msg_type == MSG_HELLO:
                self._handle_hello(data, endpoint, now)
            elif msg_type == MSG_SHARE:
                self._handle_share(data, endpoint, now)
            elif msg_type == MSG_KEEPALIVE:
                self._handle_keepalive(data, endpoint, now)
            else:
                self.dropped_packets += 1

    def _handle_hello(self, data: bytes, endpoint, now: float):
        if len(data) != struct.calcsize(FMT_HELLO):
            return
        ip = endpoint[0]
        if not self.hello_limiter.allow(ip, now):
            self.dropped_packets += 1
            return
        _, _, ver_flags, addr_bytes, tag_bytes = struct.unpack(FMT_HELLO, data)
        ver = ver_flags & 0x03
        diff_hint_exp = (ver_flags >> 2) & 0x3F  # optional 2^k starting diff hint for GPUs
        if ver != PROTO_VER:
            return
        addr = normalize_addr(addr_bytes.hex())
        if not addr:
            return
        tag = tag_bytes.rstrip(b"\x00").decode("ascii", errors="replace").strip() or "worker"
        tag = re.sub(r"[^a-zA-Z0-9._-]", "", tag)[:16] or "worker"

        with self.lock:
            w = self.workers.get(endpoint)
            if w and w.addr == addr and w.tag == tag:
                w.last_seen = now
            else:
                self._evict_dead_workers_locked(now)
                if endpoint not in self.workers:
                    if len(self.workers) >= self.args.max_workers:
                        # Evict oldest unverified HELLO slot before rejecting new miners
                        unverified = [
                            (w.connected_at, ep) for ep, w in self.workers.items() if not w.verified
                        ]
                        if unverified:
                            unverified.sort()
                            del self.workers[unverified[0][1]]
                        else:
                            self.dropped_packets += 1
                            return
                    ip_count = sum(1 for ep in self.workers if ep[0] == ip)
                    if ip_count >= self.args.max_workers_per_ip:
                        self.dropped_packets += 1
                        return
                # 16-bit prefix leaves 48 bits (281T nonces/job) per worker for GPU rigs
                prefix = self.next_prefix
                self.next_prefix = (self.next_prefix + 1) & 0xFFFF
                if self.next_prefix == 0:
                    self.next_prefix = 1
                init_diff = (1 << min(diff_hint_exp, 50)) if diff_hint_exp else self.args.init_diff
                if self.current_job:
                    init_diff = min(init_diff, max(1, self.current_job.block_diff_work))
                w = Worker(endpoint, addr, tag, prefix, max(self.args.min_diff, init_diff), now)
                self.workers[endpoint] = w
            job = self.current_job

        if job:
            try:
                self.sock.sendto(self._pack_job(job, w), endpoint)
            except OSError:
                pass

    def _handle_keepalive(self, data: bytes, endpoint, now: float):
        """Replies with a 4-byte pong (1:1 size, zero UDP amplification)."""
        if len(data) != struct.calcsize(FMT_KEEPALIVE):
            return
        with self.lock:
            w = self.workers.get(endpoint)
            if w:
                w.last_seen = now
        if w:
            try:
                self.sock.sendto(struct.pack(FMT_KEEPALIVE, MAGIC, MSG_KEEPALIVE, 0), endpoint)
            except OSError:
                pass

    def _handle_share(self, data: bytes, endpoint, now: float):
        if len(data) != struct.calcsize(FMT_SHARE):
            return
        _, _, _, job_id, nonc = struct.unpack(FMT_SHARE, data)
        with self.lock:
            w = self.workers.get(endpoint)
            if not w:
                self._send_ack(endpoint, ACK_UNKNOWN, job_id, self.args.init_diff, 0)
                return
            w.last_seen = now
            job = self.jobs.get(job_id)
            cur = self.current_job

        if not job:
            w.stale += 1
            self._enqueue_share(now, w.addr, w.tag, job_id, 0, 1)
            self._send_ack(endpoint, ACK_STALE, job_id, w.share_diff, w.accepted)
            return

        is_current = cur is not None and job.job_id == cur.job_id
        if not is_current and (now - job.created_at) > STALE_GRACE_SEC:
            w.stale += 1
            self._enqueue_share(now, w.addr, w.tag, job_id, 0, 1)
            self._send_ack(endpoint, ACK_STALE, job_id, w.share_diff, w.accepted)
            return

        with self.lock:
            if nonc in job.seen_nonces:
                w.invalid += 1
                self._enqueue_share(now, w.addr, w.tag, job_id, 0, 2)
                self._send_ack(endpoint, ACK_DUP, job_id, w.share_diff, w.accepted)
                return

        digest = core_hash(job.core, nonc)
        effective_share_diff = min(w.share_diff, max(1, job.block_diff_work))
        meets_block = diff_meets(job.mant, job.expo, digest)
        credited_diff = effective_share_diff
        if not meets_block and not share_meets(effective_share_diff, digest):
            # Allow in-flight GPU shares computed just before a vardiff increase (2s grace)
            prev_diff = min(w.prev_share_diff, max(1, job.block_diff_work))
            if (now - w.diff_changed_at) <= 2.0 and prev_diff < effective_share_diff and share_meets(prev_diff, digest):
                credited_diff = prev_diff
            else:
                w.invalid += 1
                self._enqueue_share(now, w.addr, w.tag, job_id, 0, 2)
                self._send_ack(endpoint, ACK_LOW_DIFF, job_id, w.share_diff, w.accepted)
                return

        with self.lock:
            if nonc in job.seen_nonces:
                w.invalid += 1
                self._enqueue_share(now, w.addr, w.tag, job_id, 0, 2)
                self._send_ack(endpoint, ACK_DUP, job_id, w.share_diff, w.accepted)
                return
            job.seen_nonces.add(nonc)
            w.verified = True

        w.accepted += 1
        self._enqueue_share(now, w.addr, w.tag, job_id, credited_diff, 0)
        w.adjust_vardiff(now, self.args.min_diff, max(self.args.min_diff, job.block_diff_work))

        status = ACK_OK
        if meets_block and is_current:
            try:
                res = self.node.submit_nonce(job.turn, nonc)
                if res.get("ok"):
                    status = ACK_BLOCK
                    b_hash = res.get("hash", digest.hex())
                    self.flush_shares()
                    self.ledger.record_block(
                        job.height, b_hash, job.turn, w.addr, w.tag,
                        job.reward, 0, job.block_diff_work, now,
                    )
                    try:
                        nxt = self.node.get_work()
                        if nxt.get("ok"):
                            self._install_work(nxt)
                    except Exception:
                        pass
            except Exception:
                pass

        self._send_ack(endpoint, status, job_id, w.share_diff, w.accepted)

    def _maturity_loop(self):
        while not self.stop_event.is_set():
            self.stop_event.wait(self.args.maturity_poll_sec)
            if self.stop_event.is_set():
                break
            self.check_maturity_once()

    def check_maturity_once(self):
        """Checks all pending blocks against the canonical chain and settles matured ones."""
        self.flush_shares()
        try:
            info = self.node.get_info()
            tip_height = info_tip_height(info)
        except Exception:
            return
        if tip_height < 0:
            return
        now = time.time()
        for b in self.ledger.pending_blocks():
            h = int(b["height"])
            if tip_height - h < self.args.maturity_blocks:
                continue
            try:
                canon = self.node.get_block(h)
            except Exception:
                continue
            canon_hash = str(canon.get("hash", "")).lower()
            if canon_hash == str(b["hash"]).lower():
                fees = sum(int(t.get("fees", 0)) for t in canon.get("txns", []))
                self.ledger.settle_block_pplns(
                    int(b["id"]), fees, self.args.fee_bps, self.args.pplns_mult, now
                )
            else:
                self.ledger.mark_block_orphaned(int(b["id"]), now)

        # Re-check recently confirmed blocks against deeper reorgs and reverse if replaced
        reorg_min_h = max(0, tip_height - max(256, self.args.maturity_blocks * 4))
        for b in self.ledger.confirmed_blocks_since(reorg_min_h):
            h = int(b["height"])
            try:
                canon = self.node.get_block(h)
            except Exception:
                continue
            canon_hash = str(canon.get("hash", "")).lower()
            if canon_hash and canon_hash != str(b["hash"]).lower():
                rev = self.ledger.reverse_confirmed_block(int(b["id"]), now)
                if rev["deficit"] > 0:
                    with self.lock:
                        self.payout_halted = True
                        self.payout_halt_reason = (
                            f"confirmed block #{b['id']} at height {h} reorged out with "
                            f"{rev['deficit']} units already paid out; operator reconciliation required"
                        )

        with self.lock:
            cur_work = self.current_job.block_diff_work if self.current_job else 0
        min_work_win = int(cur_work * self.args.pplns_mult) if cur_work > 0 else 0
        self.ledger.prune_old_shares(
            now - 86400.0, min_work_window=min_work_win, pplns_mult=self.args.pplns_mult
        )

    def _payout_loop(self):
        while not self.stop_event.is_set():
            self.stop_event.wait(self.args.payout_interval_sec)
            if self.stop_event.is_set():
                break
            self.run_payout_tick()

    def _halt_payouts(self, payout_ids: list, reason: str):
        self.ledger.halt_batch(payout_ids, reason)
        with self.lock:
            self.payout_halted = True
            self.payout_halt_reason = reason

    def run_payout_tick(self):
        """WOTS-safe sequential payout tick with multi-Send NanoBend batching.

        Batches up to --payout-batch-size account payouts into 1 WOTS tx via
        `kindelia run` (skipping contracts in multi-Send batches so a reverting
        contract cannot roll back other miners). Never auto-refunds ambiguous
        'sent' payouts; verifies on-chain WOTS key rotation past KEEP.
        """
        now = time.time()
        halt = self.ledger.active_halt()
        if halt:
            with self.lock:
                self.payout_halted = True
                self.payout_halt_reason = halt["reason"]
            return
        with self.lock:
            if self.payout_halted:
                return
        inflight = self.ledger.blocking_payout()
        if inflight:
            rows = self.ledger.batch_rows(inflight)
            pids = [int(r["id"]) for r in rows]
            if inflight["status"] == "halted":
                with self.lock:
                    self.payout_halted = True
                    self.payout_halt_reason = inflight.get("error") or f"payout #{pids[0]} halted"
                return

            tx_hash = inflight.get("tx_hash")
            pre_key = (inflight.get("pre_key") or "").lower()

            cur_key = ""
            if self.pool_addr:
                try:
                    entry = self.node.get_entry(self.pool_addr)
                    if entry.get("kind") == "account":
                        cur_key = str(entry.get("key", "")).lower()
                except Exception:
                    pass
            key_rotated = bool(pre_key and cur_key and cur_key != pre_key)

            if tx_hash:
                try:
                    # Fetch tip_h BEFORE get_tx so a reorg cannot compare a stale h
                    # from an orphaned fork against a newer tip_h.
                    tip_h = info_tip_height(self.node.get_info())
                    tx = self.node.get_tx(tx_hash)
                    h = int(tx.get("height", -1))
                    raw_why = tx.get("why")
                    if h >= 0 and raw_why == "":
                        if tip_h >= h and (tip_h - h) >= self.args.payout_confirmations:
                            self.ledger.confirm_batch(pids, now)
                    elif h >= 0 and isinstance(raw_why, str) and raw_why != "":
                        # Never auto-refund an on-chain failed tx: kindelia.c keeps it in
                        # .sent and would replay it alongside a retry tx after a reorg.
                        self._halt_payouts(
                            pids,
                            f"payout batch {pids[0]} failed on-chain at height {h}: {raw_why}; inspect .sent",
                        )
                    elif h >= 0 and raw_why is None:
                        # Fail closed when execution outcome 'why' is absent (e.g. historical proxy past KEEP).
                        if tip_h >= h and (tip_h - h) >= self.args.payout_confirmations:
                            self._halt_payouts(
                                pids,
                                f"payout batch {pids[0]} at height {h} lacks execution receipt 'why'; inspect chain & .sent",
                            )
                    return
                except urllib.error.HTTPError as e:
                    if e.code == 404:
                        if key_rotated:
                            # SPEC.md §7: failed txs also rotate key := next, so key rotation
                            # without a /tx receipt cannot prove miners were paid. Fail closed.
                            self._halt_payouts(
                                pids,
                                f"payout batch {pids[0]} tx missing from /tx (404) while WOTS key rotated; inspect chain & .sent",
                            )
                            return
                        if (now - float(inflight["created_at"])) > 180.0:
                            self._halt_payouts(
                                pids,
                                f"payout batch {pids[0]} tx missing from /tx and key unchanged after 180s; inspect .sent",
                            )
                    return
                except Exception:
                    return
            else:
                if key_rotated:
                    # SPEC.md §7: key rotation without a recorded tx_hash cannot distinguish
                    # a succeeded payout from a failed tx that burned fees and reverted Sends.
                    self._halt_payouts(
                        pids,
                        f"payout batch {pids[0]} has no tx_hash while WOTS key rotated; inspect chain & .sent",
                    )
                    return
                if (now - float(inflight["created_at"])) > 120.0:
                    self._halt_payouts(pids, f"payout batch {pids[0]} has no tx_hash after 120s; inspect .sent")
                return

        if self.args.payout_dry_run or not self.args.wallet or not self.pool_addr:
            return

        try:
            entry = self.node.get_entry(self.pool_addr)
        except Exception:
            return
        if entry.get("kind") != "account":
            return
        pre_key = str(entry.get("key", "")).lower()
        pool_coin = int(entry.get("coin", 0))
        if not pre_key:
            return

        try:
            for ptx in self.node.get_pool_all():
                if str(ptx.get("from", "")).lower() == self.pool_addr:
                    return
        except Exception:
            return

        batch_limit = max(1, min(32, self.args.payout_batch_size))
        min_req = self.args.min_payout + self.args.payout_fee
        candidates = self.ledger.next_payable_miners(min_req, limit=batch_limit)
        if not candidates:
            return

        # Separate non-contract accounts (safe for multi-Send batching) from contracts (solo only)
        selected = []
        new_accounts = 0
        total_out = 0
        tx_fee = self.args.payout_fee
        for m in candidates:
            addr = m["addr"]
            try:
                re_entry = self.node.get_entry(addr)
                rkind = re_entry.get("kind", "none")
            except Exception:
                continue
            if rkind == "contract":
                if not selected:
                    selected.append((addr, int(m["confirmed_units"]), "contract"))
                    break
                continue
            if total_out + int(m["confirmed_units"]) > pool_coin:
                continue
            selected.append((addr, int(m["confirmed_units"]), rkind))
            total_out += int(m["confirmed_units"])
            if rkind == "none":
                new_accounts += 1

        if not selected:
            return

        # Split the single transaction fee evenly across batch members (exact conservation)
        n = len(selected)
        base_fee = tx_fee // n
        rem_fee = tx_fee - base_fee * n
        items = []
        for idx, (addr, gross_bal, _) in enumerate(selected):
            f_share = base_fee + (1 if idx < rem_fee else 0)
            amt = gross_bal - f_share
            if amt > 0:
                items.append((addr, amt, f_share))
        if not items or sum(a + f for _, a, f in items) > pool_coin:
            return

        batch_id, pids = self.ledger.reserve_payout_batch(items, pre_key, now)
        if not pids:
            return

        tmp_nb = None
        try:
            if len(items) == 1:
                addr, amt, _ = items[0]
                ki_str = f"{amt // UNITS}.{amt % UNITS:06d}".rstrip("0").rstrip(".")
                cmd = [
                    self.args.kindelia_bin, "send", addr, ki_str,
                    "--wallet", self.args.wallet,
                    "--node", self.args.node,
                    "--fee", str(tx_fee),
                ]
            else:
                body = build_batch_send_nb([(a, amt) for a, amt, _ in items])
                body_bytes = body.encode("utf-8")
                req_size = TX_BYTES + len(body_bytes) + 16 * new_accounts * SIZE_USER
                req_work = min(BLOCK_WORK, max(4_194_304, len(items) * 1_500_000))
                if req_size > BLOCK_SIZE:
                    self.ledger.fail_batch(pids, "batch exceeds BLOCK_SIZE", refund_amount=True, refund_fee=True)
                    return
                tmp_nb = os.path.join(os.path.dirname(os.path.abspath(self.ledger.db_path)), f"{batch_id}.nb")
                with open(tmp_nb, "w", encoding="utf-8") as f:
                    f.write(body)
                cmd = [
                    self.args.kindelia_bin, "run", tmp_nb,
                    "--wallet", self.args.wallet,
                    "--node", self.args.node,
                    "--fee", str(tx_fee),
                    "--size", str(req_size),
                    "--work", str(req_work),
                ]

            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
            m = re.search(r"\bsent\s+([0-9a-fA-F]{64})\b", out)
            if proc.returncode == 0 and m:
                self.ledger.set_batch_tx(pids, m.group(1).lower())
            elif "nothing was sent" in out or "has no coin yet" in out:
                self.ledger.fail_batch(pids, f"pre-sign failure: {out.strip()}",
                                       refund_amount=True, refund_fee=True)
            else:
                self._halt_payouts(pids, f"send exit {proc.returncode}: {out.strip()}")
        except Exception as e:
            self._halt_payouts(pids, f"send exception: {e}")
        finally:
            if tmp_nb and os.path.exists(tmp_nb):
                try:
                    os.remove(tmp_nb)
                except OSError:
                    pass

    def active_workers_snapshot(self) -> list:
        now = time.time()
        with self.lock:
            out = []
            for w in self.workers.values():
                if now - w.last_seen <= WORKER_TIMEOUT_SEC:
                    out.append({
                        "addr": w.addr,
                        "worker": w.tag,
                        "share_diff": w.share_diff,
                        "accepted": w.accepted,
                        "stale": w.stale,
                        "invalid": w.invalid,
                        "last_seen": w.last_seen,
                    })
            return out

    def stats_snapshot(self) -> dict:
        now = time.time()
        workers = self.active_workers_snapshot()
        miners = {w["addr"] for w in workers}
        counts = self.ledger.summary_counts()
        settled = counts["blocks_confirmed"] + counts["blocks_orphaned"]
        orphan_rate = (counts["blocks_orphaned"] / settled) if settled > 0 else 0.0
        with self.lock:
            job = self.current_job
            node_online = self.node_online
            node_error = self.node_error
            pool_addr = self.pool_addr
            halted = self.payout_halted
            halt_reason = self.payout_halt_reason
        return {
            "pool_name": self.args.name,
            "pool_addr": pool_addr,
            "udp_port": self.udp_port,
            "connect_host": self.args.public_host,
            "explorer_url": self.args.explorer_url.rstrip("/"),
            "node_online": node_online,
            "node_error": node_error,
            "uptime_sec": int(now - self.started_at),
            "height": job.height if job else 0,
            "net_diff": job.block_diff_work if job else 0,
            "reward_units": job.reward if job else 0,
            "hashrate_1m": self.ledger.hashrate_window(60.0),
            "hashrate_15m": self.ledger.hashrate_window(900.0),
            "hashrate_1h": self.ledger.hashrate_window(3600.0),
            "active_workers": len(workers),
            "active_miners": len(miners),
            "fee_bps": self.args.fee_bps,
            "maturity_blocks": self.args.maturity_blocks,
            "min_payout_units": self.args.min_payout,
            "payout_fee_units": self.args.payout_fee,
            "payout_dry_run": bool(self.args.payout_dry_run or not self.args.wallet),
            "payout_halted": halted,
            "payout_halt_reason": halt_reason,
            "dropped_packets": self.dropped_packets,
            "orphan_rate": orphan_rate,
            **counts,
        }


# ---------------------------------------------------------------------------
# HTTP API & Dashboard Server
# ---------------------------------------------------------------------------

def make_http_handler(pool: KindPool, html_bytes: bytes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send(self, code: int, ctype: str, body: bytes, cors: bool = False):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            if cors:
                self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj, cors: bool = False):
            self._send(code, "application/json; charset=utf-8",
                       json.dumps(obj, separators=(",", ":")).encode("utf-8"), cors=cors)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8", html_bytes)
            elif path == "/health":
                st = pool.stats_snapshot()
                self._json(200, {
                    "ok": not st["payout_halted"],
                    "node_online": st["node_online"],
                    "payout_halted": st["payout_halted"],
                    "wots_key_warn": st["wots_key_warn"],
                    "height": st["height"],
                    "workers": st["active_workers"],
                }, cors=True)
            elif path == "/api/stats":
                self._json(200, pool.stats_snapshot(), cors=True)
            elif path == "/api/blocks":
                self._json(200, {"blocks": pool.ledger.recent_blocks(50)}, cors=True)
            elif path == "/api/payouts":
                self._json(200, {"payouts": pool.ledger.recent_payouts(50)}, cors=True)
            elif path == "/api/miners":
                workers = pool.active_workers_snapshot()
                by_addr = {}
                for w in workers:
                    by_addr.setdefault(w["addr"], []).append(w)
                rows = pool.ledger.top_miners(100)
                for r in rows:
                    a = r["addr"]
                    r["hashrate_15m"] = pool.ledger.hashrate_window(900.0, a)
                    r["active_workers"] = len(by_addr.get(a, []))
                self._json(200, {"miners": rows}, cors=True)
            elif path.startswith("/api/miner/"):
                addr = normalize_addr(path[len("/api/miner/"):])
                if not addr:
                    self._json(400, {"error": "invalid address: expected 64 hex chars"}, cors=True)
                    return
                bal = pool.ledger.miner_balance(addr) or {
                    "addr": addr, "confirmed_units": 0, "paid_units": 0,
                    "shares_accepted": 0, "shares_stale": 0, "shares_invalid": 0,
                    "blocks_found": 0, "last_seen": 0,
                }
                workers = [w for w in pool.active_workers_snapshot() if w["addr"] == addr]
                self._json(200, {
                    "miner": bal,
                    "hashrate_1m": pool.ledger.hashrate_window(60.0, addr),
                    "hashrate_15m": pool.ledger.hashrate_window(900.0, addr),
                    "workers": workers,
                    "payouts": pool.ledger.recent_payouts(30, addr=addr),
                }, cors=True)
            else:
                self._json(404, {"error": "not found"})

    return Handler


def build_arg_parser():
    p = argparse.ArgumentParser(description="Kindelia PPLNS mining pool server")
    p.add_argument("--name", default="Kind Pool", help="pool display name")
    p.add_argument("--node", default="127.0.0.1:8420", help="local patched kindelia node HTTP host:port")
    p.add_argument("--udp-host", default="0.0.0.0", help="UDP bind address for miners")
    p.add_argument("--udp-port", type=int, default=42010, help="UDP port for miners")
    p.add_argument("--http-host", default="127.0.0.1", help="HTTP bind address for dashboard/API")
    p.add_argument("--http-port", type=int, default=8425, help="HTTP port for dashboard/API")
    p.add_argument("--public-host", default="udp.kindeliapool.com", help="UDP host shown in miner connect command")
    p.add_argument("--explorer-url", default="https://kindeliascan.com", help="explorer base URL for block/tx links")
    p.add_argument("--db", default=os.path.join(HERE, "pool.db"), help="SQLite ledger path")
    p.add_argument("--fee-bps", type=int, default=100, help="pool fee in basis points (100 = 1.00%%)")
    p.add_argument("--pplns-mult", type=float, default=2.0, help="PPLNS window as multiple of block diff")
    p.add_argument("--maturity-blocks", type=int, default=60, help="blocks required before settling reward")
    p.add_argument("--min-diff", type=int, default=1024, help="minimum share difficulty")
    p.add_argument("--init-diff", type=int, default=65536, help="initial share difficulty")
    p.add_argument("--min-payout", type=int, default=1_000_000, help="minimum payout in units (1 Ki = 1000000)")
    p.add_argument("--payout-fee", type=int, default=1000, help="tx fee in units per payout")
    p.add_argument("--payout-batch-size", type=int, default=16, help="max miners batched per multi-Send NanoBend tx")
    p.add_argument("--payout-confirmations", type=int, default=12, help="blocks required before finalizing a payout tx (< KEEP=256)")
    p.add_argument("--payout-interval-sec", type=float, default=30.0, help="seconds between payout ticks")
    p.add_argument("--maturity-poll-sec", type=float, default=5.0, help="seconds between maturity checks")
    p.add_argument("--poll-ms", type=int, default=100, help="node /work poll interval in ms")
    p.add_argument("--max-pps-per-ip", type=int, default=60, help="max UDP packets/sec per IP")
    p.add_argument("--max-workers-per-ip", type=int, default=32, help="max concurrent workers per IP")
    p.add_argument("--max-workers", type=int, default=4096, help="max total concurrent workers")
    p.add_argument("--wallet", default="", help="path to pool wallet.key for live payouts")
    p.add_argument("--kindelia-bin", default="kindelia", help="path to kindelia binary for payouts")
    p.add_argument("--payout-dry-run", action="store_true", help="disable live kindelia send payouts")
    p.add_argument("--mock-node", action="store_true", help="run against built-in mock node for local testing")
    p.add_argument("--mock-expo", type=int, default=4, help="mock node difficulty exponent")
    return p


def main():
    args = build_arg_parser().parse_args()
    if args.fee_bps < 0 or args.fee_bps > 5000:
        sys.exit("error: --fee-bps must be between 0 and 5000")
    if args.min_diff < 1 or args.init_diff < args.min_diff:
        sys.exit("error: --init-diff must be >= --min-diff >= 1")
    if args.payout_confirmations < 1 or args.payout_confirmations >= 256:
        sys.exit("error: --payout-confirmations must be between 1 and 255 (< KEEP)")

    html_path = os.path.join(HERE, "pool.html")
    if os.path.exists(html_path):
        with open(html_path, "rb") as f:
            html_bytes = f.read()
    else:
        html_bytes = b"<h1>Kind Pool</h1>"

    ledger = Ledger(args.db)
    if args.mock_node:
        node = MockNodeClient("11" * 32, mant=1024, expo=args.mock_expo)
    else:
        node = NodeClient(args.node)

    pool = KindPool(args, node, ledger)
    pool.start()

    httpd = ThreadingHTTPServer((args.http_host, args.http_port), make_http_handler(pool, html_bytes))

    def shutdown(*_):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown)

    print(
        f"{args.name} listening: UDP {args.udp_host}:{pool.udp_port}, "
        f"HTTP http://{args.http_host}:{args.http_port}/ "
        f"(fee {args.fee_bps / 100:.2f}%, maturity {args.maturity_blocks} blocks, "
        f"payouts {'dry-run' if (args.payout_dry_run or not args.wallet) else 'live'})",
        flush=True,
    )
    try:
        httpd.serve_forever()
    finally:
        pool.stop()
        ledger.close()


if __name__ == "__main__":
    main()
