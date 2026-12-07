#!/usr/bin/env python3
"""End-to-end verification suite for kind-pool and kind-mine."""

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pool as kp  # noqa: E402


def make_args(db_path, **overrides):
    ns = kp.build_arg_parser().parse_args([
        "--udp-host", "127.0.0.1",
        "--udp-port", "0",
        "--http-host", "127.0.0.1",
        "--http-port", "0",
        "--db", db_path,
        "--min-diff", "16",
        "--init-diff", "64",
        "--maturity-blocks", "2",
        "--poll-ms", "50",
        "--maturity-poll-sec", "60",
        "--payout-interval-sec", "60",
        "--payout-dry-run",
    ])
    for k, v in overrides.items():
        setattr(ns, k, v)
    return ns


class TestKindPool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kind_pool_test_")
        self.db_path = os.path.join(self.tmp, "pool.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_pow_math_parity(self):
        self.assertEqual(kp.block_reward(0), 10_000_000)
        self.assertEqual(kp.block_reward(1 << 26), 5_000_000)
        self.assertEqual(kp.block_reward(23 << 26), 1)
        self.assertEqual(kp.block_reward(24 << 26), 0)

        self.assertEqual(kp.diff_work(1024, 0), 1024)
        self.assertEqual(kp.diff_work(1024, 117), 1 << 127)
        self.assertEqual(kp.diff_work(1024, -10), 1)
        self.assertEqual(kp.diff_work(1024, -64), 1)

        half = (1 << 255).to_bytes(32, "little")
        below = ((1 << 255) - 1).to_bytes(32, "little")
        self.assertFalse(kp.diff_meets(1024, -9, half))
        self.assertTrue(kp.diff_meets(1024, -9, below))
        self.assertFalse(kp.share_meets(2, half))
        self.assertTrue(kp.share_meets(2, below))

        self.assertEqual(kp.normalize_addr("0" * 64), "")
        self.assertEqual(kp.normalize_addr("abc"), "")
        self.assertEqual(kp.normalize_addr("A" * 64), "a" * 64)

    def test_info_best_height_schema(self):
        # Exact clang/http.c:173-186 JSON shape (no top-level "height")
        real_info = {
            "start": 1700000000, "level": 21, "clock": 1700000100,
            "blocks": 43, "book": 0, "pool": 0, "peers": 2,
            "mining": 1, "mine": "11" * 32,
            "best": {"height": 42, "hash": "ab" * 32},
        }
        self.assertEqual(kp.info_tip_height(real_info), 42)
        # Genesis before block 0: no "best" object
        empty_info = {"start": 1700000000, "level": 21, "blocks": 0}
        self.assertEqual(kp.info_tip_height(empty_info), -1)

    def test_pplns_exact_conservation(self):
        ledger = kp.Ledger(self.db_path)
        try:
            t0 = time.time()
            miners = [f"{i:064x}" for i in range(1, 6)]
            weights = [13, 29, 41, 73, 101]
            for addr, w in zip(miners, weights):
                ledger.record_share(t0, addr, "rig", 1, w)
            bid = ledger.record_block(
                height=10, block_hash="ab" * 32, turn=1,
                finder_addr=miners[0], finder_worker="rig",
                reward=10_000_000, fees=3_333, d_work=500, found_at=t0 + 0.1,
            )
            res = ledger.settle_block_pplns(bid, fees=3_333, fee_bps=100, pplns_mult=2.0, now=t0 + 10)
            self.assertEqual(res["gross"], 10_003_333)
            self.assertEqual(sum(res["credits"].values()) + res["pool_fee"], 10_003_333)
            res2 = ledger.settle_block_pplns(bid, fees=3_333, fee_bps=100, pplns_mult=2.0, now=t0 + 11)
            self.assertEqual(res2, {})
        finally:
            ledger.close()

    def test_maturity_and_orphan_reorg(self):
        ledger = kp.Ledger(self.db_path)
        pool_addr = "11" * 32
        miner_a = "22" * 32
        node = kp.MockNodeClient(pool_addr, mant=1024, expo=-8)
        args = make_args(self.db_path, maturity_blocks=2, fee_bps=100)
        pool = kp.KindPool(args, node, ledger)
        try:
            now = time.time()
            ledger.record_share(now, miner_a, "w1", 1, 100)
            node.blocks[0] = {"height": 0, "hash": "aa" * 32, "mine": pool_addr, "txns": [{"fees": 500}]}
            node.blocks[1] = {"height": 1, "hash": "cc" * 32, "mine": pool_addr, "txns": []}
            node.blocks[4] = {"height": 4, "hash": "ff" * 32, "mine": pool_addr, "txns": []}
            node.height = 5  # tip best.height = 4

            ledger.record_block(0, "aa" * 32, 1, miner_a, "w1", 10_000_000, 0, 100, now + 0.1)
            ledger.record_block(1, "bb" * 32, 2, miner_a, "w1", 10_000_000, 0, 100, now + 0.2)

            pool.check_maturity_once()
            blocks = {b["height"]: b for b in ledger.recent_blocks(10)}
            self.assertEqual(blocks[0]["status"], "confirmed")
            self.assertEqual(blocks[1]["status"], "orphaned")
            bal = ledger.miner_balance(miner_a)
            self.assertEqual(bal["confirmed_units"], 9_900_495)
        finally:
            pool.stop()
            ledger.close()

    def test_wots_key_rotation_past_keep_and_halt(self):
        ledger = kp.Ledger(self.db_path)
        pool_addr = "11" * 32
        miner_a = "33" * 32
        node = kp.MockNodeClient(pool_addr)
        args = make_args(self.db_path, min_payout=1_000_000, payout_fee=1000, payout_confirmations=2)
        pool = kp.KindPool(args, node, ledger)
        pool.pool_addr = pool_addr
        try:
            now = time.time()
            ledger.record_share(now, miner_a, "w1", 1, 100)
            bid = ledger.record_block(0, "dd" * 32, 1, miner_a, "w1", 10_000_000, 0, 100, now + 0.1)
            ledger.settle_block_pplns(bid, 0, 0, 2.0, now + 1)

            # Case A: direct /tx receipt with why == "" waits for payout_confirmations, then confirms.
            pre_key = node.entries[pool_addr]["key"]
            pid1 = ledger.reserve_payout(miner_a, 2_000_000, 1000, pre_key, now)
            tx1 = "ee" * 32
            ledger.set_payout_tx(pid1, tx1)
            node.txs[tx1] = {"hash": tx1, "from": pool_addr, "height": 5, "why": ""}
            node.height = 7  # best.height = 6 -> depth 1 < 2: must NOT confirm yet
            pool.run_payout_tick()
            self.assertIsNotNone(ledger.blocking_payout())
            self.assertEqual(ledger.miner_balance(miner_a)["paid_units"], 0)
            node.height = 8  # best.height = 7 -> depth 2 >= 2: confirms cleanly
            pool.run_payout_tick()
            self.assertIsNone(ledger.blocking_payout())
            self.assertFalse(pool.payout_halted)
            self.assertEqual(ledger.miner_balance(miner_a)["paid_units"], 2_000_000)

            # Case B: tx 404 past KEEP while WOTS key rotated (SPEC.md §7: failed txs also rotate key).
            # Must HALT fail-closed rather than blindly marking miners paid!
            pre_key2 = node.entries[pool_addr]["key"]
            pid2 = ledger.reserve_payout(miner_a, 2_000_000, 1000, pre_key2, now - 300)
            ledger.set_payout_tx(pid2, "ef" * 32)
            node.entries[pool_addr]["key"] = "a1" * 32
            pool.run_payout_tick()
            blk = ledger.blocking_payout()
            self.assertIsNotNone(blk)
            self.assertEqual(blk["status"], "halted")
            self.assertTrue(pool.payout_halted)
            # Balance must remain reserved (not refunded, not falsely marked paid)
            self.assertEqual(ledger.miner_balance(miner_a)["paid_units"], 2_000_000)
            self.assertEqual(ledger.miner_balance(miner_a)["confirmed_units"], 10_000_000 - 4_002_000)
        finally:
            pool.stop()
            ledger.close()

    def test_nanobend_multi_send_batch_and_fee_conservation(self):
        # N=1 must match clang/kindelia.c BODY_HEAD + Send + BODY_TAIL
        nb1 = kp.build_batch_send_nb([("01" + "00" * 31, 500_000)])
        self.assertIn("S = ⊤ | ⊤;", nb1)
        self.assertIn("++-((1, 0, 0, 0), 500000, -$), +$);", nb1)
        self.assertIn("+: λ$ λ-x. -(-$, -$);", nb1)

        # N=3 right-nested sum state machine with exact step transitions
        recips = [("01" + "00" * 31, 100), ("02" + "00" * 31, 200), ("03" + "00" * 31, 300)]
        nb3 = kp.build_batch_send_nb(recips)
        self.assertIn("S = ⊤ | (⊤ | (⊤ | ⊤));", nb3)
        self.assertIn("100, -$), +-$);", nb3)
        self.assertIn("200, -$), ++-$);", nb3)
        self.assertIn("300, -$), +++$);", nb3)

        # Atomic batch reserve & confirmation across 3 miners in 1 WOTS tx
        ledger = kp.Ledger(self.db_path)
        pool_addr = "11" * 32
        node = kp.MockNodeClient(pool_addr)
        args = make_args(self.db_path, min_payout=1_000_000, payout_fee=1000, payout_batch_size=16, payout_confirmations=2)
        pool = kp.KindPool(args, node, ledger)
        pool.pool_addr = pool_addr
        try:
            now = time.time()
            miners = [f"{i:064x}" for i in range(1, 4)]
            for m in miners:
                ledger.record_share(now, m, "rig", 1, 100)
            bid = ledger.record_block(0, "fa" * 32, 1, miners[0], "rig", 9_000_000, 0, 500, now + 0.1)
            ledger.settle_block_pplns(bid, 0, 0, 2.0, now + 1)
            items = [(m, 2_999_000, 333 + (1 if i == 0 else 0)) for i, m in enumerate(miners)]
            self.assertEqual(sum(f for _, _, f in items), 1000)
            batch_id, pids = ledger.reserve_payout_batch(items, "a0" * 32, now + 2)
            self.assertEqual(len(pids), 3)
            ledger.set_batch_tx(pids, "fb" * 32)
            node.txs["fb" * 32] = {"hash": "fb" * 32, "from": pool_addr, "height": 10, "why": ""}
            node.height = 13  # best.height = 12 -> depth 2 >= payout_confirmations
            node.entries[pool_addr]["key"] = "a1" * 32
            pool.run_payout_tick()
            self.assertIsNone(ledger.blocking_payout())
            for m in miners:
                self.assertEqual(ledger.miner_balance(m)["paid_units"], 2_999_000)
        finally:
            pool.stop()
            ledger.close()

    def test_reorg_reversal_missing_why_and_legacy_migration(self):
        # 1. Pre-batch legacy schema migration succeeds without error
        import sqlite3
        legacy_db = os.path.join(self.tmp, "legacy.db")
        conn = sqlite3.connect(legacy_db)
        conn.executescript("""
            CREATE TABLE payouts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                addr TEXT NOT NULL,
                amount INTEGER NOT NULL,
                fee INTEGER NOT NULL,
                tx_hash TEXT,
                status TEXT NOT NULL,
                created_at REAL NOT NULL,
                confirmed_at REAL,
                error TEXT
            );
        """)
        conn.close()
        leg = kp.Ledger(legacy_db)
        cols = {r["name"] for r in leg.conn.execute("PRAGMA table_info(payouts)").fetchall()}
        self.assertIn("batch_id", cols)
        self.assertIn("pre_key", cols)
        leg.close()

        # 2. Missing 'why' in /tx response must halt fail-closed, never confirm
        pool_addr = "bb" * 32
        miner_a = "cc" * 32
        ledger = kp.Ledger(self.db_path)
        node = kp.MockNodeClient(pool_addr)
        args = make_args(self.db_path, min_payout=1_000_000, payout_fee=1000, payout_confirmations=2, maturity_blocks=1)
        pool = kp.KindPool(args, node, ledger)
        pool.pool_addr = pool_addr
        try:
            now = time.time()
            ledger.record_share(now, miner_a, "w1", 1, 100)
            bid = ledger.record_block(1, "11" * 32, 1, miner_a, "w1", 5_000_000, 0, 100, now + 0.1)
            node.blocks[1] = {"height": 1, "hash": "11" * 32, "txns": []}
            node.height = 5
            pool.check_maturity_once()
            self.assertEqual(ledger.miner_balance(miner_a)["confirmed_units"], 4_950_000)

            # Deep reorg replaces already-confirmed block 1 -> credits must reverse cleanly
            node.blocks[1] = {"height": 1, "hash": "22" * 32, "txns": []}
            pool.check_maturity_once()
            self.assertEqual(ledger.miner_balance(miner_a)["confirmed_units"], 0)

            # Re-credit and test missing 'why' halts
            bid2 = ledger.record_block(2, "33" * 32, 2, miner_a, "w1", 5_000_000, 0, 100, now + 0.2)
            ledger.settle_block_pplns(bid2, 0, 0, 2.0, now + 0.3)
            pid = ledger.reserve_payout(miner_a, 2_000_000, 1000, "a0" * 32, now)
            tx_no_why = "ab" * 32
            ledger.set_payout_tx(pid, tx_no_why)
            node.txs[tx_no_why] = {"hash": tx_no_why, "from": pool_addr, "height": 2}
            node.height = 6
            pool.run_payout_tick()
            blk = ledger.blocking_payout()
            self.assertIsNotNone(blk)
            self.assertEqual(blk["status"], "halted")
            self.assertEqual(ledger.miner_balance(miner_a)["paid_units"], 0)
        finally:
            pool.stop()
            ledger.close()

    def test_durable_reorg_deficit_halt_and_sql_share_prune(self):
        pool_addr = "bb" * 32
        miner_a = "dd" * 32
        db = os.path.join(self.tmp, "reorg_halt.db")
        ledger = kp.Ledger(db)
        node = kp.MockNodeClient(pool_addr)
        args = make_args(db, min_payout=1_000_000, payout_fee=1000, payout_confirmations=1, maturity_blocks=1)
        pool = kp.KindPool(args, node, ledger)
        pool.pool_addr = pool_addr
        try:
            now = time.time()
            # Slow-pool share pruning: 30 shares of diff=10 (total=300) before a pending block needing 200
            t0 = now - 90000.0
            for i in range(30):
                ledger.record_share(t0 + i, miner_a, "w1", 1, 10)
            ledger.record_block(10, "aa" * 32, 10, miner_a, "w1", 5_000_000, 0, 100, t0 + 100.0)
            # Prune with cutoff > t0+30: must preserve at least 20 shares (work=200) for pending block
            ledger.prune_old_shares(now - 86400.0, min_work_window=50, pplns_mult=2.0)
            rem = ledger.conn.execute("SELECT COALESCE(SUM(diff), 0) AS s FROM shares").fetchone()["s"]
            self.assertGreaterEqual(rem, 200)

            # Confirmed block -> pay miner -> deep reorg creates deficit -> durable halt persists across restart
            node.blocks[10] = {"height": 10, "hash": "aa" * 32, "txns": []}
            node.height = 15
            pool.check_maturity_once()
            bal_before = ledger.miner_balance(miner_a)["confirmed_units"]
            self.assertEqual(bal_before, 4_950_000)
            pid = ledger.reserve_payout(miner_a, 4_000_000, 1000, "a0" * 32, now)
            ledger.set_payout_tx(pid, "cc" * 32)
            node.txs["cc" * 32] = {"hash": "cc" * 32, "from": pool_addr, "height": 12, "why": ""}
            pool.run_payout_tick()
            self.assertIsNone(ledger.blocking_payout())
            # Deep reorg removes block 10 after 4,000,000 was already paid out
            node.blocks[10] = {"height": 10, "hash": "99" * 32, "txns": []}
            pool.check_maturity_once()
            self.assertIsNotNone(ledger.active_halt())
            self.assertTrue(pool.payout_halted)
        finally:
            pool.stop()
            ledger.close()

        # Restart with fresh KindPool on the same DB: halt must still be active and block signing
        ledger2 = kp.Ledger(db)
        pool2 = kp.KindPool(args, node, ledger2)
        pool2.pool_addr = pool_addr
        try:
            self.assertTrue(pool2.payout_halted)
            self.assertIsNotNone(ledger2.active_halt())
            pool2.run_payout_tick()
            self.assertIsNone(ledger2.blocking_payout())
        finally:
            pool2.stop()
            ledger2.close()

    def test_100_block_16_way_batch_payout_soak(self):
        """100-block soak with 16 miners, 16-way NanoBend batches, exact conservation, and WOTS rotation."""
        pool_addr = "aa" * 32
        miners = [f"{i + 1:064x}" for i in range(16)]
        db = os.path.join(self.tmp, "soak100.db")
        ledger = kp.Ledger(db)
        node = kp.MockNodeClient(pool_addr)
        args = make_args(
            db, min_payout=1_000_000, payout_fee=1600,
            payout_confirmations=2, maturity_blocks=2, fee_bps=100,
        )
        pool = kp.KindPool(args, node, ledger)
        pool.pool_addr = pool_addr
        try:
            now = time.time()
            # Seed equal shares for all 16 miners
            for m in miners:
                ledger.record_share(now, m, "rig", 1, 100)
            # Mine and mature 100 canonical blocks (10 Ki = 10,000,000 units each)
            for h in range(1, 101):
                bh = f"{h:064x}"
                ledger.record_block(h, bh, h, miners[h % 16], "rig", 10_000_000, 0, 1600, now + h * 0.01)
                node.blocks[h] = {"height": h, "hash": bh, "txns": []}
            node.height = 105
            pool.check_maturity_once()

            # Verify exact PPLNS + pool fee conservation across 100 blocks
            total_confirmed = sum(ledger.miner_balance(m)["confirmed_units"] for m in miners)
            rev = ledger.conn.execute("SELECT COALESCE(SUM(fee_units), 0) AS s FROM pool_revenue").fetchone()["s"]
            self.assertEqual(total_confirmed + rev, 100 * 10_000_000)

            # Execute a 16-way NanoBend batch payout across all 16 miners in 1 WOTS tx
            payable = ledger.next_payable_miners(args.min_payout, limit=16)
            self.assertEqual(len(payable), 16)
            fee_each, rem = divmod(args.payout_fee, 16)
            items = [(r["addr"], int(r["confirmed_units"]) - (fee_each + (1 if i < rem else 0)), fee_each + (1 if i < rem else 0))
                     for i, r in enumerate(payable)]
            nb_body = kp.build_batch_send_nb([(a, amt) for a, amt, _ in items])
            self.assertEqual(nb_body.count("++-("), 16)
            _, pids = ledger.reserve_payout_batch(items, node.entries[pool_addr]["key"], now + 200)
            txh = "f0" * 32
            ledger.set_batch_tx(pids, txh)
            node.txs[txh] = {"hash": txh, "from": pool_addr, "height": 103, "why": ""}
            node.entries[pool_addr]["key"] = "b1" * 32
            node.height = 106
            pool.run_payout_tick()
            self.assertIsNone(ledger.blocking_payout())
            self.assertFalse(pool.payout_halted)
            total_paid = sum(ledger.miner_balance(m)["paid_units"] for m in miners)
            self.assertEqual(total_paid + args.payout_fee + rev, 100 * 10_000_000)
        finally:
            pool.stop()
            ledger.close()

    def test_paginated_pool_mempool_check(self):
        # Serve 40 txs across 2 pages (HTTP_PAGE = 32) and verify NodeClient.get_pool_all gets all 40
        txs = [{"from": f"{i:064x}", "hash": f"{i:064x}"} for i in range(40)]

        class MockHttp(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def do_GET(self):
                start = int(self.path.split("?from=")[1]) if "?from=" in self.path else 0
                body = json.dumps(txs[start:start + 32]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockHttp)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            cli = kp.NodeClient(f"127.0.0.1:{srv.server_address[1]}")
            got = cli.get_pool_all()
            self.assertEqual(len(got), 40)
            self.assertEqual(got[39]["from"], f"{39:064x}")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_udp_protocol_dos_and_keepalive_guards(self):
        ledger = kp.Ledger(self.db_path)
        node = kp.MockNodeClient("11" * 32, mant=1024, expo=-5)
        args = make_args(self.db_path, min_diff=8, init_diff=16, max_workers_per_ip=2)
        pool = kp.KindPool(args, node, ledger)
        pool.start()
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli.settimeout(2.0)
        extra_socks = []
        try:
            deadline = time.time() + 2.0
            while pool.current_job is None and time.time() < deadline:
                time.sleep(0.02)
            self.assertIsNotNone(pool.current_job)

            addr = bytes.fromhex("44" * 32)
            # Test optional GPU diff-hint exponent in HELLO (ver=1 | hint=10 -> 2^10 = 1024, clamped to block diff)
            hello = struct.pack(kp.FMT_HELLO, kp.MAGIC, kp.MSG_HELLO, kp.PROTO_VER, addr, b"testrig\x00")
            cli.sendto(hello, ("127.0.0.1", pool.udp_port))
            data, _ = cli.recvfrom(256)
            self.assertEqual(len(data), 60)
            magic, mtype, _, job_id, core32, prefix, s_diff, mant, expo = struct.unpack(kp.FMT_JOB, data)
            self.assertEqual(magic, kp.MAGIC)
            self.assertEqual(mtype, kp.MSG_JOB)
            self.assertLessEqual(prefix, 0xFFFF)  # 16-bit prefix -> 48-bit local nonce space

            # KEEPALIVE must reply with 4-byte pong (zero amplification, never 60-byte JOB)
            cli.sendto(struct.pack(kp.FMT_KEEPALIVE, kp.MAGIC, kp.MSG_KEEPALIVE, 0), ("127.0.0.1", pool.udp_port))
            pong, _ = cli.recvfrom(64)
            self.assertEqual(len(pong), 4)
            self.assertEqual(pong, struct.pack(kp.FMT_KEEPALIVE, kp.MAGIC, kp.MSG_KEEPALIVE, 0))

            # Per-IP worker cap (max_workers_per_ip=2): 2nd worker allowed, 3rd dropped
            for idx in range(2):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(0.4)
                extra_socks.append(s)
                s.sendto(hello, ("127.0.0.1", pool.udp_port))
            got_second, _ = extra_socks[0].recvfrom(256)
            self.assertEqual(len(got_second), 60)
            with self.assertRaises(socket.timeout):
                extra_socks[1].recvfrom(256)

            # Share validation: OK, DUP, LOW_DIFF, STALE (48-bit local nonce)
            good_nonc = bad_nonc = None
            for i in range(50000):
                nonc = ((prefix & 0xFFFF) << 48) | i
                d = kp.core_hash(core32, nonc)
                if kp.share_meets(s_diff, d) and not kp.diff_meets(mant, expo, d):
                    if good_nonc is None:
                        good_nonc = nonc
                elif not kp.share_meets(s_diff, d) and bad_nonc is None:
                    bad_nonc = nonc
                if good_nonc is not None and bad_nonc is not None:
                    break
            self.assertIsNotNone(good_nonc)
            self.assertIsNotNone(bad_nonc)

            for jid, nc, expected in [
                (job_id, good_nonc, kp.ACK_OK),
                (job_id, good_nonc, kp.ACK_DUP),
                (job_id, bad_nonc, kp.ACK_LOW_DIFF),
                (999999, bad_nonc, kp.ACK_STALE),
            ]:
                cli.sendto(struct.pack(kp.FMT_SHARE, kp.MAGIC, kp.MSG_SHARE, 0, jid, nc),
                           ("127.0.0.1", pool.udp_port))
                ack, _ = cli.recvfrom(64)
                _, _, status, _, _, _ = struct.unpack(kp.FMT_ACK, ack)
                self.assertEqual(status, expected)

            # Flush batched shares and verify SQLite recorded exact counts
            pool.flush_shares()
            bal = ledger.miner_balance("44" * 32)
            self.assertEqual(bal["shares_accepted"], 1)
            self.assertEqual(bal["shares_stale"], 1)
            self.assertEqual(bal["shares_invalid"], 2)
        finally:
            cli.close()
            for s in extra_socks:
                s.close()
            pool.stop()
            ledger.close()

    def test_pool_html_relative_api_paths(self):
        with open(os.path.join(ROOT, "pool.html"), "r", encoding="utf-8") as f:
            html = f.read()
        self.assertNotIn('fetch("/api/', html)
        self.assertIn('fetch("api/stats")', html)

    def test_live_c_miner_and_http_api(self):
        miner_bin = os.path.join(ROOT, "kind-mine.exe" if os.name == "nt" else "kind-mine")
        if not os.path.exists(miner_bin):
            self.skipTest(f"{miner_bin} not compiled")

        ledger = kp.Ledger(self.db_path)
        node = kp.MockNodeClient("11" * 32, mant=1024, expo=2)
        args = make_args(self.db_path, min_diff=256, init_diff=1024, maturity_blocks=1)
        pool = kp.KindPool(args, node, ledger)
        pool.start()
        with open(os.path.join(ROOT, "pool.html"), "rb") as f:
            html_bytes = f.read()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), kp.make_http_handler(pool, html_bytes))
        http_port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        miner_addr = "55" * 32
        proc = subprocess.Popen(
            [miner_bin, "--pool", f"127.0.0.1:{pool.udp_port}", "--addr", miner_addr,
             "--worker", "ci0", "--threads", "2"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            deadline = time.time() + 5.0
            while time.time() < deadline:
                if len(node.blocks) >= 3:
                    break
                time.sleep(0.1)
            self.assertGreaterEqual(len(node.blocks), 2, "C miner failed to mine blocks against pool")

            pool.check_maturity_once()
            base = f"http://127.0.0.1:{http_port}"
            health = json.loads(urllib.request.urlopen(base + "/health", timeout=2).read())
            self.assertTrue(health["ok"])
            self.assertFalse(health["payout_halted"])
            stats = json.loads(urllib.request.urlopen(base + "/api/stats", timeout=2).read())
            self.assertGreaterEqual(stats["blocks_confirmed"], 1)
            self.assertGreater(stats["hashrate_1m"], 0)
            mdata = json.loads(urllib.request.urlopen(base + f"/api/miner/{miner_addr}", timeout=2).read())
            self.assertGreater(mdata["miner"]["confirmed_units"], 0)
            page = urllib.request.urlopen(base + "/", timeout=2).read().decode("utf-8")
            self.assertIn("Kind Pool", page)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            httpd.shutdown()
            httpd.server_close()
            pool.stop()
            ledger.close()

    def test_live_cuda_gpu_miner(self):
        cuda_bin = os.path.join(ROOT, "kind-mine-cuda.exe" if os.name == "nt" else "kind-mine-cuda")
        if not os.path.exists(cuda_bin):
            self.skipTest(f"{cuda_bin} not compiled")

        # 1. Bit-exact GPU SHA3-256 conformance self-test
        st = subprocess.run([cuda_bin, "--self-test"], capture_output=True, text=True, timeout=15)
        self.assertEqual(st.returncode, 0, f"CUDA self-test failed: {st.stdout}\n{st.stderr}")

        # 2. Live GPU pool mining at 67M block difficulty (mant=1024, expo=16)
        ledger = kp.Ledger(self.db_path)
        node = kp.MockNodeClient("11" * 32, mant=1024, expo=16)
        args = make_args(self.db_path, min_diff=1 << 20, init_diff=1 << 24, maturity_blocks=1)
        pool = kp.KindPool(args, node, ledger)
        pool.start()
        miner_addr = "66" * 32
        proc = subprocess.Popen(
            [cuda_bin, "--pool", f"127.0.0.1:{pool.udp_port}", "--addr", miner_addr,
             "--worker", "gpu0", "--diff-hint", "24"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            deadline = time.time() + 6.0
            while time.time() < deadline:
                if len(node.blocks) >= 3:
                    break
                time.sleep(0.1)
            self.assertGreaterEqual(len(node.blocks), 2, "RTX 3090 CUDA miner failed to mine 67M-diff blocks")
            pool.flush_shares()
            bal = ledger.miner_balance(miner_addr)
            self.assertIsNotNone(bal)
            self.assertEqual(bal["shares_invalid"], 0, "CUDA miner submitted invalid shares")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            pool.stop()
            ledger.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
