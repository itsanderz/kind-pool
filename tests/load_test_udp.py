#!/usr/bin/env python3
"""High-concurrency UDP load & saturation benchmark for Kind Pool.

Simulates N concurrent miners (default: 1000) connecting over UDP, receiving
60-byte JOB packets, submitting valid SHA3-256 shares (plus keepalives), and
measuring registration time, sustained shares/sec, ACK rate, dropped packets,
and SQLite WAL flusher consistency.
"""

import argparse
import os
import select
import socket
import struct
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
POOL_DIR = os.path.dirname(HERE)
sys.path.insert(0, POOL_DIR)
import pool as kp  # noqa: E402


def pack_hello(addr_bytes: bytes, tag: str, diff_hint: int = 0) -> bytes:
    flags = (kp.PROTO_VER & 0x03) | ((diff_hint & 0x3F) << 2)
    return struct.pack(kp.FMT_HELLO, kp.MAGIC, kp.MSG_HELLO, flags, addr_bytes, tag.encode("ascii")[:8].ljust(8, b"\x00"))


def pack_share(job_id: int, nonc: int) -> bytes:
    return struct.pack(kp.FMT_SHARE, kp.MAGIC, kp.MSG_SHARE, 0, job_id, nonc)


def select_chunked(socks, timeout=0.05, chunk=256):
    ready = []
    per = timeout / max(1, (len(socks) + chunk - 1) // chunk)
    for i in range(0, len(socks), chunk):
        r, _, _ = select.select(socks[i:i + chunk], [], [], per)
        ready.extend(r)
    return ready


def run_load_test(num_workers: int = 1000, shares_per_worker: int = 4) -> int:
    tmp = tempfile.mkdtemp(prefix="kind_pool_load_")
    db_path = os.path.join(tmp, "load.db")
    ledger = kp.Ledger(db_path)
    node = kp.MockNodeClient("11" * 32, mant=1024, expo=16)
    args = kp.build_arg_parser().parse_args([
        "--udp-host", "127.0.0.1",
        "--udp-port", "0",
        "--http-host", "127.0.0.1",
        "--http-port", "0",
        "--db", db_path,
        "--min-diff", "1",
        "--init-diff", "1",
        "--max-workers", str(max(4096, num_workers + 64)),
        "--max-workers-per-ip", str(max(2048, num_workers + 64)),
        "--max-pps-per-ip", "100000",
        "--payout-dry-run",
    ])
    pool = kp.KindPool(args, node, ledger)
    # Simulate 1,000 distinct source IPs (bypass single-IP loopback HELLO burst cap)
    pool.hello_limiter = kp.RateLimiter(rate=100000.0, burst=100000.0)
    pool.start()
    target = ("127.0.0.1", pool.udp_port)

    # Wait for initial job to be installed
    t_wait = time.time()
    while pool.current_job is None and time.time() - t_wait < 5.0:
        time.sleep(0.02)
    assert pool.current_job is not None, "pool failed to install initial job"

    socks = []
    try:
        # Phase 1: Register N concurrent workers (HELLO -> JOB)
        t0 = time.perf_counter()
        worker_state = {}  # fd -> (sock, addr_hex, job_id, prefix)
        for i in range(num_workers):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            s.setblocking(False)
            addr_hex = f"{(i + 1):064x}"
            s.sendto(pack_hello(bytes.fromhex(addr_hex), f"w{i % 100000:05d}"), target)
            socks.append(s)
            worker_state[s.fileno()] = [s, addr_hex, 0, 0]

        jobs_received = 0
        deadline = time.perf_counter() + 10.0
        while jobs_received < num_workers and time.perf_counter() < deadline:
            rlist = select_chunked(socks, 0.05)
            for s in rlist:
                while True:
                    try:
                        data, _ = s.recvfrom(256)
                    except BlockingIOError:
                        break
                    if len(data) == 60 and data[2] == kp.MSG_JOB:
                        _, _, _, jid, _, pfx, _, _, _ = struct.unpack(kp.FMT_JOB, data)
                        st = worker_state[s.fileno()]
                        if st[2] == 0:
                            jobs_received += 1
                        st[2] = jid
                        st[3] = pfx
        reg_dt = time.perf_counter() - t0
        reg_rate = jobs_received / max(reg_dt, 1e-6)
        print(f"[phase 1: register] workers={num_workers} jobs_rx={jobs_received} elapsed={reg_dt:.3f}s ({reg_rate:.0f} workers/s)")

        # Phase 2: Sustained SHARE storm (N * shares_per_worker valid shares)
        total_sent = 0
        acks_ok = 0
        acks_other = 0
        t1 = time.perf_counter()
        for round_idx in range(shares_per_worker):
            for s in socks:
                st = worker_state[s.fileno()]
                jid, pfx = st[2], st[3]
                if jid == 0:
                    continue
                nonc = ((pfx & 0xFFFF) << 48) | (round_idx + 1)
                s.sendto(pack_share(jid, nonc), target)
                total_sent += 1
            # Drain ACKs between waves to avoid OS loopback buffer overflow
            drain_until = time.perf_counter() + 0.05
            while time.perf_counter() < drain_until:
                rlist = select_chunked(socks, 0.01)
                if not rlist:
                    break
                for s in rlist:
                    while True:
                        try:
                            data, _ = s.recvfrom(256)
                        except BlockingIOError:
                            break
                        if len(data) == 20 and data[2] == kp.MSG_ACK:
                            if data[3] in (kp.ACK_OK, kp.ACK_BLOCK):
                                acks_ok += 1
                            else:
                                acks_other += 1

        # Final ACK drain
        final_deadline = time.perf_counter() + 3.0
        while (acks_ok + acks_other) < total_sent and time.perf_counter() < final_deadline:
            rlist = select_chunked(socks, 0.05)
            if not rlist:
                continue
            for s in rlist:
                while True:
                    try:
                        data, _ = s.recvfrom(256)
                    except BlockingIOError:
                        break
                    if len(data) == 20 and data[2] == kp.MSG_ACK:
                        if data[3] in (kp.ACK_OK, kp.ACK_BLOCK):
                            acks_ok += 1
                        else:
                            acks_other += 1

        share_dt = time.perf_counter() - t1
        share_rate = acks_ok / max(share_dt, 1e-6)

        # Flush SQLite WAL and verify exact share count
        t_flush = time.perf_counter()
        pool.flush_shares()
        flush_ms = (time.perf_counter() - t_flush) * 1000.0
        db_shares = ledger.conn.execute("SELECT COUNT(*) FROM shares").fetchone()[0]
        dropped = pool.dropped_packets
        active_w = len(pool.workers)

        print(
            f"[phase 2: shares]   sent={total_sent} ack_ok={acks_ok} ack_other={acks_other} "
            f"db_rows={db_shares} dropped={dropped} active_workers={active_w} "
            f"elapsed={share_dt:.3f}s ({share_rate:.0f} shares/s) flush={flush_ms:.1f}ms"
        )

        # Assertions: >=99% registration, >=99% accepted, zero rate-limit drops, exact DB match
        ok = (
            jobs_received >= int(num_workers * 0.99)
            and acks_ok >= int(total_sent * 0.99)
            and dropped == 0
            and db_shares == acks_ok
        )
        print(f"[result] {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        pool.stop()
        ledger.close()
        try:
            for fn in os.listdir(tmp):
                os.remove(os.path.join(tmp, fn))
            os.rmdir(tmp)
        except OSError:
            pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=1000)
    ap.add_argument("--shares", type=int, default=4)
    a = ap.parse_args()
    sys.exit(run_load_test(a.workers, a.shares))
