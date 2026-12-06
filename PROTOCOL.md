# Kind Pool UDP Protocol Specification (v1)

Compact binary UDP protocol for Kindelia PoW mining pools (`SPEC.md §1.11, §9`).
All multi-byte integers are **little-endian**. All packets begin with the 4-byte header:

```
offset  size  field
0       2     magic   = "KP" (0x4B, 0x50)
2       1     msg_type
3       1     flags   (message-specific)
```

Packets with wrong magic, unsupported version, or wrong length are silently dropped.

---

## Nonce Partitioning

Each connected worker receives a 16-bit `nonce_prefix` (`1..65535`).
The 64-bit block nonce (`nonc`) is partitioned as:

```
nonc = ((uint64_t)(nonce_prefix & 0xFFFF) << 48) | (local_counter & 0x0000FFFFFFFFFFFF)
```

This gives every worker **2^48 (281.47 trillion) unique nonces per job**, eliminating 32-bit wrap collisions on multi-GPU and ASIC rigs.

---

## Proof-of-Work Check (`SPEC.md §9`)

Given 32-byte `core` and 64-bit little-endian `nonc`:

```
digest = SHA3-256(core || le64(nonc))   // 40-byte input, 32-byte output
h_int  = uint256_le(digest)
```

- **Share valid iff:** `share_diff <= 1` or `h_int * share_diff < 2^256`
- **Block valid iff:** `h_int * block_difficulty < 2^256` using exact `(mant, expo)` check from `clang/block.c:diff_meets`.

---

## Messages

### 1. `MSG_HELLO` (`0x01`, Client -> Pool, 44 bytes)

Registers or refreshes a worker endpoint.

| Offset | Size | Type | Field |
|---|---|---|---|
| 0 | 2 | char[2] | `"KP"` |
| 2 | 1 | u8 | `0x01` |
| 3 | 1 | u8 | `(PROTO_VER & 0x03) \| ((diff_hint_exp & 0x3F) << 2)` |
| 4 | 32 | u8[32] | Payout address (raw 32 bytes; all-zero rejected) |
| 36 | 8 | char[8] | Worker tag (ASCII, NUL-padded, e.g. `"gpu0\0\0\0\0"`) |

- `PROTO_VER = 1`.
- `diff_hint_exp` (`0..50`): optional starting share difficulty hint `2^diff_hint_exp`. Set `0` for pool default; recommended `28` for NVIDIA GPUs (`2^28 = 268M`), `25` for Apple Silicon GPUs.
- Pool replies immediately with `MSG_JOB` if work is available.

### 2. `MSG_JOB` (`0x02`, Pool -> Client, 60 bytes)

Pushed on `MSG_HELLO`, on every new block/turn, and on worker reconnect.

| Offset | Size | Type | Field |
|---|---|---|---|
| 0 | 2 | char[2] | `"KP"` |
| 2 | 1 | u8 | `0x02` |
| 3 | 1 | u8 | `0` |
| 4 | 4 | u32 | `job_id` |
| 8 | 32 | u8[32] | `core` (32-byte candidate block core hash) |
| 40 | 4 | u32 | `nonce_prefix` (low 16 bits used) |
| 44 | 8 | u64 | `share_diff` (effective difficulty `<= block_diff_work`) |
| 52 | 4 | u32 | `mant` (network difficulty mantissa) |
| 56 | 4 | i32 | `expo` (network difficulty exponent) |

### 3. `MSG_SHARE` (`0x03`, Client -> Pool, 16 bytes)

Submits a nonce meeting `share_diff` (or full block difficulty).

| Offset | Size | Type | Field |
|---|---|---|---|
| 0 | 2 | char[2] | `"KP"` |
| 2 | 1 | u8 | `0x03` |
| 3 | 1 | u8 | `0` |
| 4 | 4 | u32 | `job_id` |
| 8 | 8 | u64 | `nonc` (full 64-bit nonce including `nonce_prefix << 48`) |

### 4. `MSG_ACK` (`0x04`, Pool -> Client, 20 bytes)

Sent in response to `MSG_SHARE`.

| Offset | Size | Type | Field |
|---|---|---|---|
| 0 | 2 | char[2] | `"KP"` |
| 2 | 1 | u8 | `0x04` |
| 3 | 1 | u8 | `status` (see table below) |
| 4 | 4 | u32 | `job_id` |
| 8 | 8 | u64 | `next_share_diff` (updated vardiff; apply immediately if changed) |
| 16 | 4 | u32 | `accepted_count` (cumulative accepted shares for this worker) |

Status codes:
- `0` (`ACK_OK`): Share accepted.
- `1` (`ACK_BLOCK`): Share met network difficulty and block was accepted by the node.
- `2` (`ACK_STALE`): Unknown/expired `job_id` (stale grace window is 2.5s).
- `3` (`ACK_LOW_DIFF`): Hash did not meet `share_diff` (or `prev_share_diff` within 15s of vardiff change).
- `4` (`ACK_DUP`): Duplicate `(job_id, nonc)` already submitted.
- `5` (`ACK_UNKNOWN`): Worker endpoint not registered (timed out after 45s); client should resend `MSG_HELLO`.

### 5. `MSG_KEEPALIVE` (`0x05`, Bidirectional, 4 bytes)

Client sends `KP\x05\x00` every 10 seconds while active.
Pool replies with the exact 4-byte pong `KP\x05\x00` (1:1 non-amplifying) if the worker is registered, or silently drops unregistered sources.

---

## Conformance Test Vectors

Implementations MUST match both vectors from `https://kindelia.wiki/vectors.json`:

1. `core = 00*32`, `nonc = 0` -> `SHA3-256 = fdc6d587c83a348e456b034e1e0c31e9a7e1a3aa66ea28a759f0472282631421`
2. `core = 000102...1f`, `nonc = 42` -> `SHA3-256 = 6bdd3b360a0bbcb8404cb9b0e53d7be24a18ac251b76398e444ff6f6c208d57f`
