# Kind Pool Public Testnet Launch Kit

Ready-to-post, zero-hype announcements for Kindelia community channels (`discord.bend-lang.org`, X, GitHub). All claims below are backed by measured runs and live URLs.

---

## 1. Kindelia Discord (`discord.bend-lang.org`)

**Public Kindelia TESTNET Pool + Multi-GPU CUDA / CPU / Apple Silicon Miners Live**

> **TESTNET ONLY:** Kindelia mainnet has not launched yet. This pool runs on a public test chain for pre-mainnet hardware benchmarking and payout soak testing. Testnet Ki has no monetary value, the chain will reset when mainnet launches, and you should use a fresh throwaway testnet address (never reuse testnet WOTS keys on mainnet).

We built and deployed a zero-dependency mining & explorer suite above `SPEC.md §1.11` (zero L1 consensus changes) and opened it for community testnet soak ahead of mainnet:

- **Mining hub & 1-command setup:** https://minekindelia.com
- **Live pool dashboard:** https://kindeliapool.com (`udp.kindeliapool.com:42010`, 1% PPLNS, 60-block maturity)
- **Explorer & short links:** https://kindeliascan.com | https://kiscan.xyz | `https://api.kiscan.xyz/info`
- **Wiki & conformance vectors:** https://kindelia.wiki (`vectors.json`)
- **Open-source repo & prebuilt releases (v0.1.0):** https://github.com/itsanderz/kind-pool/releases/latest

**What's verified so far:**
- **NVIDIA CUDA fatbin (`sm_75`–`sm_90`, `--devices all`):** bit-exact against `vectors.json`, `2.008 GH/s` on RTX 3090 (0 bytes register spill). Prebuilt Linux, Windows, and HiveOS binaries in Releases.
- **CPU (`kind-mine.c`):** register-resident Keccak, `11.71 MH/s` on 4 threads (~2.93 MH/s/core).
- **Apple Silicon Metal (`kind-mine-metal`):** compiled on `macos-latest` arm64; looking for M1/M2/M3/M4 `--bench` reports.
- **Live WOTS-safe NanoBend batched payouts:** TLA+ / TLC verified (`NoWotsKeyReuse`, `NoDoublePay`, `NoSilentMinerLoss`), plus live on-chain batched payout confirmed on testnet (`tx b5a24ee1106894c7fdf04c82b925f66529d7c4a4117b6838f1b727c5111dea24`).
- **UDP pool capacity:** load-tested at `1,000` concurrent workers / `9,496` valid SHA3-256 shares/sec, `0` drops.
- **Open 60-byte UDP protocol:** `PROTOCOL.md` is public so any third-party miner (OpenCL/HIP/Rust/Stratum bridge) can integrate directly.

**Quick start (Linux NVIDIA multi-GPU):**
```sh
curl -fsSL https://github.com/itsanderz/kind-pool/releases/latest/download/kind-mine-cuda-linux-x86_64 -o kind-mine-cuda && chmod +x kind-mine-cuda
./kind-mine-cuda --self-test --devices all
./kind-mine-cuda --pool udp.kindeliapool.com:42010 --addr YOUR_64_HEX_ADDR --worker rig1 --devices all --diff-hint 28
```

If you have an RTX 4090/5090, multi-GPU rig, or Apple Silicon Mac, run `--bench` and drop your rate + GPU model here. We'll switch the pool to the official public testnet/mainnet genesis the moment it's announced.

---

## 2. X / Twitter Thread (3 Crisp Posts, Zero Slop)

**Post 1:**
[TESTNET ONLY] Built and deployed an open-source mining pool + multi-GPU CUDA/CPU/Metal miner suite for Kindelia's pre-mainnet testnet. Zero L1 changes, zero external dependencies. (Testnet Ki has no value; chain resets at mainnet genesis, so use a throwaway testnet address.)

- Hub & 1-liners: https://minekindelia.com
- Live testnet pool: https://kindeliapool.com
- Testnet explorer: https://kindeliascan.com
- Prebuilt binaries: https://github.com/itsanderz/kind-pool/releases/latest

**Post 2:**
Measured numbers:
- CUDA fatbin (`sm_75`–`sm_90`, `--devices all`): `2.008 GH/s` on RTX 3090 (0 bytes spill) vs ~1 MH/s/thread in upstream C
- Pool server: load-tested at `1,000` workers / `9,496` SHA3-256 shares/sec, 0 drops
- WOTS + PPLNS payout state machine verified in TLA+ (TLC) and confirmed live on-chain via batched NanoBend `Send` (`tx b5a24ee1...`)

**Post 3:**
Prebuilt Windows, Linux, macOS arm64 (Metal), Vast.ai, and HiveOS packages are live in `v0.1.0`, plus the 60-byte UDP protocol spec (`PROTOCOL.md`) for third-party miners.

If you're testing Kindelia mining on NVIDIA or Apple Silicon, point a rig at `udp.kindeliapool.com:42010` or run `--bench` and reply with your hardware + GH/s.
