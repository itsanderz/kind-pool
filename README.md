# kind-pool

PPLNS mining pool server, local node bridge patch, standalone CPU/CUDA/Metal miners, UDP protocol spec, and dashboard for Kindelia (`kindeliapool.com`).

> **TESTNET ONLY:** Kindelia mainnet has not launched yet. `udp.kindeliapool.com:42010` currently runs on a public test chain for hardware benchmarking and soak testing. Testnet Ki has no monetary value, the chain resets at mainnet genesis, and miners should use a throwaway testnet address (never reuse testnet WOTS keys on mainnet).

## Spec Boundary

Respects `SPEC.md §1.11` (pool and transport are free per client). Implements `SPEC.md §9` (`H(core || nonc)` SHA3-256 and exact `hash * difficulty < 2^256` integer check) and `SPEC.md §4, §7` (sequential WOTS payout signing, at most one transaction in flight). Zero L1 consensus changes.

## Quick Start (Prebuilt Binaries)

Download prebuilt releases from [GitHub Releases](https://github.com/itsanderz/kind-pool/releases/latest) or directly from `https://minekindelia.com`:

- **Linux NVIDIA multi-GPU (CUDA fatbin `sm_75`–`sm_90`):**
  ```sh
  curl -fsSL https://github.com/itsanderz/kind-pool/releases/latest/download/kind-mine-cuda-linux-x86_64 -o kind-mine-cuda
  chmod +x kind-mine-cuda
  ./kind-mine-cuda --self-test --devices all
  ./kind-mine-cuda --pool udp.kindeliapool.com:42010 --addr <YOUR_64_HEX_ADDR> --worker rig1 --devices all --diff-hint 28
  ```
- **Windows NVIDIA multi-GPU:** Download `kind-mine-cuda-windows-x86_64.exe` and run:
  ```powershell
  .\kind-mine-cuda-windows-x86_64.exe --self-test --devices all
  .\kind-mine-cuda-windows-x86_64.exe --pool udp.kindeliapool.com:42010 --addr <YOUR_64_HEX_ADDR> --worker rig1 --devices all --diff-hint 28
  ```
- **Vast.ai / RunPod / HiveOS:** See [templates/vastai-cuda.sh](templates/vastai-cuda.sh) and [templates/hiveos-custom-miner.md](templates/hiveos-custom-miner.md).
- **Third-party miner integration:** See [PROTOCOL.md](PROTOCOL.md) for the 60-byte UDP protocol specification and conformance vectors.

## Limitations

- Payouts require a dedicated `wallet.key` used exclusively by `pool.py`. Never sign from that wallet externally while the pool is running, or a Winternitz one-time key can be reused.
- `kind-mine.cu` (NVIDIA CUDA) is verified bit-exact (`sm_75`–`sm_90` fatbin, 0 bytes register spill, `1.65–2.01 GH/s` measured on RTX 3090 depending on clocks and thermal state). `kind-mine-metal.m` (Apple Silicon Metal) compiles via CI on `macos-latest` (`arm64`) and needs user hardware benchmarking.
- UDP jobs and shares are unencrypted; addresses are public payout destinations. Run the HTTP dashboard behind nginx (`deploy/nginx-pool.conf`).

## Build from Source

Apply the local node bridge patch to `kindelia` (`GET /work`, `POST /submit`, plus `#321` and `#309`), then build `kindelia` and run with `--mine <POOL_ADDR> --threads 0`:

```sh
git -C /opt/kindelia/src apply /srv/kind/pool/node-bridge/kindelia-pool.patch
kindelia node --dir /var/lib/kindelia/node --mine <POOL_ADDR> --threads 0
```

Build CPU, NVIDIA CUDA, or Apple Silicon Metal miner and run the pool (Python 3 stdlib only):

```sh
gcc -O3 -march=native -pthread kind-mine.c -o kind-mine
nvcc -O3 -arch=native -Xcompiler -pthread kind-mine.cu -o kind-mine-cuda
clang -O3 -fobjc-arc -framework Metal -framework Foundation kind-mine-metal.m -o kind-mine-metal
python3 pool.py --node 127.0.0.1:8420 --udp-port 42010 --http-port 8425 --payout-dry-run
./kind-mine-cuda --pool 127.0.0.1:42010 --addr <YOUR_64_HEX_ADDR> --devices all --diff-hint 28
```

## Verification

Run the end-to-end test suite (PoW math parity, UDP framing, duplicate/stale rejection, PPLNS conservation, reorg/orphan handling, WOTS payout guard, and live `kind-mine` integration):

```sh
python3 tests/test_pool.py
```
