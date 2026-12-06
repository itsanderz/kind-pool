# HiveOS Custom Miner Flight Sheet (Kind Pool)

Run `kind-mine-cuda` across all NVIDIA GPUs on a HiveOS rig via a Custom Miner Flight Sheet.

## Flight Sheet Settings

- **Coin:** `KI` (create custom coin `KI` if not listed)
- **Wallet:** Your 64-hex Kindelia payout address (from Ki Wallet or `kindelia key`)
- **Pool:** Configure in miner
- **Miner:** Custom -> Setup Miner Config:
  - **Miner name:** `kind-mine-cuda`
  - **Installation URL:** `https://github.com/itsanderz/kind-pool/releases/latest/download/kind-mine-hiveos.tar.gz`
  - **Hash algorithm:** `sha3-256`
  - **Wallet and worker template:** `%WAL%`
  - **Pool URL:** `udp.kindeliapool.com:42010`
  - **Extra config arguments:** `--worker %WORKER_NAME% --devices all --diff-hint 28`

## Direct Linux One-Liner (HiveOS Shell / Ubuntu)

```sh
curl -fsSL https://github.com/itsanderz/kind-pool/releases/latest/download/kind-mine-cuda-linux-x86_64 -o kind-mine-cuda
chmod +x kind-mine-cuda
./kind-mine-cuda --self-test --devices all
./kind-mine-cuda --pool udp.kindeliapool.com:42010 --addr YOUR_64_HEX_ADDRESS --worker rig1 --devices all --diff-hint 28
```
