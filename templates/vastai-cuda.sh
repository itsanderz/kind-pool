#!/usr/bin/env bash
# One-command NVIDIA multi-GPU launcher for Vast.ai / RunPod / Ubuntu CUDA rigs.
#
# Usage:
#   ADDR=<YOUR_64_HEX_ADDRESS> WORKER=rig1 bash vastai-cuda.sh
#
# Optional env vars:
#   POOL=udp.kindeliapool.com:42010
#   DEVICES=all
#   DIFF_HINT=28
set -euo pipefail

ADDR="${ADDR:?set ADDR=<64-hex-kindelia-address>}"
WORKER="${WORKER:-vast0}"
POOL="${POOL:-udp.kindeliapool.com:42010}"
DEVICES="${DEVICES:-all}"
DIFF_HINT="${DIFF_HINT:-28}"
REPO_RAW="https://raw.githubusercontent.com/itsanderz/kind-pool/main"
RELEASE_URL="https://github.com/itsanderz/kind-pool/releases/latest/download/kind-mine-cuda-linux-x86_64"

if ! [[ "$ADDR" =~ ^[0-9a-fA-F]{64}$ ]] || [[ "$ADDR" =~ ^0{64}$ ]]; then
  echo "error: ADDR must be 64 hex chars and non-zero" >&2
  exit 1
fi

mkdir -p /opt/kind-mine && cd /opt/kind-mine

if curl -fsSL "$RELEASE_URL" -o kind-mine-cuda && chmod +x kind-mine-cuda && ./kind-mine-cuda --self-test --devices "$DEVICES"; then
  echo "Using prebuilt kind-mine-cuda release binary."
else
  echo "Prebuilt binary unavailable or driver mismatch; compiling from source with nvcc..."
  curl -fsSL "$REPO_RAW/kind-mine.cu" -o kind-mine.cu
  nvcc -O3 -arch=native -Xcompiler -pthread kind-mine.cu -o kind-mine-cuda
  ./kind-mine-cuda --self-test --devices "$DEVICES"
fi

exec ./kind-mine-cuda \
  --pool "$POOL" \
  --addr "$ADDR" \
  --worker "$WORKER" \
  --devices "$DEVICES" \
  --diff-hint "$DIFF_HINT"
