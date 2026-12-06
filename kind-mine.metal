// kind-mine.metal — Apple Silicon Metal compute kernel for Kind Pool (SPEC.md §9).
//
// Specialized 40-byte SHA3-256(core || le64(nonc)) Keccak-f[1600] kernel with
// partial Chi on round 23 and precomputed 256-bit target comparison.

#include <metal_stdlib>
using namespace metal;

struct JobParams {
  ulong core[4];
  ulong target[4];
  ulong prefix_hi;
  ulong base_local;
  uint  iters;
  uint  max_found;
};

constant ulong KECCAK_RC[24] = {
  0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808aUL,
  0x8000000080008000UL, 0x000000000000808bUL, 0x0000000080000001UL,
  0x8000000080008081UL, 0x8000000000008009UL, 0x000000000000008aUL,
  0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000aUL,
  0x000000008000808bUL, 0x800000000000008bUL, 0x8000000000008089UL,
  0x8000000000008003UL, 0x8000000000008002UL, 0x8000000000000080UL,
  0x000000000000800aUL, 0x800000008000000aUL, 0x8000000080008081UL,
  0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
};

constant uint KECCAK_ROT[24] = {
  1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
  27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
};

constant uint KECCAK_IDX[24] = {
  10, 7,  11, 17, 18, 3,  5,  16, 8,  21, 24, 4,
  15, 23, 19, 13, 12, 2,  20, 14, 22, 9,  6,  1,
};

static inline ulong rol64(ulong x, uint n) {
  return (x << n) | (x >> (64u - n));
}

static inline void sha3_40_metal(constant ulong core[4], ulong nonc, thread ulong out[4]) {
  ulong a[25];
  a[0] = core[0];
  a[1] = core[1];
  a[2] = core[2];
  a[3] = core[3];
  a[4] = nonc;
  a[5] = 0x06UL;
  for (int i = 6; i < 16; i++) a[i] = 0UL;
  a[16] = 0x8000000000000000UL;
  for (int i = 17; i < 25; i++) a[i] = 0UL;

  for (int r = 0; r < 24; r++) {
    ulong c[5], d[5], b[25];
    for (int x = 0; x < 5; x++) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    for (int x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1u);
    }
    for (int y = 0; y < 25; y += 5) {
      for (int x = 0; x < 5; x++) {
        b[y + x] = a[y + x] ^ d[x];
      }
    }
    ulong t = b[1];
    for (int i = 0; i < 24; i++) {
      uint j = KECCAK_IDX[i];
      ulong u = b[j];
      b[j] = rol64(t, KECCAK_ROT[i]);
      t = u;
    }
    if (r < 23) {
      for (int y = 0; y < 25; y += 5) {
        for (int x = 0; x < 5; x++) {
          a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
        }
      }
      a[0] ^= KECCAK_RC[r];
    } else {
      out[0] = (b[0] ^ (~b[1] & b[2])) ^ KECCAK_RC[23];
      out[1] = b[1] ^ (~b[2] & b[3]);
      out[2] = b[2] ^ (~b[3] & b[4]);
      out[3] = b[3] ^ (~b[4] & b[0]);
    }
  }
}

static inline bool meets_target(thread const ulong h[4], constant ulong target[4]) {
  if (h[3] > target[3]) return false;
  if (h[3] < target[3]) return true;
  if (h[2] > target[2]) return false;
  if (h[2] < target[2]) return true;
  if (h[1] > target[1]) return false;
  if (h[1] < target[1]) return true;
  return h[0] <= target[0];
}

kernel void mine_kernel(
    constant JobParams& p       [[buffer(0)]],
    device ulong* found_nonces  [[buffer(1)]],
    device atomic_uint* count   [[buffer(2)]],
    uint gid                    [[thread_position_in_grid]],
    uint grid_size              [[threads_per_grid]])
{
  ulong local = p.base_local + (ulong)gid;
  for (uint i = 0; i < p.iters; i++) {
    ulong nonc = p.prefix_hi | (local & 0x0000FFFFFFFFFFFFUL);
    ulong h[4];
    sha3_40_metal(p.core, nonc, h);
    if (meets_target(h, p.target)) {
      uint slot = atomic_fetch_add_explicit(count, 1u, memory_order_relaxed);
      if (slot < p.max_found) {
        found_nonces[slot] = nonc;
      }
    }
    local += (ulong)grid_size;
  }
}
