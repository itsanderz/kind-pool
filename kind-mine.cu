// kind-mine.cu: Hardware-native CUDA GPU miner for Kind Pool (SPEC.md §9).
//
// Zero external dependencies beyond CUDA runtime + OS sockets.
// Specialized 40-byte SHA3-256(core || le64(nonc)) Keccak-f[1600] kernel:
//   - Constant-cache broadcast for 32-byte core and precomputed 256-bit target
//   - Register-resident 25-lane state, partial Chi on round 23 (lanes 0..3 only)
//   - Single 64-bit upper-limb rejection (a[3] <= target[3]) in the hot loop
//   - 48-bit per-worker nonce space (281T nonces/job) + --diff-hint for GPUs
//
// Build (Linux):
//   nvcc -O3 -arch=native -Xcompiler -pthread kind-mine.cu -o kind-mine-cuda
// Build (Windows, VS Developer Prompt):
//   nvcc -O3 -arch=sm_86 kind-mine.cu -lws2_32 -o kind-mine-cuda.exe
//
// Usage:
//   kind-mine-cuda --self-test [--device N | --devices all|0,1]
//   kind-mine-cuda --bench [--seconds S] [--device N | --devices all|0,1]
//   kind-mine-cuda --pool HOST:PORT --addr <64-hex> [--worker NAME] [--device N | --devices all|0,1] [--diff-hint 28]

#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  typedef SOCKET sock_t;
  #define SOCK_BAD INVALID_SOCKET
  #define sock_close closesocket
  static void sleep_ms(unsigned ms) { Sleep(ms); }
#else
  #include <arpa/inet.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <pthread.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <unistd.h>
  typedef int sock_t;
  #define SOCK_BAD (-1)
  #define sock_close close
  static void sleep_ms(unsigned ms) { usleep(ms * 1000u); }
#endif

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;

// Protocol constants (must match pool.py)
#define MSG_HELLO     0x01
#define MSG_JOB       0x02
#define MSG_SHARE     0x03
#define MSG_ACK       0x04
#define MSG_KEEPALIVE 0x05
#define PROTO_VER     1

#define MAX_FOUND     64
#define BLOCK_THREADS 256
#define ITERS_PER_THR 64

__constant__ u64 d_core[4];
__constant__ u64 d_target[4];

__device__ __constant__ u64 KECCAK_RC[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
  0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
  0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
  0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
  0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
  0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
  0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
  0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static __device__ __forceinline__ u64 rol64(u64 x, u32 n) {
  return (x << n) | (x >> (64u - n));
}

// 40-byte SHA3-256(d_core || le64(nonc)) in pure registers.
// Exploits zero-lane input structure on round 0 and partial Chi (lanes 0..3) on round 23.
static __device__ __forceinline__ void sha3_40_gpu(u64 nonc, u64 out[4]) {
  u64 a[25];
  a[0]  = d_core[0];
  a[1]  = d_core[1];
  a[2]  = d_core[2];
  a[3]  = d_core[3];
  a[4]  = nonc;
  a[5]  = 0x06ULL;
  #pragma unroll
  for (int i = 6; i < 16; i++) a[i] = 0ULL;
  a[16] = 0x8000000000000000ULL;
  #pragma unroll
  for (int i = 17; i < 25; i++) a[i] = 0ULL;

  const u32 rot[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
  };
  const u32 idx[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1,
  };

  #pragma unroll
  for (int r = 0; r < 24; r++) {
    u64 c[5], d[5], b[25];
    #pragma unroll
    for (int x = 0; x < 5; x++) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    #pragma unroll
    for (int x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
    }
    #pragma unroll
    for (int y = 0; y < 25; y += 5) {
      #pragma unroll
      for (int x = 0; x < 5; x++) {
        b[y + x] = a[y + x] ^ d[x];
      }
    }
    u64 t = b[1];
    #pragma unroll
    for (int i = 0; i < 24; i++) {
      u32 j = idx[i];
      u64 u = b[j];
      b[j] = rol64(t, rot[i]);
      t = u;
    }
    if (r < 23) {
      #pragma unroll
      for (int y = 0; y < 25; y += 5) {
        #pragma unroll
        for (int x = 0; x < 5; x++) {
          a[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
        }
      }
      a[0] ^= KECCAK_RC[r];
    } else {
      // Round 23 only needs output lanes 0..3 (256-bit SHA3-256 digest)
      out[0] = (b[0] ^ (~b[1] & b[2])) ^ KECCAK_RC[23];
      out[1] = b[1] ^ (~b[2] & b[3]);
      out[2] = b[2] ^ (~b[3] & b[4]);
      out[3] = b[3] ^ (~b[4] & b[0]);
    }
  }
}

static __device__ __forceinline__ bool meets_target(const u64 h[4]) {
  if (h[3] > d_target[3]) return false;
  if (h[3] < d_target[3]) return true;
  if (h[2] > d_target[2]) return false;
  if (h[2] < d_target[2]) return true;
  if (h[1] > d_target[1]) return false;
  if (h[1] < d_target[1]) return true;
  return h[0] <= d_target[0];
}

__global__ __launch_bounds__(BLOCK_THREADS, 3)
void mine_kernel(u64 prefix_hi, u64 base_local, u64* found_nonces, u32* found_count) {
  u64 gid = (u64)blockIdx.x * (u64)blockDim.x + (u64)threadIdx.x;
  u64 stride = (u64)gridDim.x * (u64)blockDim.x;
  u64 local = base_local + gid;

  #pragma unroll 4
  for (int i = 0; i < ITERS_PER_THR; i++) {
    u64 nonc = prefix_hi | (local & 0x0000FFFFFFFFFFFFULL);
    u64 h[4];
    sha3_40_gpu(nonc, h);
    if (__builtin_expect(meets_target(h), 0)) {
      u32 slot = atomicAdd(found_count, 1u);
      if (slot < MAX_FOUND) {
        found_nonces[slot] = nonc;
      }
    }
    local += stride;
  }
}

__global__ void hash_single_kernel(u64 nonc, u64* out4) {
  u64 h[4];
  sha3_40_gpu(nonc, h);
  for (int i = 0; i < 4; i++) out4[i] = h[i];
}

// Exact host calculation of floor((2^256 - 1) / d) into 4 little-endian u64 limbs.
// Mathematical identity: hash * d < 2^256  <=>  hash <= floor((2^256 - 1) / d).
static void compute_target(u64 d, u64 target[4]) {
  if (d <= 1ULL) {
    target[0] = target[1] = target[2] = target[3] = ~0ULL;
    return;
  }
  u64 q[4] = {0, 0, 0, 0};
  u64 rem = 0;
  for (int bit = 255; bit >= 0; bit--) {
    int carry = (int)(rem >> 63);
    rem = (rem << 1) | 1ULL;
    if (carry || rem >= d) {
      rem -= d;
      q[bit >> 6] |= (1ULL << (bit & 63));
    }
  }
  for (int i = 0; i < 4; i++) target[i] = q[i];
}

static u64 now_ms(void) {
#ifdef _WIN32
  return (u64)GetTickCount64();
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (u64)ts.tv_sec * 1000ULL + (u64)(ts.tv_nsec / 1000000ULL);
#endif
}

static u32 read_le32(const u8* p) {
  return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static u64 read_le64(const u8* p) {
  u64 v = 0;
  for (u32 i = 0; i < 8; i++) v |= (u64)p[i] << (8u * i);
  return v;
}
static void write_le32(u8* p, u32 v) {
  for (u32 i = 0; i < 4; i++) p[i] = (u8)(v >> (8u * i));
}
static void write_le64(u8* p, u64 v) {
  for (u32 i = 0; i < 8; i++) p[i] = (u8)(v >> (8u * i));
}

static int parse_hex32(const char* s, u8 out[32]) {
  if (!s || strlen(s) != 64) return 0;
  for (int i = 0; i < 32; i++) {
    int hi = -1, lo = -1;
    char a = s[2 * i], b = s[2 * i + 1];
    if (a >= '0' && a <= '9') hi = a - '0';
    else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
    else if (a >= 'A' && a <= 'F') hi = a - 'A' + 10;
    if (b >= '0' && b <= '9') lo = b - '0';
    else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
    else if (b >= 'A' && b <= 'F') lo = b - 'A' + 10;
    if (hi < 0 || lo < 0) return 0;
    out[i] = (u8)((hi << 4) | lo);
  }
  return 1;
}

static int check_cuda(cudaError_t err, const char* what) {
  if (err != cudaSuccess) {
    fprintf(stderr, "cuda error (%s): %s\n", what, cudaGetErrorString(err));
    return 0;
  }
  return 1;
}

static int run_self_test(int device) {
  if (!check_cuda(cudaSetDevice(device), "cudaSetDevice")) return 1;
  u64* d_out = NULL;
  if (!check_cuda(cudaMalloc(&d_out, 4 * sizeof(u64)), "cudaMalloc")) return 1;

  // Conformance Vector 1: core = 32 zero bytes, nonc = 0 (kindelia.wiki/vectors.json)
  const char* exp1 = "fdc6d587c83a348e456b034e1e0c31e9a7e1a3aa66ea28a759f0472282631421";
  const char* exp2 = "6bdd3b360a0bbcb8404cb9b0e53d7be24a18ac251b76398e444ff6f6c208d57f";
  u64 core1[4] = {0, 0, 0, 0};
  cudaMemcpyToSymbol(d_core, core1, sizeof core1);
  hash_single_kernel<<<1, 1>>>(0ULL, d_out);
  cudaDeviceSynchronize();
  u64 got1[4] = {0};
  cudaMemcpy(got1, d_out, sizeof got1, cudaMemcpyDeviceToHost);

  char hex1[65];
  const u8* b1 = (const u8*)got1;
  for (int i = 0; i < 32; i++) sprintf(hex1 + 2 * i, "%02x", b1[i]);
  hex1[64] = 0;

  // Conformance Vector 2: core = bytes 0..31, nonc = 42
  u8 seq[32];
  for (int i = 0; i < 32; i++) seq[i] = (u8)i;
  u64 core2[4];
  for (int i = 0; i < 4; i++) core2[i] = read_le64(seq + 8 * i);
  cudaMemcpyToSymbol(d_core, core2, sizeof core2);
  hash_single_kernel<<<1, 1>>>(42ULL, d_out);
  cudaDeviceSynchronize();
  u64 got2[4] = {0};
  cudaMemcpy(got2, d_out, sizeof got2, cudaMemcpyDeviceToHost);

  char hex2[65];
  const u8* b2 = (const u8*)got2;
  for (int i = 0; i < 32; i++) sprintf(hex2 + 2 * i, "%02x", b2[i]);
  hex2[64] = 0;

  // Verify target division exactness: floor((2^256 - 1) / 2) == 2^255 - 1
  u64 tgt[4];
  compute_target(2ULL, tgt);
  int ok1 = strcmp(hex1, exp1) == 0;
  int ok2 = strcmp(hex2, exp2) == 0;
  int tgt_ok = (tgt[0] == ~0ULL && tgt[1] == ~0ULL && tgt[2] == ~0ULL && tgt[3] == 0x7FFFFFFFFFFFFFFFULL);

  printf("self-test vec1: %s (%s)\n", hex1, ok1 ? "PASS" : "FAIL");
  printf("self-test vec2: %s (%s)\n", hex2, ok2 ? "PASS" : "FAIL");
  printf("self-test target(2): %s\n", tgt_ok ? "PASS" : "FAIL");
  cudaFree(d_out);
  return (ok1 && ok2 && tgt_ok) ? 0 : 1;
}

static int run_bench(int device, u32 seconds) {
  if (!check_cuda(cudaSetDevice(device), "cudaSetDevice")) return 1;
  cudaDeviceProp prop;
  cudaGetDeviceProperties(&prop, device);

  // Align grid to SM count * 16 blocks for saturated occupancy with ~20-40ms slice latency
  u32 grid = (u32)prop.multiProcessorCount * 24u;
  u64 hashes_per_launch = (u64)grid * (u64)BLOCK_THREADS * (u64)ITERS_PER_THR;

  u64 core[4] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL,
                 0x1111222233334444ULL, 0x5555666677778888ULL};
  u64 target[4];
  compute_target(1ULL << 40, target);
  cudaMemcpyToSymbol(d_core, core, sizeof core);
  cudaMemcpyToSymbol(d_target, target, sizeof target);

  u64* d_found = NULL;
  u32* d_cnt = NULL;
  cudaMalloc(&d_found, MAX_FOUND * sizeof(u64));
  cudaMalloc(&d_cnt, sizeof(u32));
  cudaMemset(d_cnt, 0, sizeof(u32));

  // Warmup launch
  mine_kernel<<<grid, BLOCK_THREADS>>>(1ULL << 48, 0ULL, d_found, d_cnt);
  if (!check_cuda(cudaDeviceSynchronize(), "warmup")) return 1;

  cudaEvent_t ev0, ev1;
  cudaEventCreate(&ev0);
  cudaEventCreate(&ev1);
  u64 total_hashes = 0;
  u64 local = hashes_per_launch;
  u64 t0 = now_ms();
  cudaEventRecord(ev0);
  while (now_ms() - t0 < (u64)seconds * 1000ULL) {
    mine_kernel<<<grid, BLOCK_THREADS>>>(1ULL << 48, local, d_found, d_cnt);
    local += hashes_per_launch;
    total_hashes += hashes_per_launch;
    cudaDeviceSynchronize();
  }
  cudaEventRecord(ev1);
  cudaEventSynchronize(ev1);
  float ms = 0.0f;
  cudaEventElapsedTime(&ms, ev0, ev1);
  double secs = (double)ms / 1000.0;
  double mhs = (double)total_hashes / secs / 1e6;
  double ghs = mhs / 1000.0;

  printf("gpu: %s (sm_%d%d, %d SMs, grid=%u)\n",
         prop.name, prop.major, prop.minor, prop.multiProcessorCount, grid);
  printf("bench: elapsed=%.2fs hashes=%llu rate=%.2f MH/s (%.3f GH/s)\n",
         secs, (unsigned long long)total_hashes, mhs, ghs);

  cudaEventDestroy(ev0);
  cudaEventDestroy(ev1);
  cudaFree(d_found);
  cudaFree(d_cnt);
  return 0;
}

static void drain_udp(sock_t sock, u32* job_id, u64 core[4], u32* prefix,
                      u64* share_diff, int* has_job, int* job_dirty,
                      u64* shares_ok, u64* shares_rej, u64* blocks_found,
                      u64* last_rx, const u8 hello[44], const struct sockaddr_in* pool_sa) {
  for (;;) {
    u8 buf[256];
    int n = recvfrom(sock, (char*)buf, (int)sizeof buf, 0, NULL, NULL);
    if (n <= 0) break;
    if (n < 4 || buf[0] != 'K' || buf[1] != 'P') continue;
    *last_rx = now_ms();
    if (buf[2] == MSG_JOB && n == 60) {
      u32 jid = read_le32(buf + 4);
      u64 nc[4];
      for (int i = 0; i < 4; i++) nc[i] = read_le64(buf + 8 + 8 * i);
      u32 pfx = read_le32(buf + 40);
      u64 sd = read_le64(buf + 44);
      if (!*has_job || jid != *job_id || sd != *share_diff || pfx != *prefix) {
        *job_id = jid;
        for (int i = 0; i < 4; i++) core[i] = nc[i];
        *prefix = pfx;
        *share_diff = sd;
        *has_job = 1;
        *job_dirty = 1;
      }
    } else if (buf[2] == MSG_ACK && n == 20) {
      u8 st = buf[3];
      u64 next_diff = read_le64(buf + 8);
      if (st == 0) {
        (*shares_ok)++;
      } else if (st == 1) {
        (*shares_ok)++;
        (*blocks_found)++;
      } else if (st == 5) {
        *has_job = 0;
        sendto(sock, (const char*)hello, 44, 0,
               (const struct sockaddr*)pool_sa, sizeof *pool_sa);
      } else {
        (*shares_rej)++;
      }
      if (next_diff >= 1 && next_diff != *share_diff) {
        *share_diff = next_diff;
        *job_dirty = 1;
      }
    }
  }
}

#define MAX_GPUS 32

typedef struct {
  int device;
  int multi;
  const char* host;
  int port;
  const char* addr_hex;
  u8 addr[32];
  char worker[16];
  u32 diff_hint;
  u32 duty;
  struct sockaddr_in pool_sa;
} GpuWorkerCfg;

static int parse_devices(const char* spec, int* out_devs, int max_devs) {
  int total = 0;
  if (!check_cuda(cudaGetDeviceCount(&total), "cudaGetDeviceCount") || total <= 0) {
    fprintf(stderr, "error: no CUDA devices found\n");
    return 0;
  }
  if (!spec || !strcmp(spec, "all")) {
    int n = total < max_devs ? total : max_devs;
    for (int i = 0; i < n; i++) out_devs[i] = i;
    return n;
  }
  int count = 0;
  const char* p = spec;
  while (*p && count < max_devs) {
    char* end = NULL;
    long d = strtol(p, &end, 10);
    if (end == p || d < 0 || d >= total) {
      fprintf(stderr, "error: invalid CUDA device id in --devices %s (available: 0..%d)\n", spec, total - 1);
      return 0;
    }
    int dup = 0;
    for (int j = 0; j < count; j++) if (out_devs[j] == (int)d) dup = 1;
    if (!dup) out_devs[count++] = (int)d;
    p = end;
    if (*p == ',') p++;
    else if (*p != 0) {
      fprintf(stderr, "error: malformed --devices %s\n", spec);
      return 0;
    }
  }
  return count;
}

static void run_gpu_worker(const GpuWorkerCfg* cfg) {
  if (!check_cuda(cudaSetDevice(cfg->device), "cudaSetDevice")) return;
  cudaDeviceProp prop;
  cudaGetDeviceProperties(&prop, cfg->device);
  u32 grid = (u32)prop.multiProcessorCount * 24u;
  u64 hashes_per_launch = (u64)grid * (u64)BLOCK_THREADS * (u64)ITERS_PER_THR;

  u64* d_found = NULL;
  u32* d_cnt = NULL;
  u64* h_found = NULL;
  u32* h_cnt = NULL;
  if (!check_cuda(cudaMalloc(&d_found, MAX_FOUND * sizeof(u64)), "cudaMalloc found")) return;
  if (!check_cuda(cudaMalloc(&d_cnt, sizeof(u32)), "cudaMalloc cnt")) return;
  if (!check_cuda(cudaMallocHost(&h_found, MAX_FOUND * sizeof(u64)), "cudaMallocHost found")) return;
  if (!check_cuda(cudaMallocHost(&h_cnt, sizeof(u32)), "cudaMallocHost cnt")) return;

  sock_t sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock == SOCK_BAD) {
    fprintf(stderr, "[gpu%d] error: socket failed\n", cfg->device);
    return;
  }

  // Non-blocking UDP socket so we drain jobs/acks cleanly between ~20ms GPU slices
#ifdef _WIN32
  u_long nb = 1;
  ioctlsocket(sock, FIONBIO, &nb);
#else
  int flags = fcntl(sock, F_GETFL, 0);
  fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif

  u8 hello[44];
  memset(hello, 0, sizeof hello);
  u32 dh = cfg->diff_hint > 50 ? 50 : cfg->diff_hint;
  hello[0] = 'K'; hello[1] = 'P'; hello[2] = MSG_HELLO;
  hello[3] = (u8)((PROTO_VER & 0x03u) | ((dh & 0x3Fu) << 2));
  memcpy(hello + 4, cfg->addr, 32);
  size_t wlen = strlen(cfg->worker);
  if (wlen > 8) wlen = 8;
  memcpy(hello + 36, cfg->worker, wlen);

  sendto(sock, (const char*)hello, 44, 0,
         (const struct sockaddr*)&cfg->pool_sa, sizeof cfg->pool_sa);

  printf("kind-mine-cuda: dev=%d gpu=%s (sm_%d%d, grid=%u, duty=%u%%) pool=%s:%d worker=%s addr=%.12s...\n",
         cfg->device, prop.name, prop.major, prop.minor, grid, cfg->duty,
         cfg->host, cfg->port, cfg->worker, cfg->addr_hex);
  fflush(stdout);

  u32 job_id = 0, prefix = 1;
  u64 core[4] = {0}, share_diff = 1ULL << dh;
  int has_job = 0, job_dirty = 0;
  u64 local = 0;
  u64 total_hashes = 0, last_hashes = 0;
  u64 shares_ok = 0, shares_rej = 0, blocks_found = 0;
  u64 last_keepalive = now_ms(), last_rx = last_keepalive, last_report = last_keepalive;

  for (;;) {
    drain_udp(sock, &job_id, core, &prefix, &share_diff, &has_job, &job_dirty,
              &shares_ok, &shares_rej, &blocks_found, &last_rx, hello, &cfg->pool_sa);

    u64 now = now_ms();
    if (has_job && now - last_rx >= 25000ULL) {
      has_job = 0;
    }
    u64 retry_ms = has_job ? 10000ULL : 500ULL;
    if (now - last_keepalive >= retry_ms) {
      if (!has_job) {
        sendto(sock, (const char*)hello, 44, 0,
               (const struct sockaddr*)&cfg->pool_sa, sizeof cfg->pool_sa);
      } else {
        u8 ka[4] = {'K', 'P', MSG_KEEPALIVE, 0};
        sendto(sock, (const char*)ka, 4, 0,
               (const struct sockaddr*)&cfg->pool_sa, sizeof cfg->pool_sa);
      }
      last_keepalive = now;
    }

    if (!has_job) {
      sleep_ms(10);
      continue;
    }

    if (job_dirty) {
      u64 target[4];
      compute_target(share_diff, target);
      cudaMemcpyToSymbol(d_core, core, sizeof core);
      cudaMemcpyToSymbol(d_target, target, sizeof target);
      local = 0;
      job_dirty = 0;
    }

    u64 t_launch = now_ms();
    cudaMemset(d_cnt, 0, sizeof(u32));
    u64 prefix_hi = ((u64)(prefix & 0xFFFFu)) << 48;
    mine_kernel<<<grid, BLOCK_THREADS>>>(prefix_hi, local, d_found, d_cnt);
    cudaMemcpy(h_cnt, d_cnt, sizeof(u32), cudaMemcpyDeviceToHost);
    u64 dt_launch = now_ms() - t_launch;
    total_hashes += hashes_per_launch;
    local = (local + hashes_per_launch) & 0x0000FFFFFFFFFFFFULL;

    u32 nfound = *h_cnt;
    if (nfound > MAX_FOUND) nfound = MAX_FOUND;
    if (nfound > 0) {
      cudaMemcpy(h_found, d_found, nfound * sizeof(u64), cudaMemcpyDeviceToHost);
      for (u32 i = 0; i < nfound; i++) {
        u8 pkt[16];
        pkt[0] = 'K'; pkt[1] = 'P'; pkt[2] = MSG_SHARE; pkt[3] = 0;
        write_le32(pkt + 4, job_id);
        write_le64(pkt + 8, h_found[i]);
        sendto(sock, (const char*)pkt, 16, 0,
               (const struct sockaddr*)&cfg->pool_sa, sizeof cfg->pool_sa);
      }
    }

    if (cfg->duty < 100) {
      u64 work_ms = dt_launch ? dt_launch : 1ULL;
      u64 pause_ms = (work_ms * (100ULL - cfg->duty)) / cfg->duty;
      if (pause_ms > 2000ULL) pause_ms = 2000ULL;
      if (pause_ms > 0) sleep_ms((u32)pause_ms);
    }

    now = now_ms();
    if (now - last_report >= 5000ULL) {
      double mhs = (double)(total_hashes - last_hashes) / ((double)(now - last_report) / 1000.0) / 1e6;
      if (cfg->multi) {
        printf("[gpu%d %s] rate=%.2f MH/s (%.3f GH/s)  diff=%llu  ok=%llu  rej=%llu  blocks=%llu\n",
               cfg->device, cfg->worker, mhs, mhs / 1000.0, (unsigned long long)share_diff,
               (unsigned long long)shares_ok, (unsigned long long)shares_rej,
               (unsigned long long)blocks_found);
      } else {
        printf("rate=%.2f MH/s (%.3f GH/s)  diff=%llu  ok=%llu  rej=%llu  blocks=%llu\n",
               mhs, mhs / 1000.0, (unsigned long long)share_diff,
               (unsigned long long)shares_ok, (unsigned long long)shares_rej,
               (unsigned long long)blocks_found);
      }
      fflush(stdout);
      last_hashes = total_hashes;
      last_report = now;
    }
  }
}

#ifdef _WIN32
static DWORD WINAPI gpu_thread_entry(LPVOID arg) {
  run_gpu_worker((const GpuWorkerCfg*)arg);
  return 0;
}
#else
static void* gpu_thread_entry(void* arg) {
  run_gpu_worker((const GpuWorkerCfg*)arg);
  return NULL;
}
#endif

int main(int argc, char** argv) {
  const char* pool_arg = NULL;
  const char* addr_arg = NULL;
  const char* worker_arg = "gpu0";
  const char* devices_arg = NULL;
  int device = 0;
  int device_set = 0;
  u32 diff_hint = 28; // 2^28 = 268M default starting diff for GPUs
  u32 duty = 100;
  int bench = 0;
  int self_test = 0;
  u32 bench_secs = 3;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--pool") && i + 1 < argc) pool_arg = argv[++i];
    else if (!strcmp(argv[i], "--addr") && i + 1 < argc) addr_arg = argv[++i];
    else if (!strcmp(argv[i], "--worker") && i + 1 < argc) worker_arg = argv[++i];
    else if (!strcmp(argv[i], "--device") && i + 1 < argc) { device = atoi(argv[++i]); device_set = 1; }
    else if (!strcmp(argv[i], "--devices") && i + 1 < argc) devices_arg = argv[++i];
    else if (!strcmp(argv[i], "--diff-hint") && i + 1 < argc) diff_hint = (u32)strtoul(argv[++i], NULL, 10);
    else if (!strcmp(argv[i], "--duty") && i + 1 < argc) {
      duty = (u32)strtoul(argv[++i], NULL, 10);
      if (duty < 1 || duty > 100) {
        fprintf(stderr, "error: --duty must be between 1 and 100\n");
        return 1;
      }
    }
    else if (!strcmp(argv[i], "--bench")) bench = 1;
    else if (!strcmp(argv[i], "--self-test")) self_test = 1;
    else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) bench_secs = (u32)strtoul(argv[++i], NULL, 10);
    else {
      fprintf(stderr, "usage: kind-mine-cuda --pool HOST:PORT --addr <64-hex> [--worker NAME] [--device N | --devices all|0,1] [--diff-hint EXP] [--duty 1..100]\n"
                      "       kind-mine-cuda --bench [--seconds S] [--device N | --devices all|0,1]\n"
                      "       kind-mine-cuda --self-test [--device N | --devices all|0,1]\n");
      return 1;
    }
  }

  int devs[MAX_GPUS];
  int ndevs = 0;
  if (devices_arg) {
    ndevs = parse_devices(devices_arg, devs, MAX_GPUS);
    if (ndevs <= 0) return 1;
  } else if (device_set) {
    devs[0] = device;
    ndevs = 1;
  } else {
    devs[0] = 0;
    ndevs = 1;
  }

  if (self_test) {
    for (int i = 0; i < ndevs; i++) {
      if (ndevs > 1) printf("--- device %d ---\n", devs[i]);
      if (run_self_test(devs[i]) != 0) return 1;
    }
    return 0;
  }
  if (bench) {
    for (int i = 0; i < ndevs; i++) {
      if (ndevs > 1) printf("--- device %d ---\n", devs[i]);
      if (run_bench(devs[i], bench_secs ? bench_secs : 3) != 0) return 1;
    }
    return 0;
  }

  u8 addr[32];
  if (!pool_arg || !parse_hex32(addr_arg, addr)) {
    fprintf(stderr, "error: --pool HOST:PORT and valid 64-hex --addr are required\n");
    return 1;
  }
  const char* colon = strrchr(pool_arg, ':');
  if (!colon || colon == pool_arg) {
    fprintf(stderr, "error: --pool must be HOST:PORT\n");
    return 1;
  }
  char host[256];
  size_t hlen = (size_t)(colon - pool_arg);
  if (hlen >= sizeof host) hlen = sizeof host - 1;
  memcpy(host, pool_arg, hlen);
  host[hlen] = 0;
  int port = atoi(colon + 1);
  if (port <= 0 || port > 65535) {
    fprintf(stderr, "error: invalid port\n");
    return 1;
  }

#ifdef _WIN32
  WSADATA wsa;
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    fprintf(stderr, "error: WSAStartup failed\n");
    return 1;
  }
#endif

  struct hostent* he = gethostbyname(host);
  if (!he) {
    fprintf(stderr, "error: cannot resolve %s\n", host);
    return 1;
  }
  struct sockaddr_in pool_sa;
  memset(&pool_sa, 0, sizeof pool_sa);
  pool_sa.sin_family = AF_INET;
  pool_sa.sin_port = htons((u_short)port);
  memcpy(&pool_sa.sin_addr, he->h_addr_list[0], 4);

  GpuWorkerCfg cfgs[MAX_GPUS];
  for (int i = 0; i < ndevs; i++) {
    memset(&cfgs[i], 0, sizeof cfgs[i]);
    cfgs[i].device = devs[i];
    cfgs[i].multi = (ndevs > 1);
    cfgs[i].host = host;
    cfgs[i].port = port;
    cfgs[i].addr_hex = addr_arg;
    memcpy(cfgs[i].addr, addr, 32);
    cfgs[i].diff_hint = diff_hint;
    cfgs[i].duty = duty;
    cfgs[i].pool_sa = pool_sa;
    if (ndevs == 1) {
      snprintf(cfgs[i].worker, sizeof cfgs[i].worker, "%.8s", worker_arg);
    } else {
      snprintf(cfgs[i].worker, sizeof cfgs[i].worker, "%.6s%d", worker_arg, devs[i]);
    }
  }

  if (ndevs == 1) {
    run_gpu_worker(&cfgs[0]);
    return 0;
  }

#ifdef _WIN32
  HANDLE threads[MAX_GPUS];
  for (int i = 0; i < ndevs; i++) {
    threads[i] = CreateThread(NULL, 0, gpu_thread_entry, &cfgs[i], 0, NULL);
  }
  WaitForMultipleObjects((DWORD)ndevs, threads, TRUE, INFINITE);
#else
  pthread_t threads[MAX_GPUS];
  for (int i = 0; i < ndevs; i++) {
    pthread_create(&threads[i], NULL, gpu_thread_entry, &cfgs[i]);
  }
  for (int i = 0; i < ndevs; i++) {
    pthread_join(threads[i], NULL);
  }
#endif
  return 0;
}
