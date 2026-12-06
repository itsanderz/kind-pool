// kind-mine.c — standalone fast CPU miner for Kind Pool (SPEC.md §9).
//
// Zero external dependencies. Uses register-resident Keccak-f[1600] specialized
// for the 40-byte SHA3-256(core || le64(nonc)) mining inner loop.
//
// Build (Linux/macOS): gcc -O3 -march=native -pthread kind-mine.c -o kind-mine
// Build (Windows/MinGW): gcc -O3 -pthread kind-mine.c -lws2_32 -o kind-mine.exe
//
// Usage:
//   kind-mine --pool HOST:PORT --addr <64-hex> [--worker NAME] [--threads N]
//   kind-mine --bench [--threads N] [--seconds S]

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
  #include <netdb.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <unistd.h>
  typedef int sock_t;
  #define SOCK_BAD (-1)
  #define sock_close close
  static void sleep_ms(unsigned ms) { usleep(ms * 1000u); }
#endif

#include <pthread.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned __int128 u128;

// Protocol constants (must match pool.py)
#define MSG_HELLO     0x01
#define MSG_JOB       0x02
#define MSG_SHARE     0x03
#define MSG_ACK       0x04
#define MSG_KEEPALIVE 0x05
#define PROTO_VER     1

static const u64 KECCAK_ROUND[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
  0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
  0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
  0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
  0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
  0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
  0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
  0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const u32 KECCAK_TURN[24] = {
  1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
  27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44,
};

static const u32 KECCAK_LANE[24] = {
  10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1,
};

static inline u64 rol64(u64 x, u32 n) {
  return (x << n) | (x >> (64u - n));
}

// Register-resident Keccak-f[1600] specialized for 40-byte SHA3-256(core || nonc).
static inline void sha3_core_nonc(const u64 core[4], u64 nonc, u64 out[4]) {
  u64 lane[25];
  lane[0] = core[0];
  lane[1] = core[1];
  lane[2] = core[2];
  lane[3] = core[3];
  lane[4] = nonc;
  lane[5] = 0x06ULL;
  for (u32 i = 6; i < 16; i++) lane[i] = 0;
  lane[16] = 0x8000000000000000ULL;
  for (u32 i = 17; i < 25; i++) lane[i] = 0;

  u64 b[25], c[5], d[5];
  for (u32 round = 0; round < 24; round++) {
    for (u32 x = 0; x < 5; x++) {
      c[x] = lane[x] ^ lane[x + 5] ^ lane[x + 10] ^ lane[x + 15] ^ lane[x + 20];
    }
    for (u32 x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
    }
    for (u32 y = 0; y < 25; y += 5) {
      for (u32 x = 0; x < 5; x++) {
        b[y + x] = lane[y + x] ^ d[x];
      }
    }
    u64 t = b[1];
    for (u32 i = 0; i < 24; i += 6) {
      for (u32 k = i; k < i + 6; k++) {
        u32 j = KECCAK_LANE[k];
        u64 u = b[j];
        b[j] = rol64(t, KECCAK_TURN[k]);
        t = u;
      }
    }
    for (u32 y = 0; y < 25; y += 5) {
      for (u32 x = 0; x < 5; x++) {
        lane[y + x] = b[y + x] ^ (~b[y + (x + 1) % 5] & b[y + (x + 2) % 5]);
      }
    }
    lane[0] ^= KECCAK_ROUND[round];
  }
  out[0] = lane[0];
  out[1] = lane[1];
  out[2] = lane[2];
  out[3] = lane[3];
}

// Exact share check: hash * share_diff < 2^256 (little-endian 4x u64).
static inline u32 share_meets(u64 share_diff, const u64 h[4]) {
  if (share_diff <= 1) return 1;
  // Fast upper-limb rejection: if h[3] * share_diff >= 2^64, product >= 2^256.
  u128 hi = (u128)h[3] * share_diff;
  if (hi >> 64) return 0;
  u128 carry = 0;
  for (u32 i = 0; i < 4; i++) {
    carry += (u128)h[i] * share_diff;
    carry >>= 64;
  }
  return carry == 0;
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

// Shared mining state
typedef struct {
  pthread_mutex_t lock;
  u32  job_id;
  u64  core[4];
  u32  nonce_prefix;
  u64  share_diff;
  u32  block_mant;
  int32_t block_expo;
  int  has_job;
  volatile int stop;

  sock_t sock;
  struct sockaddr_in pool_sa;

  u64  total_hashes;
  u64  shares_sent;
  u64  shares_ok;
  u64  shares_rej;
  u64  blocks_found;
} State;

typedef struct {
  State* st;
  u32    tid;
  u32    nthreads;
} WorkerArg;

static void send_share(State* st, u32 job_id, u64 nonc) {
  u8 pkt[16];
  pkt[0] = 'K'; pkt[1] = 'P'; pkt[2] = MSG_SHARE; pkt[3] = 0;
  write_le32(pkt + 4, job_id);
  write_le64(pkt + 8, nonc);
  sendto(st->sock, (const char*)pkt, (int)sizeof pkt, 0,
         (const struct sockaddr*)&st->pool_sa, sizeof st->pool_sa);
}

static void* mine_thread(void* arg) {
  WorkerArg* wa = (WorkerArg*)arg;
  State* st = wa->st;
  u32 tid = wa->tid;
  u32 nthreads = wa->nthreads;
  u64 local = (u64)tid;

  while (!st->stop) {
    pthread_mutex_lock(&st->lock);
    int has_job = st->has_job;
    u32 job_id = st->job_id;
    u64 core[4] = {st->core[0], st->core[1], st->core[2], st->core[3]};
    u32 prefix = st->nonce_prefix;
    u64 s_diff = st->share_diff;
    pthread_mutex_unlock(&st->lock);

    if (!has_job) {
      sleep_ms(10);
      continue;
    }

    u64 out[4];
    const u32 batch = 4096;
    for (u32 i = 0; i < batch; i++) {
      // Top 16 bits = worker prefix, low 48 bits = local counter (281T nonces/job)
      u64 nonc = (((u64)(prefix & 0xFFFFu)) << 48) | (local & 0x0000FFFFFFFFFFFFULL);
      local += (u64)nthreads;
      sha3_core_nonc(core, nonc, out);
      if (share_meets(s_diff, out)) {
        send_share(st, job_id, nonc);
        pthread_mutex_lock(&st->lock);
        st->shares_sent++;
        pthread_mutex_unlock(&st->lock);
        // Check if job changed after sending
        if (st->job_id != job_id || st->stop) break;
      }
    }
    pthread_mutex_lock(&st->lock);
    st->total_hashes += batch;
    pthread_mutex_unlock(&st->lock);
  }
  return NULL;
}

typedef struct {
  u64 hashes;
  u32 tid;
  volatile int* stop;
} BenchArg;

static void* bench_thread(void* arg) {
  BenchArg* ba = (BenchArg*)arg;
  u64 core[4] = {0x0123456789abcdefULL, 0xfedcba9876543210ULL,
                 0x1111222233334444ULL, 0x5555666677778888ULL};
  u64 out[4];
  u64 nonc = ((u64)ba->tid << 40);
  u64 count = 0;
  u64 sink = 0;
  while (!(*ba->stop)) {
    for (u32 i = 0; i < 8192; i++) {
      sha3_core_nonc(core, nonc++, out);
      sink ^= out[3];
    }
    count += 8192;
  }
  if (sink == 1) printf(" "); // prevent dead-code elimination
  ba->hashes = count;
  return NULL;
}

static int run_bench(u32 threads, u32 seconds) {
  volatile int stop = 0;
  pthread_t* th = calloc(threads, sizeof *th);
  BenchArg* ba = calloc(threads, sizeof *ba);
  u64 t0 = now_ms();
  for (u32 i = 0; i < threads; i++) {
    ba[i].tid = i;
    ba[i].stop = &stop;
    pthread_create(&th[i], NULL, bench_thread, &ba[i]);
  }
  sleep_ms(seconds * 1000u);
  stop = 1;
  u64 total = 0;
  for (u32 i = 0; i < threads; i++) {
    pthread_join(th[i], NULL);
    total += ba[i].hashes;
  }
  u64 dt = now_ms() - t0;
  double secs = dt > 0 ? (double)dt / 1000.0 : 1.0;
  double mhs = (double)total / secs / 1e6;
  printf("bench: threads=%u elapsed=%.2fs hashes=%llu rate=%.2f MH/s\n",
         threads, secs, (unsigned long long)total, mhs);
  free(th);
  free(ba);
  return 0;
}

int main(int argc, char** argv) {
  const char* pool_arg = NULL;
  const char* addr_arg = NULL;
  const char* worker_arg = "rig1";
  u32 threads = 1;
  u32 diff_hint = 0;
  int bench = 0;
  u32 bench_secs = 3;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--pool") && i + 1 < argc) pool_arg = argv[++i];
    else if (!strcmp(argv[i], "--addr") && i + 1 < argc) addr_arg = argv[++i];
    else if (!strcmp(argv[i], "--worker") && i + 1 < argc) worker_arg = argv[++i];
    else if (!strcmp(argv[i], "--threads") && i + 1 < argc) threads = (u32)strtoul(argv[++i], NULL, 10);
    else if (!strcmp(argv[i], "--diff-hint") && i + 1 < argc) diff_hint = (u32)strtoul(argv[++i], NULL, 10);
    else if (!strcmp(argv[i], "--bench")) bench = 1;
    else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) bench_secs = (u32)strtoul(argv[++i], NULL, 10);
    else {
      fprintf(stderr, "usage: kind-mine --pool HOST:PORT --addr <64-hex> [--worker NAME] [--threads N] [--diff-hint EXP]\n"
                      "       kind-mine --bench [--threads N] [--seconds S]\n");
      return 1;
    }
  }
  if (threads < 1) threads = 1;
  if (bench) return run_bench(threads, bench_secs ? bench_secs : 3);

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

  State st;
  memset(&st, 0, sizeof st);
  pthread_mutex_init(&st.lock, NULL);
  st.sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (st.sock == SOCK_BAD) {
    fprintf(stderr, "error: socket failed\n");
    return 1;
  }
  st.pool_sa.sin_family = AF_INET;
  st.pool_sa.sin_port = htons((u_short)port);
  memcpy(&st.pool_sa.sin_addr, he->h_addr_list[0], 4);

#ifdef _WIN32
  DWORD tv = 500;
  setsockopt(st.sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
#else
  struct timeval tv = {0, 500000};
  setsockopt(st.sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
#endif

  // Build HELLO packet (44 bytes; byte 3 packs ver in low 2 bits + diff_hint_exp in high 6 bits)
  u8 hello[44];
  memset(hello, 0, sizeof hello);
  if (diff_hint > 50) diff_hint = 50;
  hello[0] = 'K'; hello[1] = 'P'; hello[2] = MSG_HELLO;
  hello[3] = (u8)((PROTO_VER & 0x03u) | ((diff_hint & 0x3Fu) << 2));
  memcpy(hello + 4, addr, 32);
  size_t wlen = strlen(worker_arg);
  if (wlen > 8) wlen = 8;
  memcpy(hello + 36, worker_arg, wlen);

  sendto(st.sock, (const char*)hello, (int)sizeof hello, 0,
         (const struct sockaddr*)&st.pool_sa, sizeof st.pool_sa);

  pthread_t* th = calloc(threads, sizeof *th);
  WorkerArg* wa = calloc(threads, sizeof *wa);
  for (u32 i = 0; i < threads; i++) {
    wa[i].st = &st;
    wa[i].tid = i;
    wa[i].nthreads = threads;
    pthread_create(&th[i], NULL, mine_thread, &wa[i]);
  }

  printf("kind-mine: pool=%s:%d worker=%s threads=%u addr=%.12s...\n",
         host, port, worker_arg, threads, addr_arg);
  fflush(stdout);

  u64 last_keepalive = now_ms();
  u64 last_rx = last_keepalive;
  u64 last_report = last_keepalive;
  u64 last_hashes = 0;

  while (!st.stop) {
    u8 buf[256];
    int n = recvfrom(st.sock, (char*)buf, (int)sizeof buf, 0, NULL, NULL);
    u64 now = now_ms();

    if (n >= 4 && buf[0] == 'K' && buf[1] == 'P') {
      last_rx = now;
      if (buf[2] == MSG_JOB && n == 60) {
        u32 job_id = read_le32(buf + 4);
        u64 core[4];
        for (u32 i = 0; i < 4; i++) core[i] = read_le64(buf + 8 + 8 * i);
        u32 prefix = read_le32(buf + 40);
        u64 s_diff = read_le64(buf + 44);
        u32 mant = read_le32(buf + 52);
        int32_t expo = (int32_t)read_le32(buf + 56);

        pthread_mutex_lock(&st.lock);
        st.job_id = job_id;
        for (u32 i = 0; i < 4; i++) st.core[i] = core[i];
        st.nonce_prefix = prefix;
        st.share_diff = s_diff;
        st.block_mant = mant;
        st.block_expo = expo;
        st.has_job = 1;
        pthread_mutex_unlock(&st.lock);
      } else if (buf[2] == MSG_ACK && n == 20) {
        u8 status = buf[3];
        u64 next_diff = read_le64(buf + 8);
        pthread_mutex_lock(&st.lock);
        if (status == 0) {
          st.shares_ok++;
          if (next_diff >= 1) st.share_diff = next_diff;
        } else if (status == 1) {
          st.shares_ok++;
          st.blocks_found++;
          if (next_diff >= 1) st.share_diff = next_diff;
        } else if (status == 5) {
          // Pool restarted or forgot us: re-register immediately
          st.has_job = 0;
          sendto(st.sock, (const char*)hello, (int)sizeof hello, 0,
                 (const struct sockaddr*)&st.pool_sa, sizeof st.pool_sa);
        } else {
          st.shares_rej++;
          if (next_diff >= 1) st.share_diff = next_diff;
        }
        pthread_mutex_unlock(&st.lock);
      } else if (buf[2] == MSG_KEEPALIVE && n == 4) {
        // 4-byte pong confirms pool still tracks this worker
      }
    }

    if (st.has_job && now - last_rx >= 25000ULL) {
      // Pool silent (e.g. restarted): drop stale job and re-register
      pthread_mutex_lock(&st.lock);
      st.has_job = 0;
      pthread_mutex_unlock(&st.lock);
    }

    u64 retry_ms = st.has_job ? 10000ULL : 500ULL;
    if (now - last_keepalive >= retry_ms) {
      if (!st.has_job) {
        sendto(st.sock, (const char*)hello, (int)sizeof hello, 0,
               (const struct sockaddr*)&st.pool_sa, sizeof st.pool_sa);
      } else {
        u8 ka[4] = {'K', 'P', MSG_KEEPALIVE, 0};
        sendto(st.sock, (const char*)ka, 4, 0,
               (const struct sockaddr*)&st.pool_sa, sizeof st.pool_sa);
      }
      last_keepalive = now;
    }

    if (now - last_report >= 5000ULL) {
      pthread_mutex_lock(&st.lock);
      u64 h = st.total_hashes;
      u64 ok = st.shares_ok;
      u64 rej = st.shares_rej;
      u64 blk = st.blocks_found;
      u64 sd = st.share_diff;
      pthread_mutex_unlock(&st.lock);
      double mhs = (double)(h - last_hashes) / ((double)(now - last_report) / 1000.0) / 1e6;
      printf("rate=%.2f MH/s  diff=%llu  ok=%llu  rej=%llu  blocks=%llu\n",
             mhs, (unsigned long long)sd, (unsigned long long)ok,
             (unsigned long long)rej, (unsigned long long)blk);
      fflush(stdout);
      last_hashes = h;
      last_report = now;
    }
  }

  for (u32 i = 0; i < threads; i++) pthread_join(th[i], NULL);
  sock_close(st.sock);
  free(th);
  free(wa);
  return 0;
}
