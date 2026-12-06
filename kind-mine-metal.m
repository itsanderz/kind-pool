// kind-mine-metal.m — Apple Silicon Metal GPU host client for Kind Pool (SPEC.md §9).
//
// Zero external dependencies beyond macOS Metal + Foundation frameworks.
// Speaks the identical 60-byte UDP pool protocol and 48-bit nonce space as kind-mine.cu.
//
// Build (macOS Apple Silicon):
//   clang -O3 -fobjc-arc -framework Metal -framework Foundation \
//         kind-mine-metal.m -o kind-mine-metal
//
// Usage:
//   ./kind-mine-metal --bench [--seconds 3]
//   ./kind-mine-metal --pool udp.kindeliapool.com:42010 --addr <64-hex> [--worker mac0] [--diff-hint 25]

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define MSG_HELLO     0x01
#define MSG_JOB       0x02
#define MSG_SHARE     0x03
#define MSG_ACK       0x04
#define MSG_KEEPALIVE 0x05
#define PROTO_VER     1
#define MAX_FOUND     64
#define GRID_THREADS  (262144u)
#define ITERS_PER_THR (32u)

typedef struct {
  u64 core[4];
  u64 target[4];
  u64 prefix_hi;
  u64 base_local;
  u32 iters;
  u32 max_found;
} JobParams;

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
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (u64)ts.tv_sec * 1000ULL + (u64)(ts.tv_nsec / 1000000ULL);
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

static id<MTLComputePipelineState> load_pipeline(id<MTLDevice> dev) {
  NSError* err = nil;
  NSString* src = [NSString stringWithContentsOfFile:@"kind-mine.metal"
                                            encoding:NSUTF8StringEncoding
                                               error:&err];
  if (!src) {
    fprintf(stderr, "error: cannot read kind-mine.metal in current directory\n");
    return nil;
  }
  id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
  if (!lib) {
    fprintf(stderr, "metal compile error: %s\n", [[err localizedDescription] UTF8String]);
    return nil;
  }
  id<MTLFunction> fn = [lib newFunctionWithName:@"mine_kernel"];
  return [dev newComputePipelineStateWithFunction:fn error:&err];
}

int main(int argc, char** argv) {
  @autoreleasepool {
    const char* pool_arg = NULL;
    const char* addr_arg = NULL;
    const char* worker_arg = "mac0";
    u32 diff_hint = 25;
    int bench = 0;
    u32 bench_secs = 3;

    for (int i = 1; i < argc; i++) {
      if (!strcmp(argv[i], "--pool") && i + 1 < argc) pool_arg = argv[++i];
      else if (!strcmp(argv[i], "--addr") && i + 1 < argc) addr_arg = argv[++i];
      else if (!strcmp(argv[i], "--worker") && i + 1 < argc) worker_arg = argv[++i];
      else if (!strcmp(argv[i], "--diff-hint") && i + 1 < argc) diff_hint = (u32)strtoul(argv[++i], NULL, 10);
      else if (!strcmp(argv[i], "--bench")) bench = 1;
      else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) bench_secs = (u32)strtoul(argv[++i], NULL, 10);
      else {
        fprintf(stderr, "usage: kind-mine-metal --pool HOST:PORT --addr <64-hex> [--worker NAME] [--diff-hint EXP]\n"
                        "       kind-mine-metal --bench [--seconds S]\n");
        return 1;
      }
    }

    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    if (!dev) { fprintf(stderr, "error: no Metal GPU available\n"); return 1; }
    id<MTLComputePipelineState> pso = load_pipeline(dev);
    if (!pso) return 1;
    id<MTLCommandQueue> queue = [dev newCommandQueue];

    id<MTLBuffer> bufParams = [dev newBufferWithLength:sizeof(JobParams) options:MTLResourceStorageModeShared];
    id<MTLBuffer> bufFound  = [dev newBufferWithLength:MAX_FOUND * sizeof(u64) options:MTLResourceStorageModeShared];
    id<MTLBuffer> bufCount  = [dev newBufferWithLength:sizeof(u32) options:MTLResourceStorageModeShared];
    u64 hashes_per_launch = (u64)GRID_THREADS * (u64)ITERS_PER_THR;
    NSUInteger tg = [pso maxTotalThreadsPerThreadgroup];
    if (tg > 256) tg = 256;

    if (bench) {
      JobParams* jp = (JobParams*)[bufParams contents];
      jp->core[0] = 0x0123456789abcdefULL; jp->core[1] = 0xfedcba9876543210ULL;
      jp->core[2] = 0x1111222233334444ULL; jp->core[3] = 0x5555666677778888ULL;
      compute_target(1ULL << 40, jp->target);
      jp->prefix_hi = 1ULL << 48;
      jp->iters = ITERS_PER_THR;
      jp->max_found = MAX_FOUND;

      u64 t0 = now_ms(), total = 0, local = 0;
      while (now_ms() - t0 < (u64)bench_secs * 1000ULL) {
        jp->base_local = local;
        *(u32*)[bufCount contents] = 0;
        id<MTLCommandBuffer> cb = [queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:bufParams offset:0 atIndex:0];
        [enc setBuffer:bufFound offset:0 atIndex:1];
        [enc setBuffer:bufCount offset:0 atIndex:2];
        [enc dispatchThreads:MTLSizeMake(GRID_THREADS, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        local += hashes_per_launch;
        total += hashes_per_launch;
      }
      double secs = (double)(now_ms() - t0) / 1000.0;
      double mhs = (double)total / secs / 1e6;
      printf("gpu: %s\nbench: elapsed=%.2fs hashes=%llu rate=%.2f MH/s (%.3f GH/s)\n",
             [[dev name] UTF8String], secs, (unsigned long long)total, mhs, mhs / 1000.0);
      return 0;
    }

    u8 addr[32];
    if (!pool_arg || !parse_hex32(addr_arg, addr)) {
      fprintf(stderr, "error: --pool HOST:PORT and valid 64-hex --addr are required\n");
      return 1;
    }
    const char* colon = strrchr(pool_arg, ':');
    if (!colon || colon == pool_arg) return 1;
    char host[256];
    size_t hlen = (size_t)(colon - pool_arg);
    if (hlen >= sizeof host) hlen = sizeof host - 1;
    memcpy(host, pool_arg, hlen); host[hlen] = 0;
    int port = atoi(colon + 1);
    struct hostent* he = gethostbyname(host);
    if (!he) { fprintf(stderr, "error: cannot resolve %s\n", host); return 1; }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);
    struct sockaddr_in pool_sa;
    memset(&pool_sa, 0, sizeof pool_sa);
    pool_sa.sin_family = AF_INET;
    pool_sa.sin_port = htons((u_short)port);
    memcpy(&pool_sa.sin_addr, he->h_addr_list[0], 4);

    u8 hello[44] = {0};
    if (diff_hint > 50) diff_hint = 50;
    hello[0] = 'K'; hello[1] = 'P'; hello[2] = MSG_HELLO;
    hello[3] = (u8)((PROTO_VER & 0x03u) | ((diff_hint & 0x3Fu) << 2));
    memcpy(hello + 4, addr, 32);
    size_t wlen = strlen(worker_arg); if (wlen > 8) wlen = 8;
    memcpy(hello + 36, worker_arg, wlen);
    sendto(sock, hello, 44, 0, (const struct sockaddr*)&pool_sa, sizeof pool_sa);

    printf("kind-mine-metal: gpu=%s pool=%s:%d worker=%s addr=%.12s...\n",
           [[dev name] UTF8String], host, port, worker_arg, addr_arg);
    fflush(stdout);

    JobParams* jp = (JobParams*)[bufParams contents];
    jp->iters = ITERS_PER_THR;
    jp->max_found = MAX_FOUND;
    u32 job_id = 0, prefix = 1;
    u64 share_diff = 1ULL << diff_hint, local = 0;
    u64 total_hashes = 0, last_hashes = 0, shares_ok = 0, shares_rej = 0, blocks = 0;
    int has_job = 0;
    u64 last_ka = now_ms(), last_rx = last_ka, last_rep = last_ka;

    for (;;) {
      for (;;) {
        u8 buf[256];
        ssize_t n = recvfrom(sock, buf, sizeof buf, 0, NULL, NULL);
        if (n <= 0) break;
        if (n < 4 || buf[0] != 'K' || buf[1] != 'P') continue;
        last_rx = now_ms();
        if (buf[2] == MSG_JOB && n == 60) {
          job_id = read_le32(buf + 4);
          for (int i = 0; i < 4; i++) jp->core[i] = read_le64(buf + 8 + 8 * i);
          prefix = read_le32(buf + 40);
          share_diff = read_le64(buf + 44);
          compute_target(share_diff, jp->target);
          jp->prefix_hi = ((u64)(prefix & 0xFFFFu)) << 48;
          local = 0;
          has_job = 1;
        } else if (buf[2] == MSG_ACK && n == 20) {
          u8 st = buf[3];
          u64 nd = read_le64(buf + 8);
          if (st == 0) shares_ok++;
          else if (st == 1) { shares_ok++; blocks++; }
          else if (st == 5) { has_job = 0; sendto(sock, hello, 44, 0, (const struct sockaddr*)&pool_sa, sizeof pool_sa); }
          else shares_rej++;
          if (nd >= 1 && nd != share_diff) { share_diff = nd; compute_target(share_diff, jp->target); }
        }
      }

      u64 now = now_ms();
      if (has_job && now - last_rx >= 25000ULL) has_job = 0;
      if (now - last_ka >= (has_job ? 10000ULL : 500ULL)) {
        if (!has_job) sendto(sock, hello, 44, 0, (const struct sockaddr*)&pool_sa, sizeof pool_sa);
        else { u8 ka[4] = {'K', 'P', MSG_KEEPALIVE, 0}; sendto(sock, ka, 4, 0, (const struct sockaddr*)&pool_sa, sizeof pool_sa); }
        last_ka = now;
      }
      if (!has_job) { usleep(10000); continue; }

      jp->base_local = local;
      *(u32*)[bufCount contents] = 0;
      id<MTLCommandBuffer> cb = [queue commandBuffer];
      id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
      [enc setComputePipelineState:pso];
      [enc setBuffer:bufParams offset:0 atIndex:0];
      [enc setBuffer:bufFound offset:0 atIndex:1];
      [enc setBuffer:bufCount offset:0 atIndex:2];
      [enc dispatchThreads:MTLSizeMake(GRID_THREADS, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
      [enc endEncoding];
      [cb commit];
      [cb waitUntilCompleted];
      total_hashes += hashes_per_launch;
      local = (local + hashes_per_launch) & 0x0000FFFFFFFFFFFFULL;

      u32 nf = *(u32*)[bufCount contents];
      if (nf > MAX_FOUND) nf = MAX_FOUND;
      u64* nonces = (u64*)[bufFound contents];
      for (u32 i = 0; i < nf; i++) {
        u8 pkt[16] = {'K', 'P', MSG_SHARE, 0};
        write_le32(pkt + 4, job_id);
        write_le64(pkt + 8, nonces[i]);
        sendto(sock, pkt, 16, 0, (const struct sockaddr*)&pool_sa, sizeof pool_sa);
      }

      now = now_ms();
      if (now - last_rep >= 5000ULL) {
        double mhs = (double)(total_hashes - last_hashes) / ((double)(now - last_rep) / 1000.0) / 1e6;
        printf("rate=%.2f MH/s (%.3f GH/s)  diff=%llu  ok=%llu  rej=%llu  blocks=%llu\n",
               mhs, mhs / 1000.0, (unsigned long long)share_diff,
               (unsigned long long)shares_ok, (unsigned long long)shares_rej, (unsigned long long)blocks);
        fflush(stdout);
        last_hashes = total_hashes;
        last_rep = now;
      }
    }
  }
}
