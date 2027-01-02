/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * dotfiles-ebpf-guard.c — First-party, zero-telemetry Linux eBPF event
 * collector, synchronous kernel outbound C2 guard, and anti-sniffing
 * AF_UNIX telemetry stream server.
 *
 * Design & security invariants:
 *   1. ZERO external dependencies (compiles with gcc -O2 -Wall -Wextra -Werror
 *      -fPIE -pie -Wl,-z,relro,-z,now against standard <linux/bpf.h>).
 *   2. ZERO outbound network capability — never opens AF_INET/AF_INET6 sockets;
 *      hardened systemd unit restricts RestrictAddressFamilies=AF_UNIX.
 *   3. Kernel eBPF hooks (attached to cgroupv2 /sys/fs/cgroup & raw tracepoint):
 *      - cgroup/connect4 & cgroup/connect6 (BPF_PROG_TYPE_CGROUP_SOCK_ADDR):
 *        synchronously observes EVERY outbound IPv4/IPv6 connect() (including
 *        sub-millisecond ephemeral beacons) and drops Tier-1 C2 / local-deny
 *        prefixes in-kernel (-EPERM) via BPF_MAP_TYPE_LPM_TRIE before a single
 *        TCP SYN or UDP packet leaves the host.
 *      - raw_tracepoint/sched_process_exec: observes EVERY execve()/execveat()
 *        system-wide into a 256 KiB BPF_MAP_TYPE_RINGBUF so short-lived
 *        staging binaries in /tmp, /dev/shm, or /var/tmp cannot vanish between
 *        userspace /proc polls.
 *   4. Anti-sniffing / anti-piggybacking AF_UNIX socket (/run/dotfiles-ebpf/events.sock):
 *      - Enforces SO_PEERCRED + TracerPid==0 + clean /proc/<pid>/environ +
 *        root-owned /proc/<pid>/exe + in-process FIPS 180-4 SHA-256 verification
 *        of the peer script against root-owned immutable
 *        /etc/dotfiles/collector-hashes.sha256 BEFORE sending a single byte.
 *      - Active Sniffer Tripwire: any unauthorized peer receives 0 bytes,
 *        immediate close(), and triggers a persistent TAMPER_SNIFF alert
 *        surfaced immediately on the security panel and root security log.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef BPF_RINGBUF_BUSY_BIT
#define BPF_RINGBUF_BUSY_BIT    (1U << 31)
#endif
#ifndef BPF_RINGBUF_DISCARD_BIT
#define BPF_RINGBUF_DISCARD_BIT (1U << 30)
#endif
#ifndef BPF_RINGBUF_HDR_SZ
#define BPF_RINGBUF_HDR_SZ      8U
#endif
#define BPF_FUNC_PROBE_READ_KERNEL     113
#define BPF_FUNC_PROBE_READ_KERNEL_STR 115

/* ── Default system paths ──────────────────────────────────────────────── */
#define DEFAULT_SOCK_DIR        "/run/dotfiles-ebpf"
#define DEFAULT_SOCK_PATH       "/run/dotfiles-ebpf/events.sock"
#define DEFAULT_CGROUP_PATH     "/sys/fs/cgroup"
#define DEFAULT_COLLECTOR_HASH  "/etc/dotfiles/collector-hashes.sha256"
#define DEFAULT_THREAT_JSON     "/var/lib/dotfiles/threat-intel/index.json"
#define DEFAULT_TIER1_CONF      "/var/lib/dotfiles/threat-intel/tier1-ebpf.conf"
#define DEFAULT_LOCAL_DENY      "/var/lib/dotfiles/threat-intel/local-deny.conf"
#define DEFAULT_LOCAL_ALLOW     "/var/lib/dotfiles/threat-intel/local-allow.conf"
#define DEFAULT_BTF_VMLINUX     "/sys/kernel/btf/vmlinux"
#define ROOT_NET_DEFENSE_PROBE  "/usr/local/lib/dotfiles/net-defense-probe"
#define ROOT_EBPF_GUARD_BIN     "/usr/local/lib/dotfiles/dotfiles-ebpf-guard"

/* ── Event kinds & ring capacities ─────────────────────────────────────── */
#define EV_KIND_CONNECT4  1
#define EV_KIND_CONNECT6  2
#define EV_KIND_EXEC      3
#define EV_KIND_SENDMSG4  4
#define EV_KIND_SENDMSG6  5

#define MAX_RECENT_CONNS  128
#define MAX_RECENT_BLOCKS  64
#define MAX_RECENT_EXECS   64
#define MAX_SNIFF_ALERTS   32
#define MAX_IOC_ENTRIES 65536
#define MAX_ALLOW_ENTRIES 1024

struct ebpf_event {
    uint64_t ts_ns;
    uint32_t pid;
    uint32_t uid;
    uint16_t dport;
    uint8_t  kind;
    uint8_t  blocked;
    uint8_t  proto;
    uint8_t  _pad[3];
    uint8_t  dst[16];
    char     comm[16];
    uint64_t _rsv;
    char     filename[192];
};

_Static_assert(offsetof(struct ebpf_event, filename) == 64, "ebpf_event base header must be 64 bytes");
_Static_assert(sizeof(struct ebpf_event) == 256, "ebpf_event must be 256 bytes");

struct lpm_v4_key {
    uint32_t prefixlen;
    uint8_t  data[4];
};

struct lpm_v6_key {
    uint32_t prefixlen;
    uint8_t  data[16];
};

struct conn_rec {
    time_t   ts;
    uint32_t pid;
    uint32_t uid;
    uint16_t dport;
    uint8_t  family;
    uint8_t  proto;
    uint8_t  blocked;
    char     dst[INET6_ADDRSTRLEN];
    char     comm[16];
    char     exe[192];
};

struct exec_rec {
    time_t   ts;
    uint32_t pid;
    uint32_t uid;
    char     comm[16];
    char     exe[192];
};

struct sniff_rec {
    time_t   ts;
    uint32_t pid;
    uint32_t uid;
    char     comm[16];
    char     exe[192];
    char     reason[96];
};

struct guard_state {
    bool     active;
    bool     enforce;
    bool     hooks_connect4;
    bool     hooks_connect6;
    bool     hooks_udp4;
    bool     hooks_udp6;
    bool     hooks_exec;
    uid_t    owner_uid;
    gid_t    owner_gid;
    char     collector_hash_path[PATH_MAX];
    char     threat_json_path[PATH_MAX];
    char     tier1_conf_path[PATH_MAX];
    char     local_deny_path[PATH_MAX];
    char     local_allow_path[PATH_MAX];
    bool     selftest_allow_nonroot_exe;

    int      rb_fd;
    int      lpm_v4_fd;
    int      lpm_v6_fd;
    int      cfg_fd;
    int      prog_c4_fd;
    int      prog_c6_fd;
    int      prog_u4_fd;
    int      prog_u6_fd;
    int      prog_exec_fd;
    int      tp_exec_fd;
    int      cgroup_fd;

    size_t   page_sz;
    size_t   ring_sz;
    void    *rb_cons_map;
    void    *rb_prod_map;

    uint32_t ioc_v4_count;
    uint32_t ioc_v6_count;
    uint32_t ioc_v4_mapped_count;
    uint64_t connects_total;
    uint64_t execs_total;
    uint64_t blocked_total;
    uint64_t sniff_total;

    struct conn_rec  recent_conns[MAX_RECENT_CONNS];
    size_t           recent_conns_head;
    size_t           recent_conns_count;

    struct conn_rec  recent_blocks[MAX_RECENT_BLOCKS];
    size_t           recent_blocks_head;
    size_t           recent_blocks_count;

    struct exec_rec  recent_execs[MAX_RECENT_EXECS];
    size_t           recent_execs_head;
    size_t           recent_execs_count;

    struct sniff_rec sniff_alerts[MAX_SNIFF_ALERTS];
    size_t           sniff_head;
    size_t           sniff_count;
};

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

static void on_sigterm(int sig) {
    (void)sig;
    g_stop = 1;
}

static void on_sighup(int sig) {
    (void)sig;
    g_reload = 1;
}

/* ── Compact FIPS 180-4 SHA-256 (in-process, zero external binaries) ───── */
struct sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
};

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(struct sha256_ctx *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) |
               ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(struct sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

static void sha256_update(struct sha256_ctx *ctx, const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = buf[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final_hex(struct sha256_ctx *ctx, char out_hex[65]) {
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0x00;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffU);
    }
    sha256_transform(ctx, ctx->data);
    static const char hex[] = "0123456789abcdef";
    for (int j = 0; j < 8; ++j) {
        uint32_t v = ctx->state[j];
        out_hex[j * 8 + 0] = hex[(v >> 28) & 0xfU];
        out_hex[j * 8 + 1] = hex[(v >> 24) & 0xfU];
        out_hex[j * 8 + 2] = hex[(v >> 20) & 0xfU];
        out_hex[j * 8 + 3] = hex[(v >> 16) & 0xfU];
        out_hex[j * 8 + 4] = hex[(v >> 12) & 0xfU];
        out_hex[j * 8 + 5] = hex[(v >> 8) & 0xfU];
        out_hex[j * 8 + 6] = hex[(v >> 4) & 0xfU];
        out_hex[j * 8 + 7] = hex[v & 0xfU];
    }
    out_hex[64] = '\0';
}

static int sha256_file_nofollow(const char *path, char out_hex[65]) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    uint8_t buf[16384];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        sha256_update(&ctx, buf, (size_t)n);
    }
    close(fd);
    if (n < 0) return -1;
    sha256_final_hex(&ctx, out_hex);
    return 0;
}

/* ── BPF syscall & instruction helpers ─────────────────────────────────── */
static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size) {
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

#define INSN_RAW(CODE, DST, SRC, OFF, IMM) \
    ((struct bpf_insn){ .code = (CODE), .dst_reg = (DST), .src_reg = (SRC), .off = (OFF), .imm = (IMM) })

#define INSN_MOV64_REG(DST, SRC)    INSN_RAW(BPF_ALU64 | BPF_MOV | BPF_X, DST, SRC, 0, 0)
#define INSN_MOV64_IMM(DST, IMM)    INSN_RAW(BPF_ALU64 | BPF_MOV | BPF_K, DST, 0, 0, IMM)
#define INSN_ALU64_IMM(OP, DST, IMM) INSN_RAW(BPF_ALU64 | (OP) | BPF_K, DST, 0, 0, IMM)
#define INSN_LDX_MEM(SZ, DST, SRC, OFF) INSN_RAW(BPF_LDX | BPF_SIZE(SZ) | BPF_MEM, DST, SRC, OFF, 0)
#define INSN_STX_MEM(SZ, DST, SRC, OFF) INSN_RAW(BPF_STX | BPF_SIZE(SZ) | BPF_MEM, DST, SRC, OFF, 0)
#define INSN_ST_MEM(SZ, DST, OFF, IMM)  INSN_RAW(BPF_ST | BPF_SIZE(SZ) | BPF_MEM, DST, 0, OFF, IMM)
#define INSN_JMP_IMM(OP, DST, IMM, OFF) INSN_RAW(BPF_JMP | (OP) | BPF_K, DST, 0, OFF, IMM)
#define INSN_CALL(FUNC)             INSN_RAW(BPF_JMP | BPF_CALL, 0, 0, 0, FUNC)
#define INSN_EXIT()                 INSN_RAW(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
#define INSN_LD_MAP_FD(DST, FD) \
    INSN_RAW(BPF_LD | BPF_DW | BPF_IMM, DST, BPF_PSEUDO_MAP_FD, 0, (int32_t)(FD)), \
    INSN_RAW(0, 0, 0, 0, 0)

/*
 * Build BPF_PROG_TYPE_CGROUP_SOCK_ADDR program for IPv4 connect() or udp4_sendmsg():
 *   r6 = ctx (struct bpf_sock_addr *)
 *   r7 = blocked flag (0 or 1)
 *   Stack layout:
 *     fp - 64 .. fp - 1 : struct ebpf_event (64 bytes)
 *     fp - 72 .. fp - 65: struct lpm_v4_key (8 bytes: prefixlen=32, ip4)
 *     fp - 76 .. fp - 73: uint32_t cfg_key = 0
 */
static size_t build_sock_addr4_prog(struct bpf_insn *out, size_t cap,
                                    int rb_fd, int lpm_v4_fd, int cfg_fd,
                                    uint8_t ev_kind, bool skip_loopback_unblocked) {
    size_t n = 0;
#define EMIT(INS) do { if (n >= cap) return 0; out[n++] = (INS); } while (0)
#define EMIT_MAP(REG, FD) do { \
    if (n + 2 > cap) return 0; \
    out[n++] = INSN_RAW(BPF_LD | BPF_DW | BPF_IMM, (REG), BPF_PSEUDO_MAP_FD, 0, (int32_t)(FD)); \
    out[n++] = INSN_RAW(0, 0, 0, 0, 0); \
} while (0)

    EMIT(INSN_MOV64_REG(BPF_REG_6, BPF_REG_1));
    EMIT(INSN_MOV64_IMM(BPF_REG_7, 0));

    for (int off = -64; off < 0; off += 8) {
        EMIT(INSN_ST_MEM(BPF_DW, BPF_REG_10, (int16_t)off, 0));
    }

    EMIT(INSN_CALL(BPF_FUNC_ktime_get_ns));
    EMIT(INSN_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, -64 + (int16_t)offsetof(struct ebpf_event, ts_ns)));

    EMIT(INSN_CALL(BPF_FUNC_get_current_pid_tgid));
    EMIT(INSN_ALU64_IMM(BPF_RSH, BPF_REG_0, 32));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_0, -64 + (int16_t)offsetof(struct ebpf_event, pid)));

    EMIT(INSN_CALL(BPF_FUNC_get_current_uid_gid));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_0, -64 + (int16_t)offsetof(struct ebpf_event, uid)));

    EMIT(INSN_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_1, -64 + (int32_t)offsetof(struct ebpf_event, comm)));
    EMIT(INSN_MOV64_IMM(BPF_REG_2, 16));
    EMIT(INSN_CALL(BPF_FUNC_get_current_comm));

    EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_6, (int16_t)offsetof(struct bpf_sock_addr, user_ip4)));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_1, -64 + (int16_t)offsetof(struct ebpf_event, dst)));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_1, -68));
    EMIT(INSN_ST_MEM(BPF_W, BPF_REG_10, -72, 32));

    EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, (int16_t)offsetof(struct bpf_sock_addr, user_port)));
    EMIT(INSN_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_2, -64 + (int16_t)offsetof(struct ebpf_event, dport)));

    if (ev_kind == EV_KIND_SENDMSG4) {
        EMIT(INSN_ST_MEM(BPF_B, BPF_REG_10, -64 + (int16_t)offsetof(struct ebpf_event, proto), IPPROTO_UDP));
    } else {
        EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_6, (int16_t)offsetof(struct bpf_sock_addr, protocol)));
        EMIT(INSN_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_3, -64 + (int16_t)offsetof(struct ebpf_event, proto)));
    }
    EMIT(INSN_ST_MEM(BPF_B, BPF_REG_10, -64 + (int16_t)offsetof(struct ebpf_event, kind), ev_kind));

    EMIT_MAP(BPF_REG_1, lpm_v4_fd);
    EMIT(INSN_MOV64_REG(BPF_REG_2, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_2, -72));
    EMIT(INSN_CALL(BPF_FUNC_map_lookup_elem));
    size_t jmp_miss = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));

    EMIT(INSN_ST_MEM(BPF_W, BPF_REG_10, -76, 0));
    EMIT_MAP(BPF_REG_1, cfg_fd);
    EMIT(INSN_MOV64_REG(BPF_REG_2, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_2, -76));
    EMIT(INSN_CALL(BPF_FUNC_map_lookup_elem));
    size_t jmp_nocfg = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));
    EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_0, 0));
    size_t jmp_noenf = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 0));
    EMIT(INSN_MOV64_IMM(BPF_REG_7, 1));

    out[jmp_miss].off = (int16_t)(n - jmp_miss - 1);
    out[jmp_nocfg].off = (int16_t)(n - jmp_nocfg - 1);
    out[jmp_noenf].off = (int16_t)(n - jmp_noenf - 1);

    size_t jmp_lo_skip = 0;
    bool has_lo_skip = false;
    if (skip_loopback_unblocked) {
        size_t jmp_is_blocked = n;
        EMIT(INSN_JMP_IMM(BPF_JNE, BPF_REG_7, 0, 0));
        EMIT(INSN_LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_10, -68));
        jmp_lo_skip = n;
        has_lo_skip = true;
        EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_1, 127, 0));
        out[jmp_is_blocked].off = (int16_t)(n - jmp_is_blocked - 1);
    }

    EMIT(INSN_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_7, -64 + (int16_t)offsetof(struct ebpf_event, blocked)));

    EMIT_MAP(BPF_REG_1, rb_fd);
    EMIT(INSN_MOV64_REG(BPF_REG_2, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_2, -64));
    EMIT(INSN_MOV64_IMM(BPF_REG_3, (int32_t)offsetof(struct ebpf_event, filename)));
    EMIT(INSN_MOV64_IMM(BPF_REG_4, 0));
    EMIT(INSN_CALL(BPF_FUNC_ringbuf_output));

    size_t jmp_allow = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_7, 0, 0));
    EMIT(INSN_MOV64_IMM(BPF_REG_0, 0));
    EMIT(INSN_EXIT());

    out[jmp_allow].off = (int16_t)(n - jmp_allow - 1);
    if (has_lo_skip) {
        out[jmp_lo_skip].off = (int16_t)(n - jmp_lo_skip - 1);
    }
    EMIT(INSN_MOV64_IMM(BPF_REG_0, 1));
    EMIT(INSN_EXIT());
#undef EMIT_MAP
#undef EMIT
    return n;
}

static size_t build_connect4_prog(struct bpf_insn *out, size_t cap,
                                  int rb_fd, int lpm_v4_fd, int cfg_fd) {
    return build_sock_addr4_prog(out, cap, rb_fd, lpm_v4_fd, cfg_fd, EV_KIND_CONNECT4, false);
}

static size_t build_udp4_sendmsg_prog(struct bpf_insn *out, size_t cap,
                                      int rb_fd, int lpm_v4_fd, int cfg_fd) {
    return build_sock_addr4_prog(out, cap, rb_fd, lpm_v4_fd, cfg_fd, EV_KIND_SENDMSG4, true);
}

/*
 * Build BPF_PROG_TYPE_CGROUP_SOCK_ADDR program for IPv6 connect() or udp6_sendmsg():
 *   Stack layout:
 *     fp - 64 .. fp - 1 : struct ebpf_event (64 bytes)
 *     fp - 84 .. fp - 65: struct lpm_v6_key (20 bytes: prefixlen=128, ip6[16])
 *     fp - 88 .. fp - 85: uint32_t cfg_key = 0
 */
static size_t build_sock_addr6_prog(struct bpf_insn *out, size_t cap,
                                    int rb_fd, int lpm_v6_fd, int cfg_fd,
                                    uint8_t ev_kind, bool skip_loopback_unblocked) {
    size_t n = 0;
#define EMIT(INS) do { if (n >= cap) return 0; out[n++] = (INS); } while (0)
#define EMIT_MAP(REG, FD) do { \
    if (n + 2 > cap) return 0; \
    out[n++] = INSN_RAW(BPF_LD | BPF_DW | BPF_IMM, (REG), BPF_PSEUDO_MAP_FD, 0, (int32_t)(FD)); \
    out[n++] = INSN_RAW(0, 0, 0, 0, 0); \
} while (0)

    EMIT(INSN_MOV64_REG(BPF_REG_6, BPF_REG_1));
    EMIT(INSN_MOV64_IMM(BPF_REG_7, 0));

    for (int off = -64; off < 0; off += 8) {
        EMIT(INSN_ST_MEM(BPF_DW, BPF_REG_10, (int16_t)off, 0));
    }

    EMIT(INSN_CALL(BPF_FUNC_ktime_get_ns));
    EMIT(INSN_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, -64 + (int16_t)offsetof(struct ebpf_event, ts_ns)));

    EMIT(INSN_CALL(BPF_FUNC_get_current_pid_tgid));
    EMIT(INSN_ALU64_IMM(BPF_RSH, BPF_REG_0, 32));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_0, -64 + (int16_t)offsetof(struct ebpf_event, pid)));

    EMIT(INSN_CALL(BPF_FUNC_get_current_uid_gid));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_0, -64 + (int16_t)offsetof(struct ebpf_event, uid)));

    EMIT(INSN_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_1, -64 + (int32_t)offsetof(struct ebpf_event, comm)));
    EMIT(INSN_MOV64_IMM(BPF_REG_2, 16));
    EMIT(INSN_CALL(BPF_FUNC_get_current_comm));

    EMIT(INSN_ST_MEM(BPF_W, BPF_REG_10, -84, 128));
    for (int w = 0; w < 4; ++w) {
        EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_6,
                          (int16_t)(offsetof(struct bpf_sock_addr, user_ip6[0]) + (size_t)w * 4)));
        EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_1,
                          -64 + (int16_t)offsetof(struct ebpf_event, dst) + (int16_t)(w * 4)));
        EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_1, (int16_t)(-80 + w * 4)));
    }

    EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_6, (int16_t)offsetof(struct bpf_sock_addr, user_port)));
    EMIT(INSN_STX_MEM(BPF_H, BPF_REG_10, BPF_REG_2, -64 + (int16_t)offsetof(struct ebpf_event, dport)));

    if (ev_kind == EV_KIND_SENDMSG6) {
        EMIT(INSN_ST_MEM(BPF_B, BPF_REG_10, -64 + (int16_t)offsetof(struct ebpf_event, proto), IPPROTO_UDP));
    } else {
        EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_6, (int16_t)offsetof(struct bpf_sock_addr, protocol)));
        EMIT(INSN_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_3, -64 + (int16_t)offsetof(struct ebpf_event, proto)));
    }
    EMIT(INSN_ST_MEM(BPF_B, BPF_REG_10, -64 + (int16_t)offsetof(struct ebpf_event, kind), ev_kind));

    EMIT_MAP(BPF_REG_1, lpm_v6_fd);
    EMIT(INSN_MOV64_REG(BPF_REG_2, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_2, -84));
    EMIT(INSN_CALL(BPF_FUNC_map_lookup_elem));
    size_t jmp_miss = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));

    EMIT(INSN_ST_MEM(BPF_W, BPF_REG_10, -88, 0));
    EMIT_MAP(BPF_REG_1, cfg_fd);
    EMIT(INSN_MOV64_REG(BPF_REG_2, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_2, -88));
    EMIT(INSN_CALL(BPF_FUNC_map_lookup_elem));
    size_t jmp_nocfg = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));
    EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_0, 0));
    size_t jmp_noenf = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_1, 0, 0));
    EMIT(INSN_MOV64_IMM(BPF_REG_7, 1));

    out[jmp_miss].off = (int16_t)(n - jmp_miss - 1);
    out[jmp_nocfg].off = (int16_t)(n - jmp_nocfg - 1);
    out[jmp_noenf].off = (int16_t)(n - jmp_noenf - 1);

    size_t jmp_lo_skip = 0;
    bool has_lo_skip = false;
    if (skip_loopback_unblocked) {
        /* Skip ringbuf emission for unblocked ::1 (first 12 bytes zero & last 4 bytes == htonl(1)) */
        size_t jmp_is_blocked = n;
        EMIT(INSN_JMP_IMM(BPF_JNE, BPF_REG_7, 0, 0));
        EMIT(INSN_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_10, -80));
        size_t jmp_not_lo1 = n;
        EMIT(INSN_JMP_IMM(BPF_JNE, BPF_REG_1, 0, 0));
        EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_10, -72));
        size_t jmp_not_lo2 = n;
        EMIT(INSN_JMP_IMM(BPF_JNE, BPF_REG_1, 0, 0));
        EMIT(INSN_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_10, -68));
        jmp_lo_skip = n;
        has_lo_skip = true;
        EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_1, (int32_t)htonl(1U), 0));
        out[jmp_is_blocked].off = (int16_t)(n - jmp_is_blocked - 1);
        out[jmp_not_lo1].off = (int16_t)(n - jmp_not_lo1 - 1);
        out[jmp_not_lo2].off = (int16_t)(n - jmp_not_lo2 - 1);
    }

    EMIT(INSN_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_7, -64 + (int16_t)offsetof(struct ebpf_event, blocked)));

    EMIT_MAP(BPF_REG_1, rb_fd);
    EMIT(INSN_MOV64_REG(BPF_REG_2, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_2, -64));
    EMIT(INSN_MOV64_IMM(BPF_REG_3, (int32_t)offsetof(struct ebpf_event, filename)));
    EMIT(INSN_MOV64_IMM(BPF_REG_4, 0));
    EMIT(INSN_CALL(BPF_FUNC_ringbuf_output));

    size_t jmp_allow = n;
    EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_7, 0, 0));
    EMIT(INSN_MOV64_IMM(BPF_REG_0, 0));
    EMIT(INSN_EXIT());

    out[jmp_allow].off = (int16_t)(n - jmp_allow - 1);
    if (has_lo_skip) {
        out[jmp_lo_skip].off = (int16_t)(n - jmp_lo_skip - 1);
    }
    EMIT(INSN_MOV64_IMM(BPF_REG_0, 1));
    EMIT(INSN_EXIT());
#undef EMIT_MAP
#undef EMIT
    return n;
}

static size_t build_connect6_prog(struct bpf_insn *out, size_t cap,
                                  int rb_fd, int lpm_v6_fd, int cfg_fd) {
    return build_sock_addr6_prog(out, cap, rb_fd, lpm_v6_fd, cfg_fd, EV_KIND_CONNECT6, false);
}

static size_t build_udp6_sendmsg_prog(struct bpf_insn *out, size_t cap,
                                      int rb_fd, int lpm_v6_fd, int cfg_fd) {
    return build_sock_addr6_prog(out, cap, rb_fd, lpm_v6_fd, cfg_fd, EV_KIND_SENDMSG6, true);
}

/* ── Minimal /sys/kernel/btf/vmlinux parser for struct linux_binprm.filename ── */
static char *read_all_fd(int fd, size_t max_bytes, size_t *out_len) {
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size <= 0 || (size_t)sb.st_size > max_bytes) {
        return NULL;
    }
    size_t want = (size_t)sb.st_size;
    char *buf = malloc(want + 1);
    if (!buf) return NULL;
    size_t got = 0;
    while (got < want) {
        ssize_t nr = read(fd, buf + got, want - got);
        if (nr < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return NULL;
        }
        if (nr == 0) break;
        got += (size_t)nr;
    }
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return buf;
}

static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int resolve_btf_binprm_filename_offset(const char *btf_path) {
    int fd = open(btf_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t sz = 0;
    uint8_t *buf = (uint8_t *)read_all_fd(fd, 32U * 1024U * 1024U, &sz);
    close(fd);
    if (!buf || sz < 24) {
        free(buf);
        return -1;
    }
    uint16_t magic = (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
    uint32_t hdr_len = rd_u32_le(buf + 4);
    uint32_t type_off = rd_u32_le(buf + 8);
    uint32_t type_len = rd_u32_le(buf + 12);
    uint32_t str_off = rd_u32_le(buf + 16);
    uint32_t str_len = rd_u32_le(buf + 20);
    if (magic != 0xeb9fU || hdr_len < 24 ||
        (size_t)hdr_len + type_off + type_len > sz ||
        (size_t)hdr_len + str_off + str_len > sz) {
        free(buf);
        return -1;
    }
    const uint8_t *tbase = buf + hdr_len + type_off;
    const char *sbase = (const char *)(buf + hdr_len + str_off);
    size_t pos = 0;
    int result = -1;
    while (pos + 12 <= type_len) {
        uint32_t name_off = rd_u32_le(tbase + pos);
        uint32_t info = rd_u32_le(tbase + pos + 4);
        pos += 12;
        uint32_t kind = (info >> 24) & 0x1fU;
        uint32_t vlen = info & 0xffffU;
        uint32_t kflag = (info >> 31) & 1U;
        if (kind == 4 || kind == 5) { /* BTF_KIND_STRUCT / UNION */
            size_t mbytes = (size_t)vlen * 12;
            if (pos + mbytes > type_len) break;
            if (kind == 4 && name_off < str_len &&
                strnlen(sbase + name_off, str_len - name_off) == 12 &&
                memcmp(sbase + name_off, "linux_binprm", 12) == 0) {
                for (uint32_t m = 0; m < vlen; ++m) {
                    const uint8_t *mp = tbase + pos + (size_t)m * 12;
                    uint32_t mn_off = rd_u32_le(mp);
                    uint32_t m_off = rd_u32_le(mp + 8);
                    if (mn_off < str_len &&
                        strnlen(sbase + mn_off, str_len - mn_off) == 8 &&
                        memcmp(sbase + mn_off, "filename", 8) == 0) {
                        uint32_t bit_off = kflag ? (m_off & 0xffffffU) : m_off;
                        result = (int)(bit_off / 8U);
                        break;
                    }
                }
                break;
            }
            pos += mbytes;
        } else if (kind == 1 || kind == 14 || kind == 17) { /* INT / VAR / DECL_TAG */
            pos += 4;
        } else if (kind == 3) { /* ARRAY */
            pos += 12;
        } else if (kind == 6 || kind == 13) { /* ENUM / FUNC_PROTO */
            pos += (size_t)vlen * 8;
        } else if (kind == 15 || kind == 19) { /* DATASEC / ENUM64 */
            pos += (size_t)vlen * 12;
        }
    }
    free(buf);
    return result;
}

/*
 * Build BPF_PROG_TYPE_RAW_TRACEPOINT program for sched_process_exec:
 * captures {ts_ns, pid, uid, kind=EV_KIND_EXEC, comm[16], filename[192]}
 * directly in-kernel via BTF-resolved bprm->filename so sub-millisecond
 * staging payloads in /tmp or /dev/shm cannot evade /proc/<pid>/exe polling.
 */
static size_t build_exec_prog(struct bpf_insn *out, size_t cap, int rb_fd, int filename_off) {
    size_t n = 0;
#define EMIT(INS) do { if (n >= cap) return 0; out[n++] = (INS); } while (0)
    /* Save raw_tracepoint ctx (r1) in r6 */
    EMIT(INSN_MOV64_REG(BPF_REG_6, BPF_REG_1));

    /* Zero 256-byte struct ebpf_event [fp-256 .. fp-1] + 8-byte ptr scratch [fp-264] */
    for (int off = -264; off < 0; off += 8) {
        EMIT(INSN_ST_MEM(BPF_DW, BPF_REG_10, (int16_t)off, 0));
    }

    EMIT(INSN_CALL(BPF_FUNC_ktime_get_ns));
    EMIT(INSN_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, -256 + (int16_t)offsetof(struct ebpf_event, ts_ns)));

    EMIT(INSN_CALL(BPF_FUNC_get_current_pid_tgid));
    EMIT(INSN_ALU64_IMM(BPF_RSH, BPF_REG_0, 32));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_0, -256 + (int16_t)offsetof(struct ebpf_event, pid)));

    EMIT(INSN_CALL(BPF_FUNC_get_current_uid_gid));
    EMIT(INSN_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_0, -256 + (int16_t)offsetof(struct ebpf_event, uid)));

    EMIT(INSN_ST_MEM(BPF_B, BPF_REG_10, -256 + (int16_t)offsetof(struct ebpf_event, kind), EV_KIND_EXEC));

    EMIT(INSN_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_1, -256 + (int32_t)offsetof(struct ebpf_event, comm)));
    EMIT(INSN_MOV64_IMM(BPF_REG_2, 16));
    EMIT(INSN_CALL(BPF_FUNC_get_current_comm));

    if (filename_off >= 0 && filename_off < 4096) {
        /* raw_tracepoint sched_process_exec args: [0]=task, [1]=old_pid, [2]=bprm */
        EMIT(INSN_LDX_MEM(BPF_DW, BPF_REG_3, BPF_REG_6, 16));
        size_t jmp_null_bprm = n;
        EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_3, 0, 0));
        if (filename_off > 0) {
            EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_3, filename_off));
        }
        EMIT(INSN_MOV64_REG(BPF_REG_1, BPF_REG_10));
        EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_1, -264));
        EMIT(INSN_MOV64_IMM(BPF_REG_2, 8));
        EMIT(INSN_CALL(BPF_FUNC_PROBE_READ_KERNEL));
        EMIT(INSN_LDX_MEM(BPF_DW, BPF_REG_3, BPF_REG_10, -264));
        size_t jmp_null_fn = n;
        EMIT(INSN_JMP_IMM(BPF_JEQ, BPF_REG_3, 0, 0));
        EMIT(INSN_MOV64_REG(BPF_REG_1, BPF_REG_10));
        EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_1, -256 + (int32_t)offsetof(struct ebpf_event, filename)));
        EMIT(INSN_MOV64_IMM(BPF_REG_2, (int32_t)sizeof(((struct ebpf_event *)0)->filename)));
        EMIT(INSN_CALL(BPF_FUNC_PROBE_READ_KERNEL_STR));
        out[jmp_null_bprm].off = (int16_t)(n - jmp_null_bprm - 1);
        out[jmp_null_fn].off = (int16_t)(n - jmp_null_fn - 1);
    }

    if (n + 2 > cap) return 0;
    out[n++] = INSN_RAW(BPF_LD | BPF_DW | BPF_IMM, BPF_REG_1, BPF_PSEUDO_MAP_FD, 0, (int32_t)rb_fd);
    out[n++] = INSN_RAW(0, 0, 0, 0, 0);
    EMIT(INSN_MOV64_REG(BPF_REG_2, BPF_REG_10));
    EMIT(INSN_ALU64_IMM(BPF_ADD, BPF_REG_2, -256));
    EMIT(INSN_MOV64_IMM(BPF_REG_3, (int32_t)sizeof(struct ebpf_event)));
    EMIT(INSN_MOV64_IMM(BPF_REG_4, 0));
    EMIT(INSN_CALL(BPF_FUNC_ringbuf_output));

    EMIT(INSN_MOV64_IMM(BPF_REG_0, 0));
    EMIT(INSN_EXIT());
#undef EMIT
    return n;
}

/* ── CIDR / anti-lockout parsing & LPM loading ─────────────────────────── */
static uint32_t v4_to_u32(const uint8_t ip[4]) {
    return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
           ((uint32_t)ip[2] << 8) | (uint32_t)ip[3];
}

static void u32_to_v4(uint32_t v, uint8_t out[4]) {
    out[0] = (uint8_t)((v >> 24) & 0xffU);
    out[1] = (uint8_t)((v >> 16) & 0xffU);
    out[2] = (uint8_t)((v >> 8) & 0xffU);
    out[3] = (uint8_t)(v & 0xffU);
}

static bool v4_cidrs_overlap(uint32_t a_ip, uint32_t a_plen, uint32_t b_ip, uint32_t b_plen) {
    uint32_t am = (a_plen == 0) ? 0U : ((a_plen == 32) ? 0xffffffffU : (~0U << (32U - a_plen)));
    uint32_t bm = (b_plen == 0) ? 0U : ((b_plen == 32) ? 0xffffffffU : (~0U << (32U - b_plen)));
    uint32_t a_s = a_ip & am, a_e = a_s | ~am;
    uint32_t b_s = b_ip & bm, b_e = b_s | ~bm;
    return a_s <= b_e && b_s <= a_e;
}

static bool v6_prefix_overlap(const uint8_t a[16], uint32_t a_plen,
                              const uint8_t b[16], uint32_t b_plen) {
    uint32_t p = a_plen < b_plen ? a_plen : b_plen;
    uint32_t full = p / 8U;
    uint32_t rem = p % 8U;
    if (full > 0 && memcmp(a, b, full) != 0) return false;
    if (rem > 0) {
        uint8_t mask = (uint8_t)(0xffU << (8U - rem));
        if ((a[full] & mask) != (b[full] & mask)) return false;
    }
    return true;
}

static bool is_protected_v4(const uint8_t ip[4], uint32_t plen) {
    if (plen < 8 || plen > 32) return true;
    uint32_t net = v4_to_u32(ip);
    static const struct { uint8_t a, b, c, d; uint32_t plen; } prot[] = {
        {0, 0, 0, 0, 8},        /* RFC1122 unspecified */
        {10, 0, 0, 0, 8},       /* RFC1918 */
        {100, 64, 0, 0, 10},    /* CGNAT */
        {127, 0, 0, 0, 8},      /* loopback */
        {169, 254, 0, 0, 16},   /* link-local */
        {172, 16, 0, 0, 12},    /* RFC1918 */
        {192, 168, 0, 0, 16},   /* RFC1918 */
        {224, 0, 0, 0, 3},      /* multicast + reserved (224..255) */
        /* Core public DNS resolvers */
        {1, 1, 1, 1, 32}, {1, 0, 0, 1, 32},
        {9, 9, 9, 9, 32}, {149, 112, 112, 112, 32},
        {8, 8, 8, 8, 32}, {8, 8, 4, 4, 32},
    };
    for (size_t i = 0; i < sizeof(prot) / sizeof(prot[0]); ++i) {
        uint8_t p[4] = { prot[i].a, prot[i].b, prot[i].c, prot[i].d };
        if (v4_cidrs_overlap(net, plen, v4_to_u32(p), prot[i].plen)) return true;
    }
    return false;
}

static bool is_protected_v6(const uint8_t ip[16], uint32_t plen) {
    if (plen < 16 || plen > 128) return true;
    /* Delegate IPv4-mapped IPv6 (::ffff:a.b.c.d) to is_protected_v4 so public C2
     * addresses mapped into dual-stack IPv6 are allowed into lpm_v6_fd while
     * ::ffff:127.0.0.1, ::ffff:10.0.0.0/104, and ::ffff:0:0/96 remain protected. */
    static const uint8_t v4map_pfx[12] = { 0,0,0,0, 0,0,0,0, 0,0, 0xff,0xff };
    if (plen >= 96 && memcmp(ip, v4map_pfx, 12) == 0) {
        return is_protected_v4(ip + 12, plen - 96);
    }
    static const struct { const char *cidr; uint32_t plen; } prot[] = {
        {"::", 128},
        {"::1", 128},
        {"fc00::", 7},             /* ULA */
        {"fe80::", 10},            /* link-local */
        {"ff00::", 8},             /* multicast */
        {"2606:4700:4700::1111", 128},
        {"2606:4700:4700::1001", 128},
        {"2620:fe::fe", 128},
        {"2620:fe::9", 128},
        {"2001:4860:4860::8888", 128},
        {"2001:4860:4860::8844", 128},
    };
    for (size_t i = 0; i < sizeof(prot) / sizeof(prot[0]); ++i) {
        uint8_t p[16];
        if (inet_pton(AF_INET6, prot[i].cidr, p) == 1) {
            if (v6_prefix_overlap(ip, plen, p, prot[i].plen)) return true;
        }
    }
    return false;
}

static int parse_cidr(const char *raw, int *family_out, uint32_t *plen_out, uint8_t addr_out[16]) {
    char buf[96];
    size_t len = strlen(raw);
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, raw, len + 1);
    char *slash = strchr(buf, '/');
    long plen = -1;
    if (slash) {
        *slash = '\0';
        char *end = NULL;
        plen = strtol(slash + 1, &end, 10);
        if (!end || *end != '\0' || plen < 0) return -1;
    }
    memset(addr_out, 0, 16);
    if (inet_pton(AF_INET, buf, addr_out) == 1) {
        if (plen < 0) plen = 32;
        if (plen > 32) return -1;
        *family_out = AF_INET;
        *plen_out = (uint32_t)plen;
        return 0;
    }
    if (inet_pton(AF_INET6, buf, addr_out) == 1) {
        if (plen < 0) plen = 128;
        if (plen > 128) return -1;
        *family_out = AF_INET6;
        *plen_out = (uint32_t)plen;
        return 0;
    }
    return -1;
}

struct allow_list {
    struct lpm_v4_key v4[MAX_ALLOW_ENTRIES];
    size_t            n4;
    struct lpm_v6_key v6[MAX_ALLOW_ENTRIES];
    size_t            n6;
};

static void load_allow_file(const char *path, struct allow_list *al) {
    al->n4 = 0;
    al->n6 = 0;
    FILE *fp = fopen(path, "re");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        char *e = p + strlen(p);
        while (e > p && isspace((unsigned char)e[-1])) *--e = '\0';
        if (!*p) continue;
        int fam = 0;
        uint32_t plen = 0;
        uint8_t addr[16];
        if (parse_cidr(p, &fam, &plen, addr) != 0) continue;
        if (fam == AF_INET && al->n4 < MAX_ALLOW_ENTRIES) {
            al->v4[al->n4].prefixlen = plen;
            memcpy(al->v4[al->n4].data, addr, 4);
            al->n4++;
        } else if (fam == AF_INET6 && al->n6 < MAX_ALLOW_ENTRIES) {
            al->v6[al->n6].prefixlen = plen;
            memcpy(al->v6[al->n6].data, addr, 16);
            al->n6++;
        }
    }
    fclose(fp);
}

struct ioc_batch {
    struct lpm_v4_key *v4;
    size_t             n4;
    size_t             cap4;
    struct lpm_v6_key *v6;
    size_t             n6;
    size_t             cap6;
    uint32_t           native_v6;
    uint32_t           mapped_v4;
};

static int cmp_lpm_v4(const void *a, const void *b) {
    return memcmp(a, b, sizeof(struct lpm_v4_key));
}

static int cmp_lpm_v6(const void *a, const void *b) {
    return memcmp(a, b, sizeof(struct lpm_v6_key));
}

static void batch_push_v4(struct ioc_batch *b, const struct lpm_v4_key *k) {
    if (!b || b->n4 >= MAX_IOC_ENTRIES) return;
    if (b->n4 == b->cap4) {
        size_t nc = b->cap4 ? b->cap4 * 2U : 256U;
        if (nc > MAX_IOC_ENTRIES) nc = MAX_IOC_ENTRIES;
        struct lpm_v4_key *nv = realloc(b->v4, nc * sizeof(*nv));
        if (!nv) return;
        b->v4 = nv;
        b->cap4 = nc;
    }
    b->v4[b->n4++] = *k;
}

static void batch_push_v6(struct ioc_batch *b, const struct lpm_v6_key *k, bool is_mapped) {
    if (!b || b->n6 >= MAX_IOC_ENTRIES) return;
    if (b->n6 == b->cap6) {
        size_t nc = b->cap6 ? b->cap6 * 2U : 256U;
        if (nc > MAX_IOC_ENTRIES) nc = MAX_IOC_ENTRIES;
        struct lpm_v6_key *nv = realloc(b->v6, nc * sizeof(*nv));
        if (!nv) return;
        b->v6 = nv;
        b->cap6 = nc;
    }
    b->v6[b->n6++] = *k;
    if (is_mapped) b->mapped_v4++;
    else b->native_v6++;
}

static void lpm_v4_insert(struct guard_state *st, struct ioc_batch *batch, uint32_t net_u32, uint32_t plen) {
    uint8_t addr[4];
    u32_to_v4(net_u32, addr);
    if (is_protected_v4(addr, plen)) return;
    struct lpm_v4_key k;
    k.prefixlen = plen;
    memcpy(k.data, addr, 4);

    /* Synthesize ::ffff:a.b.c.d/(96+plen) so dual-stack AF_INET6 sockets cannot
     * bypass IPv4 Tier-1 C2 blocking via IPv4-mapped IPv6 addresses. */
    struct lpm_v6_key km;
    memset(&km, 0, sizeof(km));
    km.prefixlen = 96U + plen;
    km.data[10] = 0xffU;
    km.data[11] = 0xffU;
    memcpy(km.data + 12, addr, 4);

    if (batch) {
        batch_push_v4(batch, &k);
        batch_push_v6(batch, &km, true);
        return;
    }
    uint32_t val = 1;
    if (st->lpm_v4_fd >= 0) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.map_fd = (uint32_t)st->lpm_v4_fd;
        attr.key = (uint64_t)(uintptr_t)&k;
        attr.value = (uint64_t)(uintptr_t)&val;
        attr.flags = BPF_ANY;
        if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0) {
            st->ioc_v4_count++;
        }
    } else {
        st->ioc_v4_count++;
    }
    if (st->lpm_v6_fd >= 0) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.map_fd = (uint32_t)st->lpm_v6_fd;
        attr.key = (uint64_t)(uintptr_t)&km;
        attr.value = (uint64_t)(uintptr_t)&val;
        attr.flags = BPF_ANY;
        if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0) {
            st->ioc_v4_mapped_count++;
        }
    } else {
        st->ioc_v4_mapped_count++;
    }
}

static void add_ioc_v4_carving(struct guard_state *st, struct ioc_batch *batch,
                               const struct allow_list *al,
                               uint32_t net_u32, uint32_t plen, int depth) {
    uint32_t mask = (plen == 32) ? 0xffffffffU : (~0U << (32U - plen));
    net_u32 &= mask;
    bool partial_overlap = false;
    for (size_t i = 0; i < al->n4; ++i) {
        uint32_t a_ip = v4_to_u32(al->v4[i].data);
        uint32_t a_pl = al->v4[i].prefixlen;
        if (!v4_cidrs_overlap(net_u32, plen, a_ip, a_pl)) continue;
        if (a_pl <= plen) return;
        partial_overlap = true;
    }
    if (!partial_overlap) {
        lpm_v4_insert(st, batch, net_u32, plen);
        return;
    }
    if (plen >= 32 || depth >= 24) return;
    uint32_t next_pl = plen + 1;
    uint32_t half = 1U << (32U - next_pl);
    add_ioc_v4_carving(st, batch, al, net_u32, next_pl, depth + 1);
    add_ioc_v4_carving(st, batch, al, net_u32 | half, next_pl, depth + 1);
}

static void add_ioc_token_ex(struct guard_state *st, struct ioc_batch *batch,
                             const struct allow_list *al, const char *tok) {
    int fam = 0;
    uint32_t plen = 0;
    uint8_t addr[16];
    if (parse_cidr(tok, &fam, &plen, addr) != 0) return;
    uint32_t val = 1;
    if (fam == AF_INET) {
        if (is_protected_v4(addr, plen)) return;
        add_ioc_v4_carving(st, batch, al, v4_to_u32(addr), plen, 0);
    } else if (fam == AF_INET6) {
        if (is_protected_v6(addr, plen)) return;
        for (size_t i = 0; i < al->n6; ++i) {
            if (v6_prefix_overlap(addr, plen, al->v6[i].data, al->v6[i].prefixlen)) return;
        }
        struct lpm_v6_key k;
        k.prefixlen = plen;
        memcpy(k.data, addr, 16);
        if (batch) {
            batch_push_v6(batch, &k, false);
            return;
        }
        if (st->lpm_v6_fd >= 0) {
            union bpf_attr attr;
            memset(&attr, 0, sizeof(attr));
            attr.map_fd = (uint32_t)st->lpm_v6_fd;
            attr.key = (uint64_t)(uintptr_t)&k;
            attr.value = (uint64_t)(uintptr_t)&val;
            attr.flags = BPF_ANY;
            if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0) {
                st->ioc_v6_count++;
            }
        } else {
            st->ioc_v6_count++;
        }
    }
}

static void add_ioc_token(struct guard_state *st, const struct allow_list *al, const char *tok) {
    add_ioc_token_ex(st, NULL, al, tok);
}

static void sync_lpm_map_hitless(int map_fd, size_t key_sz, const void *sorted_keys, size_t n_keys,
                                 int (*cmp_fn)(const void *, const void *)) {
    if (map_fd < 0 || key_sz > 32) return;
    /* Phase 1: insert/update all desired keys BEFORE deleting anything (0ms fail-open window) */
    uint32_t val = 1;
    const uint8_t *base = (const uint8_t *)sorted_keys;
    for (size_t i = 0; i < n_keys; ++i) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.map_fd = (uint32_t)map_fd;
        attr.key = (uint64_t)(uintptr_t)(base + i * key_sz);
        attr.value = (uint64_t)(uintptr_t)&val;
        attr.flags = BPF_ANY;
        sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
    }
    /* Phase 2: sweep only stale keys that are NOT in the newly loaded batch */
    uint8_t cur[32], nxt[32];
    bool has_cur = false;
    for (size_t iter = 0; iter < MAX_IOC_ENTRIES * 2U; ++iter) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.map_fd = (uint32_t)map_fd;
        attr.key = has_cur ? (uint64_t)(uintptr_t)cur : 0;
        attr.next_key = (uint64_t)(uintptr_t)nxt;
        int rc = sys_bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr));
        if (has_cur) {
            if (!sorted_keys || n_keys == 0 || bsearch(cur, sorted_keys, n_keys, key_sz, cmp_fn) == NULL) {
                union bpf_attr del;
                memset(&del, 0, sizeof(del));
                del.map_fd = (uint32_t)map_fd;
                del.key = (uint64_t)(uintptr_t)cur;
                sys_bpf(BPF_MAP_DELETE_ELEM, &del, sizeof(del));
            }
        }
        if (rc != 0) break;
        memcpy(cur, nxt, key_sz);
        has_cur = true;
    }
}

static size_t dedup_sorted_keys(void *keys, size_t n, size_t key_sz,
                                int (*cmp_fn)(const void *, const void *)) {
    if (!keys || n <= 1) return n;
    qsort(keys, n, key_sz, cmp_fn);
    uint8_t *base = (uint8_t *)keys;
    size_t out = 1;
    for (size_t i = 1; i < n; ++i) {
        if (memcmp(base + (out - 1) * key_sz, base + i * key_sz, key_sz) != 0) {
            if (out != i) memcpy(base + out * key_sz, base + i * key_sz, key_sz);
            out++;
        }
    }
    return out;
}

static bool load_cidr_file_nofollow(struct guard_state *st, struct ioc_batch *batch,
                                    const struct allow_list *al, const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    FILE *fp = fdopen(fd, "r");
    if (!fp) { close(fd); return false; }
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        char *e = p + strlen(p);
        while (e > p && isspace((unsigned char)e[-1])) *--e = '\0';
        if (*p) add_ioc_token_ex(st, batch, al, p);
    }
    fclose(fp);
    return true;
}

static void parse_index_json_tier1_ex(struct guard_state *st, struct ioc_batch *batch,
                                      const struct allow_list *al, const char *buf) {
    uint32_t tier1_mask = 0x0fU;
    const char *tags_k = strstr(buf, "\"tags\":");
    if (tags_k) {
        const char *p = strchr(tags_k + 7, '[');
        if (p) {
            p++;
            uint32_t mask = 0;
            int tid = 0;
            while (*p && *p != ']' && tid < 32) {
                while (*p && *p != '[' && *p != ']') p++;
                if (*p != '[') break;
                const char *comma = strchr(p, ',');
                const char *end_row = strchr(p, ']');
                if (!comma || !end_row || comma > end_row) break;
                long tier = strtol(comma + 1, NULL, 10);
                if (tier == 1) mask |= (1U << (unsigned)tid);
                tid++;
                p = end_row + 1;
            }
            if (tid > 0) tier1_mask = mask;
        }
    }

    const char *ex_k = strstr(buf, "\"exact\":");
    if (ex_k) {
        const char *p = strchr(ex_k + 8, '{');
        if (p) {
            p++;
            while (*p && *p != '}') {
                while (*p && *p != '"' && *p != '}') p++;
                if (*p != '"') break;
                const char *q2 = strchr(p + 1, '"');
                if (!q2) break;
                size_t tlen = (size_t)(q2 - (p + 1));
                const char *colon = strchr(q2 + 1, ':');
                if (!colon) break;
                char *endp = NULL;
                long tid = strtol(colon + 1, &endp, 10);
                if (tlen >= 2 && tlen < 64 && tid >= 0 && tid < 32 && (tier1_mask & (1U << (unsigned)tid))) {
                    char tok[64];
                    memcpy(tok, p + 1, tlen);
                    tok[tlen] = '\0';
                    add_ioc_token_ex(st, batch, al, tok);
                }
                p = endp ? endp : (colon + 1);
            }
        }
    }

    static const char *const tag_keys[2] = { "\"v4_tags\":", "\"v6_tags\":" };
    static const char *const cidr_keys[2] = { "\"v4_cidrs\":", "\"v6_cidrs\":" };
    for (int f = 0; f < 2; ++f) {
        const char *tk = strstr(buf, tag_keys[f]);
        const char *ck = strstr(buf, cidr_keys[f]);
        if (!tk || !ck) continue;
        const char *tp = strchr(tk + strlen(tag_keys[f]), '[');
        const char *cp = strchr(ck + strlen(cidr_keys[f]), '[');
        if (!tp || !cp) continue;
        tp++;
        cp++;
        while (*tp && *tp != ']' && *cp && *cp != ']') {
            while (*tp && !isdigit((unsigned char)*tp) && *tp != ']') tp++;
            while (*cp && *cp != '"' && *cp != ']') cp++;
            if (*tp == ']' || *cp != '"') break;
            char *tend = NULL;
            long tid = strtol(tp, &tend, 10);
            const char *cq2 = strchr(cp + 1, '"');
            if (!cq2 || !tend || tend == tp) break;
            size_t clen = (size_t)(cq2 - (cp + 1));
            if (clen >= 3 && clen < 64 && tid >= 0 && tid < 32 && (tier1_mask & (1U << (unsigned)tid))) {
                char tok[64];
                memcpy(tok, cp + 1, clen);
                tok[clen] = '\0';
                add_ioc_token_ex(st, batch, al, tok);
            }
            tp = tend;
            cp = cq2 + 1;
        }
    }
}

static void parse_index_json_tier1(struct guard_state *st, const struct allow_list *al, const char *buf) {
    parse_index_json_tier1_ex(st, NULL, al, buf);
}

/*
 * Hitless IOC reload (zero fail-open window): build new v4 + v6 (including
 * ::ffff: mapped v4) key batches in memory, insert/update all live entries
 * FIRST, and then sweep only stale entries removed from the new policy.
 */
static void reload_iocs(struct guard_state *st) {
    struct allow_list al;
    load_allow_file(st->local_allow_path, &al);
    struct ioc_batch batch;
    memset(&batch, 0, sizeof(batch));

    /* 1. local-deny.conf (always Tier-1) */
    load_cidr_file_nofollow(st, &batch, &al, st->local_deny_path);

    /* 2. Prefer pre-subtracted tier1-ebpf.conf when present, else index.json */
    bool loaded_tier1 = st->tier1_conf_path[0] && load_cidr_file_nofollow(st, &batch, &al, st->tier1_conf_path);
    if (!loaded_tier1) {
        int fd = open(st->threat_json_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            size_t nr = 0;
            char *buf = read_all_fd(fd, 16U * 1024U * 1024U, &nr);
            close(fd);
            if (buf && nr > 0) {
                parse_index_json_tier1_ex(st, &batch, &al, buf);
            }
            free(buf);
        }
    }

    batch.n4 = dedup_sorted_keys(batch.v4, batch.n4, sizeof(struct lpm_v4_key), cmp_lpm_v4);
    batch.n6 = dedup_sorted_keys(batch.v6, batch.n6, sizeof(struct lpm_v6_key), cmp_lpm_v6);

    sync_lpm_map_hitless(st->lpm_v4_fd, sizeof(struct lpm_v4_key), batch.v4, batch.n4, cmp_lpm_v4);
    sync_lpm_map_hitless(st->lpm_v6_fd, sizeof(struct lpm_v6_key), batch.v6, batch.n6, cmp_lpm_v6);

    st->ioc_v4_count = (uint32_t)batch.n4;
    st->ioc_v6_count = batch.native_v6;
    st->ioc_v4_mapped_count = batch.mapped_v4;

    free(batch.v4);
    free(batch.v6);
}

/* ── /proc peer inspection & anti-sniffing verifier ────────────────────── */
static void sanitize_str(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') {
            dst[j++] = (char)c;
        } else {
            dst[j++] = '_';
        }
    }
    dst[j] = '\0';
}

static bool read_proc_comm(pid_t pid, char out[16]) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/comm", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { snprintf(out, 16, "?"); return false; }
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) { snprintf(out, 16, "?"); return false; }
    buf[n] = '\0';
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    sanitize_str(out, 16, buf);
    return true;
}

static bool read_proc_exe(pid_t pid, char *out, size_t cap) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/exe", (int)pid);
    ssize_t n = readlink(p, out, cap - 1);
    if (n <= 0) { snprintf(out, cap, "?"); return false; }
    out[n] = '\0';
    return true;
}

static bool proc_tracer_pid_is_zero(pid_t pid) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/status", (int)pid);
    FILE *fp = fopen(p, "re");
    if (!fp) return false;
    char line[256];
    bool ok = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            long tp = strtol(line + 10, NULL, 10);
            ok = (tp == 0);
            break;
        }
    }
    fclose(fp);
    return ok;
}

static bool proc_environ_is_clean(pid_t pid) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/environ", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[32768];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) return false;
    buf[n] = '\0';
    static const char *const bad_vars[] = {
        "LD_PRELOAD=", "LD_AUDIT=", "LD_LIBRARY_PATH=", "GCONV_PATH=",
        "MALLOC_PRELOAD=", "PYTHONPATH=", "PYTHONINSPECT=", "PYTHONSTARTUP=",
    };
    ssize_t i = 0;
    while (i < n) {
        const char *kv = buf + i;
        for (size_t b = 0; b < sizeof(bad_vars) / sizeof(bad_vars[0]); ++b) {
            if (strncmp(kv, bad_vars[b], strlen(bad_vars[b])) == 0) {
                return false;
            }
        }
        while (i < n && buf[i] != '\0') i++;
        i++;
    }
    return true;
}

static bool is_root_immutable_file(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (!S_ISREG(st.st_mode)) return false;
    if (st.st_uid != 0) return false;
    if ((st.st_mode & 0022) != 0) return false;
    return true;
}

static bool script_matches_collector_hashes(const char *manifest_path, const char *script_arg,
                                            bool require_root_manifest) {
    if (!script_arg || script_arg[0] != '/') return false;
    char resolved[PATH_MAX];
    if (!realpath(script_arg, resolved)) return false;

    if (require_root_manifest && !is_root_immutable_file(manifest_path)) {
        return false;
    }
    char actual_sha[65];
    if (sha256_file_nofollow(resolved, actual_sha) != 0) return false;

    FILE *fp = fopen(manifest_path, "re");
    if (!fp) return false;
    char line[PATH_MAX + 128];
    bool matched = false;
    while (fgets(line, sizeof(line), fp)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        if (strlen(line) < 67) continue;
        char want_sha[65];
        memcpy(want_sha, line, 64);
        want_sha[64] = '\0';
        for (int i = 0; i < 64; ++i) want_sha[i] = (char)tolower((unsigned char)want_sha[i]);
        char *path_part = line + 64;
        while (*path_part == ' ' || *path_part == '\t' || *path_part == '*') path_part++;
        if (strcmp(path_part, resolved) == 0 && strcmp(want_sha, actual_sha) == 0) {
            matched = true;
            break;
        }
    }
    fclose(fp);
    return matched;
}

static void extract_python_script_arg(pid_t pid, char *script_out, size_t cap) {
    script_out[0] = '\0';
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/cmdline", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = '\0';

    /* Strictly whitelist safe isolated interpreter flags before the script path:
     * require -I, allow only -B/-u/-s/-S/-E/-O/-OO and -X pycache_prefix=*|utf8*,
     * and reject -, --, -c*, -m*, -i*, -W*, or any unknown flag. */
    ssize_t i = 0;
    while (i < n && buf[i] != '\0') i++;
    i++; /* skip argv[0] */
    bool seen_isolated = false;
    bool expect_x_val = false;
    while (i < n) {
        const char *arg = buf + i;
        size_t alen = strlen(arg);
        if (alen > 0) {
            if (expect_x_val) {
                if (strncmp(arg, "pycache_prefix=", 15) != 0 &&
                    strcmp(arg, "utf8") != 0 && strncmp(arg, "utf8=", 5) != 0) {
                    return;
                }
                expect_x_val = false;
            } else if (strcmp(arg, "-X") == 0) {
                expect_x_val = true;
            } else if (strncmp(arg, "-X", 2) == 0 && alen > 2) {
                const char *xv = arg + 2;
                if (strncmp(xv, "pycache_prefix=", 15) != 0 &&
                    strcmp(xv, "utf8") != 0 && strncmp(xv, "utf8=", 5) != 0) {
                    return;
                }
            } else if (arg[0] == '-') {
                if (alen == 1 || arg[1] == '-') {
                    /* Reject stdin `-` and `--` */
                    return;
                }
                /* Allow short combined flags strictly from {I, B, u, s, S, E, O} */
                for (size_t k = 1; k < alen; ++k) {
                    char fl = arg[k];
                    if (fl == 'I') {
                        seen_isolated = true;
                    } else if (fl == 'B' || fl == 'u' || fl == 's' || fl == 'S' || fl == 'E' || fl == 'O') {
                        /* safe isolated flag */
                    } else {
                        /* Reject -c, -m, -i, -W, -q, etc. */
                        return;
                    }
                }
            } else {
                if (!seen_isolated || arg[0] != '/') {
                    return;
                }
                snprintf(script_out, cap, "%s", arg);
                return;
            }
        }
        i += (ssize_t)alen + 1;
    }
}

static bool verify_peer_client(const struct guard_state *st, const struct ucred *cred,
                               char *exe_out, size_t exe_cap,
                               char *reason_out, size_t reason_cap) {
    exe_out[0] = '\0';
    reason_out[0] = '\0';

    if (cred->pid <= 1) {
        snprintf(reason_out, reason_cap, "invalid peer pid");
        return false;
    }
    if (!read_proc_exe(cred->pid, exe_out, exe_cap)) {
        snprintf(reason_out, reason_cap, "unreadable /proc/pid/exe");
        return false;
    }
    if (!proc_tracer_pid_is_zero(cred->pid)) {
        snprintf(reason_out, reason_cap, "peer is being ptraced (TracerPid!=0)");
        return false;
    }
    if (!proc_environ_is_clean(cred->pid)) {
        snprintf(reason_out, reason_cap, "peer has LD_PRELOAD/PYTHONPATH/hijack env");
        return false;
    }

    if (!st->selftest_allow_nonroot_exe && !is_root_immutable_file(exe_out)) {
        snprintf(reason_out, reason_cap, "peer exe is not root-owned immutable");
        return false;
    }

    /* Root peer: net-defense-probe (python3 -I) or self binary */
    if (cred->uid == 0) {
        if (strcmp(exe_out, ROOT_EBPF_GUARD_BIN) == 0 ||
            strcmp(exe_out, ROOT_NET_DEFENSE_PROBE) == 0) {
            return true;
        }
        if (strncmp(exe_out, "/usr/bin/python3", 16) == 0) {
            char script[PATH_MAX];
            extract_python_script_arg(cred->pid, script, sizeof(script));
            if (strcmp(script, ROOT_NET_DEFENSE_PROBE) == 0 &&
                is_root_immutable_file(script)) {
                return true;
            }
            if (script_matches_collector_hashes(st->collector_hash_path, script,
                                                !st->selftest_allow_nonroot_exe)) {
                return true;
            }
        }
        snprintf(reason_out, reason_cap, "unauthorized root peer exe/script");
        return false;
    }

    /* Production anti-sniffing boundary: reject ALL non-root peers via unforgeable
     * kernel SO_PEERCRED cred->uid != 0 so uid=1000 processes can NEVER spoof
     * /proc/<pid>/cmdline in user RAM to sniff raw eBPF telemetry. */
    if (!st->selftest_allow_nonroot_exe) {
        snprintf(reason_out, reason_cap, "non-root direct socket access blocked (use root net-defense-probe)");
        return false;
    }

    /* Selftest-only non-root SHA-256 collector verification path */
    if (cred->uid == st->owner_uid) {
        if (strncmp(exe_out, "/usr/bin/python3", 16) != 0) {
            snprintf(reason_out, reason_cap, "non-python owner peer blocked");
            return false;
        }
        char script[PATH_MAX];
        extract_python_script_arg(cred->pid, script, sizeof(script));
        if (script[0] == '\0') {
            snprintf(reason_out, reason_cap, "inline python -c or missing script");
            return false;
        }
        if (!script_matches_collector_hashes(st->collector_hash_path, script, false)) {
            snprintf(reason_out, reason_cap, "script SHA-256 not in collector-hashes.sha256");
            return false;
        }
        return true;
    }

    snprintf(reason_out, reason_cap, "unauthorized peer uid=%u", (unsigned)cred->uid);
    return false;
}

static void record_sniff_attempt(struct guard_state *st, const struct ucred *cred,
                                 const char *exe, const char *reason) {
    st->sniff_total++;
    struct sniff_rec *r = &st->sniff_alerts[st->sniff_head];
    memset(r, 0, sizeof(*r));
    r->ts = time(NULL);
    r->pid = (uint32_t)cred->pid;
    r->uid = (uint32_t)cred->uid;
    read_proc_comm(cred->pid, r->comm);
    sanitize_str(r->exe, sizeof(r->exe), (exe && exe[0]) ? exe : "?");
    sanitize_str(r->reason, sizeof(r->reason), reason ? reason : "unauthorized");
    st->sniff_head = (st->sniff_head + 1) % MAX_SNIFF_ALERTS;
    if (st->sniff_count < MAX_SNIFF_ALERTS) st->sniff_count++;

    fprintf(stderr,
            "TAMPER_SNIFF pid=%u uid=%u comm=%s exe=%s reason=%s\n",
            r->pid, r->uid, r->comm, r->exe, r->reason);
    fflush(stderr);
}

/* ── Ringbuf event handling ────────────────────────────────────────────── */
static bool is_suspicious_exec_path(const char *exe) {
    if (!exe || !exe[0]) return false;
    return strncmp(exe, "/tmp/", 5) == 0 ||
           strncmp(exe, "/dev/shm/", 9) == 0 ||
           strncmp(exe, "/var/tmp/", 9) == 0 ||
           strncmp(exe, "/run/user/", 10) == 0 ||
           strncmp(exe, "/memfd:", 7) == 0 ||
           strncmp(exe, "memfd:", 6) == 0 ||
           strncmp(exe, "/dev/fd/", 8) == 0 ||
           strncmp(exe, "/proc/self/fd/", 14) == 0 ||
           strstr(exe, " (deleted)") != NULL;
}

static void handle_ebpf_event(struct guard_state *st, const struct ebpf_event *ev) {
    time_t now = time(NULL);
    char comm[16];
    char raw_comm[17];
    memcpy(raw_comm, ev->comm, 16);
    raw_comm[16] = '\0';
    sanitize_str(comm, sizeof(comm), raw_comm);
    /* Resolve process leader comm (/proc/<tgid>/comm) so multi-threaded apps
     * report their real app name (zen-bin, Discord, spotify) instead of worker
     * thread names like ThreadPoolForeg / DNS Res~r #1042, unless the thread
     * itself is impersonating a bracketed kernel thread like [kworker/0:1]. */
    if (comm[0] != '[') {
        char proc_comm[16];
        if (read_proc_comm((pid_t)ev->pid, proc_comm) &&
            proc_comm[0] != '\0' && strcmp(proc_comm, "?") != 0) {
            snprintf(comm, sizeof(comm), "%s", proc_comm);
        }
    }

    char raw_exe[PATH_MAX];
    char exe[192];
    bool have_proc_exe = read_proc_exe((pid_t)ev->pid, raw_exe, sizeof(raw_exe));
    if (have_proc_exe) {
        sanitize_str(exe, sizeof(exe), raw_exe);
    } else {
        raw_exe[0] = '\0';
        snprintf(exe, sizeof(exe), "?");
    }

    if (ev->kind == EV_KIND_EXEC) {
        st->execs_total++;
        char kern_fn[192];
        memcpy(kern_fn, ev->filename, sizeof(kern_fn));
        kern_fn[sizeof(kern_fn) - 1] = '\0';
        const char *susp = NULL;
        if (is_suspicious_exec_path(kern_fn)) {
            susp = kern_fn;
        } else if (have_proc_exe && is_suspicious_exec_path(raw_exe)) {
            susp = raw_exe;
        }
        if (susp) {
            struct exec_rec *er = &st->recent_execs[st->recent_execs_head];
            memset(er, 0, sizeof(*er));
            er->ts = now;
            er->pid = ev->pid;
            er->uid = ev->uid;
            snprintf(er->comm, sizeof(er->comm), "%s", comm);
            sanitize_str(er->exe, sizeof(er->exe), susp);
            st->recent_execs_head = (st->recent_execs_head + 1) % MAX_RECENT_EXECS;
            if (st->recent_execs_count < MAX_RECENT_EXECS) st->recent_execs_count++;
        }
        return;
    }

    if (ev->kind == EV_KIND_CONNECT4 || ev->kind == EV_KIND_CONNECT6 ||
        ev->kind == EV_KIND_SENDMSG4 || ev->kind == EV_KIND_SENDMSG6) {
        st->connects_total++;
        int fam = (ev->kind == EV_KIND_CONNECT4 || ev->kind == EV_KIND_SENDMSG4) ? AF_INET : AF_INET6;
        char dst[INET6_ADDRSTRLEN];
        if (!inet_ntop(fam, ev->dst, dst, sizeof(dst))) {
            snprintf(dst, sizeof(dst), "?");
        }
        /* Skip zero-packet route probes (dport == 0) & loopback/unspecified noise unless blocked */
        if (!ev->blocked) {
            uint16_t dp_chk = ntohs(ev->dport);
            if (dp_chk == 0) return;
            if (fam == AF_INET) {
                if (ev->dst[0] == 127) return;
                if (ev->dst[0] == 0 && ev->dst[1] == 0 && ev->dst[2] == 0 && ev->dst[3] == 0) return;
            }
            if (fam == AF_INET6) {
                bool all_zero = true;
                bool lo = true;
                for (int i = 0; i < 15; ++i) {
                    if (ev->dst[i] != 0) { all_zero = false; lo = false; }
                }
                if (all_zero && ev->dst[15] == 0) return;
                if (lo && ev->dst[15] == 1) return;
                /* IPv4-mapped loopback ::ffff:127.0.0.0/8 or ::ffff:0.0.0.0 */
                bool v4_mapped = true;
                for (int i = 0; i < 10; ++i) if (ev->dst[i] != 0) v4_mapped = false;
                if (v4_mapped && ev->dst[10] == 0xff && ev->dst[11] == 0xff) {
                    if (ev->dst[12] == 127) return;
                    if (ev->dst[12] == 0 && ev->dst[13] == 0 && ev->dst[14] == 0 && ev->dst[15] == 0) return;
                }
            }
            /* Deduplicate chatty per-datagram UDP sendmsg flows within 5s */
            if ((ev->kind == EV_KIND_SENDMSG4 || ev->kind == EV_KIND_SENDMSG6) &&
                st->recent_conns_count > 0) {
                size_t scan = st->recent_conns_count < 16 ? st->recent_conns_count : 16;
                for (size_t i = 0; i < scan; ++i) {
                    size_t idx = (st->recent_conns_head + MAX_RECENT_CONNS - 1 - i) % MAX_RECENT_CONNS;
                    struct conn_rec *prev = &st->recent_conns[idx];
                    if ((now - prev->ts) <= 5 && prev->pid == ev->pid &&
                        prev->dport == dp_chk && prev->proto == IPPROTO_UDP &&
                        strcmp(prev->dst, dst) == 0) {
                        prev->ts = now;
                        return;
                    }
                }
            }
        }
        struct conn_rec rec;
        memset(&rec, 0, sizeof(rec));
        rec.ts = now;
        rec.pid = ev->pid;
        rec.uid = ev->uid;
        rec.dport = ntohs(ev->dport);
        rec.family = (uint8_t)fam;
        rec.proto = ev->proto;
        rec.blocked = ev->blocked;
        snprintf(rec.dst, sizeof(rec.dst), "%s", dst);
        snprintf(rec.comm, sizeof(rec.comm), "%s", comm);
        snprintf(rec.exe, sizeof(rec.exe), "%s", exe);

        st->recent_conns[st->recent_conns_head] = rec;
        st->recent_conns_head = (st->recent_conns_head + 1) % MAX_RECENT_CONNS;
        if (st->recent_conns_count < MAX_RECENT_CONNS) st->recent_conns_count++;

        if (ev->blocked) {
            st->blocked_total++;
            st->recent_blocks[st->recent_blocks_head] = rec;
            st->recent_blocks_head = (st->recent_blocks_head + 1) % MAX_RECENT_BLOCKS;
            if (st->recent_blocks_count < MAX_RECENT_BLOCKS) st->recent_blocks_count++;
            fprintf(stderr, "EBPF_BLOCKED_C2 pid=%u uid=%u comm=%s dst=%s dport=%u\n",
                    rec.pid, rec.uid, rec.comm, rec.dst, (unsigned)rec.dport);
            fflush(stderr);
        }
    }
}

static void drain_ringbuf(struct guard_state *st) {
    if (!st->rb_cons_map || !st->rb_prod_map) return;
    unsigned long *cons_ptr = (unsigned long *)st->rb_cons_map;
    unsigned long *prod_ptr = (unsigned long *)st->rb_prod_map;
    uint8_t *data = (uint8_t *)st->rb_prod_map + st->page_sz;
    unsigned long mask = (unsigned long)(st->ring_sz - 1);

    unsigned long cpos = *cons_ptr;
    unsigned long ppos = __atomic_load_n(prod_ptr, __ATOMIC_ACQUIRE);

    while (cpos < ppos) {
        uint32_t *hdr = (uint32_t *)(data + (cpos & mask));
        uint32_t len = __atomic_load_n(hdr, __ATOMIC_ACQUIRE);
        if (len & BPF_RINGBUF_BUSY_BIT) {
            break;
        }
        unsigned long payload_len = len & ~(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT);
        unsigned long step = (payload_len + BPF_RINGBUF_HDR_SZ + 7UL) & ~7UL;
        if (!(len & BPF_RINGBUF_DISCARD_BIT) && payload_len >= offsetof(struct ebpf_event, filename)) {
            struct ebpf_event ev;
            memset(&ev, 0, sizeof(ev));
            size_t cpy = payload_len < sizeof(ev) ? (size_t)payload_len : sizeof(ev);
            memcpy(&ev, data + (cpos & mask) + BPF_RINGBUF_HDR_SZ, cpy);
            handle_ebpf_event(st, &ev);
        }
        cpos += step;
        __atomic_store_n(cons_ptr, cpos, __ATOMIC_RELEASE);
    }
}

/* ── JSON response serialization ───────────────────────────────────────── */
static void buf_appendf(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static void buf_appendf(char *buf, size_t cap, size_t *pos, const char *fmt, ...) {
    if (*pos + 1 >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= cap - *pos) {
        *pos = cap - 1;
        buf[*pos] = '\0';
    } else {
        *pos += (size_t)n;
    }
}

static void send_json_status(const struct guard_state *st, int cfd) {
    char out[32768];
    size_t pos = 0;
    out[0] = '\0';
    int hooks = (st->hooks_connect4 ? 1 : 0) + (st->hooks_connect6 ? 1 : 0) +
                (st->hooks_udp4 ? 1 : 0) + (st->hooks_udp6 ? 1 : 0) +
                (st->hooks_exec ? 1 : 0);

    buf_appendf(
        out, sizeof(out), &pos,
        "{\"active\":%s,\"enforce\":%s,\"hooks_attached\":%d,"
        "\"hooks\":{\"connect4\":%s,\"connect6\":%s,\"udp4_sendmsg\":%s,\"udp6_sendmsg\":%s,\"exec\":%s},"
        "\"ioc_v4\":%u,\"ioc_v6\":%u,\"ioc_v4_mapped\":%u,"
        "\"connects_total\":%" PRIu64 ",\"execs_total\":%" PRIu64 ","
        "\"blocked_total\":%" PRIu64 ",\"sniff_total\":%" PRIu64 ",",
        st->active ? "true" : "false",
        st->enforce ? "true" : "false",
        hooks,
        st->hooks_connect4 ? "true" : "false",
        st->hooks_connect6 ? "true" : "false",
        st->hooks_udp4 ? "true" : "false",
        st->hooks_udp6 ? "true" : "false",
        st->hooks_exec ? "true" : "false",
        st->ioc_v4_count, st->ioc_v6_count, st->ioc_v4_mapped_count,
        st->connects_total, st->execs_total,
        st->blocked_total, st->sniff_total
    );

    /* recent_blocked */
    buf_appendf(out, sizeof(out), &pos, "\"recent_blocked\":[");
    size_t emit = st->recent_blocks_count < 16 ? st->recent_blocks_count : 16;
    for (size_t i = 0; i < emit && pos + 512 < sizeof(out); ++i) {
        size_t idx = (st->recent_blocks_head + MAX_RECENT_BLOCKS - 1 - i) % MAX_RECENT_BLOCKS;
        const struct conn_rec *r = &st->recent_blocks[idx];
        buf_appendf(
            out, sizeof(out), &pos,
            "%s{\"ts\":%lld,\"pid\":%u,\"uid\":%u,\"dst\":\"%s\",\"dport\":%u,\"proto\":\"%s\",\"comm\":\"%s\",\"exe\":\"%s\"}",
            i ? "," : "", (long long)r->ts, r->pid, r->uid, r->dst, (unsigned)r->dport,
            (r->proto == IPPROTO_UDP) ? "udp" : "tcp", r->comm, r->exe
        );
    }

    /* recent_connects (newest 32 non-blocked) */
    buf_appendf(out, sizeof(out), &pos, "],\"recent_connects\":[");
    emit = st->recent_conns_count < 32 ? st->recent_conns_count : 32;
    size_t written = 0;
    for (size_t i = 0; i < emit && pos + 512 < sizeof(out); ++i) {
        size_t idx = (st->recent_conns_head + MAX_RECENT_CONNS - 1 - i) % MAX_RECENT_CONNS;
        const struct conn_rec *r = &st->recent_conns[idx];
        if (r->blocked) continue;
        buf_appendf(
            out, sizeof(out), &pos,
            "%s{\"ts\":%lld,\"pid\":%u,\"uid\":%u,\"dst\":\"%s\",\"dport\":%u,\"proto\":\"%s\",\"comm\":\"%s\",\"exe\":\"%s\"}",
            written ? "," : "", (long long)r->ts, r->pid, r->uid, r->dst, (unsigned)r->dport,
            (r->proto == IPPROTO_UDP) ? "udp" : "tcp", r->comm, r->exe
        );
        written++;
    }

    /* recent_susp_execs */
    buf_appendf(out, sizeof(out), &pos, "],\"recent_susp_execs\":[");
    emit = st->recent_execs_count < 16 ? st->recent_execs_count : 16;
    for (size_t i = 0; i < emit && pos + 512 < sizeof(out); ++i) {
        size_t idx = (st->recent_execs_head + MAX_RECENT_EXECS - 1 - i) % MAX_RECENT_EXECS;
        const struct exec_rec *r = &st->recent_execs[idx];
        buf_appendf(
            out, sizeof(out), &pos,
            "%s{\"ts\":%lld,\"pid\":%u,\"uid\":%u,\"comm\":\"%s\",\"exe\":\"%s\"}",
            i ? "," : "", (long long)r->ts, r->pid, r->uid, r->comm, r->exe
        );
    }

    /* sniff_attempts */
    buf_appendf(out, sizeof(out), &pos, "],\"sniff_attempts\":[");
    emit = st->sniff_count < 16 ? st->sniff_count : 16;
    for (size_t i = 0; i < emit && pos + 512 < sizeof(out); ++i) {
        size_t idx = (st->sniff_head + MAX_SNIFF_ALERTS - 1 - i) % MAX_SNIFF_ALERTS;
        const struct sniff_rec *r = &st->sniff_alerts[idx];
        buf_appendf(
            out, sizeof(out), &pos,
            "%s{\"ts\":%lld,\"pid\":%u,\"uid\":%u,\"comm\":\"%s\",\"exe\":\"%s\",\"reason\":\"%s\"}",
            i ? "," : "", (long long)r->ts, r->pid, r->uid, r->comm, r->exe, r->reason
        );
    }
    buf_appendf(out, sizeof(out), &pos, "]}\n");

    size_t sent = 0;
    while (sent < pos) {
        ssize_t nw = send(cfd, out + sent, pos - sent, MSG_NOSIGNAL);
        if (nw < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd wpf = { .fd = cfd, .events = POLLOUT };
                if (poll(&wpf, 1, 250) > 0 && (wpf.revents & POLLOUT)) continue;
            }
            break;
        }
        if (nw == 0) break;
        sent += (size_t)nw;
    }
}

/* ── Setup BPF maps & programs ─────────────────────────────────────────── */
static int load_bpf_prog(
    enum bpf_prog_type prog_type,
    enum bpf_attach_type expected_attach_type,
    const struct bpf_insn *insns,
    size_t insn_cnt,
    const char *label
) {
    static const char lic[] = "GPL";
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.prog_type = (uint32_t)prog_type;
    attr.expected_attach_type = (uint32_t)expected_attach_type;
    attr.insn_cnt = (uint32_t)insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)lic;
    /* Load silently first (log_level=0) so verbose verifier logs can NEVER
     * fail a valid program with ENOSPC on Linux 6.12+. */
    int fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd >= 0) return fd;

    int saved_err = errno;
    const size_t log_sz = 65536;
    char *logbuf = calloc(1, log_sz);
    if (logbuf) {
        memset(&attr, 0, sizeof(attr));
        attr.prog_type = (uint32_t)prog_type;
        attr.expected_attach_type = (uint32_t)expected_attach_type;
        attr.insn_cnt = (uint32_t)insn_cnt;
        attr.insns = (uint64_t)(uintptr_t)insns;
        attr.license = (uint64_t)(uintptr_t)lic;
        attr.log_level = 1;
        attr.log_size = (uint32_t)log_sz;
        attr.log_buf = (uint64_t)(uintptr_t)logbuf;
        fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
        if (fd >= 0) {
            free(logbuf);
            return fd;
        }
        if (label) {
            fprintf(stderr, "ebpf %s load failed: %s\n%s\n", label, strerror(saved_err), logbuf);
        }
        free(logbuf);
    } else if (label) {
        fprintf(stderr, "ebpf %s load failed: %s\n", label, strerror(saved_err));
    }
    errno = saved_err;
    return -1;
}

static int setup_ebpf(struct guard_state *st) {
    st->page_sz = (size_t)sysconf(_SC_PAGESIZE);
    st->ring_sz = st->page_sz * 64; /* 256 KiB on 4K pages */

    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_RINGBUF;
    attr.max_entries = (uint32_t)st->ring_sz;
    st->rb_fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
    if (st->rb_fd < 0) return -1;

    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_LPM_TRIE;
    attr.key_size = sizeof(struct lpm_v4_key);
    attr.value_size = sizeof(uint32_t);
    attr.max_entries = MAX_IOC_ENTRIES;
    attr.map_flags = BPF_F_NO_PREALLOC;
    st->lpm_v4_fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
    if (st->lpm_v4_fd < 0) return -1;

    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_LPM_TRIE;
    attr.key_size = sizeof(struct lpm_v6_key);
    attr.value_size = sizeof(uint32_t);
    attr.max_entries = MAX_IOC_ENTRIES;
    attr.map_flags = BPF_F_NO_PREALLOC;
    st->lpm_v6_fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
    if (st->lpm_v6_fd < 0) return -1;

    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_ARRAY;
    attr.key_size = sizeof(uint32_t);
    attr.value_size = sizeof(uint32_t);
    attr.max_entries = 1;
    st->cfg_fd = sys_bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
    if (st->cfg_fd < 0) return -1;

    uint32_t k0 = 0, enf = st->enforce ? 1U : 0U;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)st->cfg_fd;
    attr.key = (uint64_t)(uintptr_t)&k0;
    attr.value = (uint64_t)(uintptr_t)&enf;
    attr.flags = BPF_ANY;
    sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));

    void *cons_m = mmap(NULL, st->page_sz, PROT_READ | PROT_WRITE, MAP_SHARED, st->rb_fd, 0);
    void *prod_m = mmap(NULL, st->page_sz + 2 * st->ring_sz, PROT_READ, MAP_SHARED,
                        st->rb_fd, (off_t)st->page_sz);
    if (cons_m == MAP_FAILED || prod_m == MAP_FAILED) {
        if (cons_m != MAP_FAILED) munmap(cons_m, st->page_sz);
        if (prod_m != MAP_FAILED) munmap(prod_m, st->page_sz + 2 * st->ring_sz);
        st->rb_cons_map = NULL;
        st->rb_prod_map = NULL;
        return -1;
    }
    st->rb_cons_map = cons_m;
    st->rb_prod_map = prod_m;

    st->cgroup_fd = open(DEFAULT_CGROUP_PATH, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

    struct bpf_insn insns[256];

    /* Load & attach connect4 */
    size_t n4 = build_connect4_prog(insns, 256, st->rb_fd, st->lpm_v4_fd, st->cfg_fd);
    if (n4 > 0 && st->cgroup_fd >= 0) {
        st->prog_c4_fd = load_bpf_prog(
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, insns, n4, "connect4");
        if (st->prog_c4_fd >= 0) {
            memset(&attr, 0, sizeof(attr));
            attr.target_fd = (uint32_t)st->cgroup_fd;
            attr.attach_bpf_fd = (uint32_t)st->prog_c4_fd;
            attr.attach_type = BPF_CGROUP_INET4_CONNECT;
            attr.attach_flags = BPF_F_ALLOW_MULTI;
            if (sys_bpf(BPF_PROG_ATTACH, &attr, sizeof(attr)) == 0) {
                st->hooks_connect4 = true;
            }
        }
    }

    /* Load & attach connect6 */
    size_t n6 = build_connect6_prog(insns, 256, st->rb_fd, st->lpm_v6_fd, st->cfg_fd);
    if (n6 > 0 && st->cgroup_fd >= 0) {
        st->prog_c6_fd = load_bpf_prog(
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_CONNECT, insns, n6, "connect6");
        if (st->prog_c6_fd >= 0) {
            memset(&attr, 0, sizeof(attr));
            attr.target_fd = (uint32_t)st->cgroup_fd;
            attr.attach_bpf_fd = (uint32_t)st->prog_c6_fd;
            attr.attach_type = BPF_CGROUP_INET6_CONNECT;
            attr.attach_flags = BPF_F_ALLOW_MULTI;
            if (sys_bpf(BPF_PROG_ATTACH, &attr, sizeof(attr)) == 0) {
                st->hooks_connect6 = true;
            }
        }
    }

    /* Load & attach udp4_sendmsg (blocks unconnected UDP sendto/sendmsg C2) */
    size_t nu4 = build_udp4_sendmsg_prog(insns, 256, st->rb_fd, st->lpm_v4_fd, st->cfg_fd);
    if (nu4 > 0 && st->cgroup_fd >= 0) {
        st->prog_u4_fd = load_bpf_prog(
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_SENDMSG, insns, nu4, "udp4_sendmsg");
        if (st->prog_u4_fd >= 0) {
            memset(&attr, 0, sizeof(attr));
            attr.target_fd = (uint32_t)st->cgroup_fd;
            attr.attach_bpf_fd = (uint32_t)st->prog_u4_fd;
            attr.attach_type = BPF_CGROUP_UDP4_SENDMSG;
            attr.attach_flags = BPF_F_ALLOW_MULTI;
            if (sys_bpf(BPF_PROG_ATTACH, &attr, sizeof(attr)) == 0) {
                st->hooks_udp4 = true;
            }
        }
    }

    /* Load & attach udp6_sendmsg (blocks unconnected IPv6 & ::ffff: UDP C2) */
    size_t nu6 = build_udp6_sendmsg_prog(insns, 256, st->rb_fd, st->lpm_v6_fd, st->cfg_fd);
    if (nu6 > 0 && st->cgroup_fd >= 0) {
        st->prog_u6_fd = load_bpf_prog(
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG, insns, nu6, "udp6_sendmsg");
        if (st->prog_u6_fd >= 0) {
            memset(&attr, 0, sizeof(attr));
            attr.target_fd = (uint32_t)st->cgroup_fd;
            attr.attach_bpf_fd = (uint32_t)st->prog_u6_fd;
            attr.attach_type = BPF_CGROUP_UDP6_SENDMSG;
            attr.attach_flags = BPF_F_ALLOW_MULTI;
            if (sys_bpf(BPF_PROG_ATTACH, &attr, sizeof(attr)) == 0) {
                st->hooks_udp6 = true;
            }
        }
    }

    /* Load & attach raw_tracepoint/sched_process_exec (with BTF bprm->filename capture) */
    int fn_off = resolve_btf_binprm_filename_offset(DEFAULT_BTF_VMLINUX);
    size_t ne = build_exec_prog(insns, 256, st->rb_fd, fn_off);
    if (ne > 0) {
        st->prog_exec_fd = load_bpf_prog(
            BPF_PROG_TYPE_RAW_TRACEPOINT, 0, insns, ne, fn_off >= 0 ? NULL : "exec");
        if (st->prog_exec_fd < 0 && fn_off >= 0) {
            /* Graceful fallback if kernel disallows probe_read on this tracepoint */
            ne = build_exec_prog(insns, 256, st->rb_fd, -1);
            if (ne > 0) {
                st->prog_exec_fd = load_bpf_prog(
                    BPF_PROG_TYPE_RAW_TRACEPOINT, 0, insns, ne, "exec");
            }
        }
        if (st->prog_exec_fd >= 0) {
            static const char tp_name[] = "sched_process_exec";
            memset(&attr, 0, sizeof(attr));
            attr.raw_tracepoint.name = (uint64_t)(uintptr_t)tp_name;
            attr.raw_tracepoint.prog_fd = (uint32_t)st->prog_exec_fd;
            st->tp_exec_fd = sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr, sizeof(attr));
            if (st->tp_exec_fd >= 0) {
                st->hooks_exec = true;
            }
        }
    }

    st->active = st->hooks_connect4 || st->hooks_connect6 || st->hooks_udp4 || st->hooks_udp6 || st->hooks_exec;
    return st->active ? 0 : -1;
}

static void teardown_ebpf(struct guard_state *st) {
    union bpf_attr attr;
    if (st->cgroup_fd >= 0 && st->prog_c4_fd >= 0 && st->hooks_connect4) {
        memset(&attr, 0, sizeof(attr));
        attr.target_fd = (uint32_t)st->cgroup_fd;
        attr.attach_bpf_fd = (uint32_t)st->prog_c4_fd;
        attr.attach_type = BPF_CGROUP_INET4_CONNECT;
        sys_bpf(BPF_PROG_DETACH, &attr, sizeof(attr));
    }
    if (st->cgroup_fd >= 0 && st->prog_c6_fd >= 0 && st->hooks_connect6) {
        memset(&attr, 0, sizeof(attr));
        attr.target_fd = (uint32_t)st->cgroup_fd;
        attr.attach_bpf_fd = (uint32_t)st->prog_c6_fd;
        attr.attach_type = BPF_CGROUP_INET6_CONNECT;
        sys_bpf(BPF_PROG_DETACH, &attr, sizeof(attr));
    }
    if (st->cgroup_fd >= 0 && st->prog_u4_fd >= 0 && st->hooks_udp4) {
        memset(&attr, 0, sizeof(attr));
        attr.target_fd = (uint32_t)st->cgroup_fd;
        attr.attach_bpf_fd = (uint32_t)st->prog_u4_fd;
        attr.attach_type = BPF_CGROUP_UDP4_SENDMSG;
        sys_bpf(BPF_PROG_DETACH, &attr, sizeof(attr));
    }
    if (st->cgroup_fd >= 0 && st->prog_u6_fd >= 0 && st->hooks_udp6) {
        memset(&attr, 0, sizeof(attr));
        attr.target_fd = (uint32_t)st->cgroup_fd;
        attr.attach_bpf_fd = (uint32_t)st->prog_u6_fd;
        attr.attach_type = BPF_CGROUP_UDP6_SENDMSG;
        sys_bpf(BPF_PROG_DETACH, &attr, sizeof(attr));
    }
    if (st->rb_cons_map) munmap(st->rb_cons_map, st->page_sz);
    if (st->rb_prod_map) munmap(st->rb_prod_map, st->page_sz + 2 * st->ring_sz);
    int fds[] = { st->tp_exec_fd, st->prog_exec_fd, st->prog_u6_fd, st->prog_u4_fd,
                  st->prog_c6_fd, st->prog_c4_fd, st->cgroup_fd, st->cfg_fd,
                  st->lpm_v6_fd, st->lpm_v4_fd, st->rb_fd };
    for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); ++i) {
        if (fds[i] >= 0) close(fds[i]);
    }
}

static int create_unix_server(const char *sock_dir, const char *sock_path, gid_t owner_gid) {
    mkdir(sock_dir, 0710);
    chmod(sock_dir, 0710);
    if (geteuid() == 0) {
        if (chown(sock_dir, 0, owner_gid) != 0) { /* best effort */ }
    }
    unlink(sock_path);
    int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(sfd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sfd);
        return -1;
    }
    chmod(sock_path, 0660);
    if (geteuid() == 0) {
        if (chown(sock_path, 0, owner_gid) != 0) { /* best effort */ }
    }
    if (listen(sfd, 16) != 0) {
        close(sfd);
        return -1;
    }
    return sfd;
}

static void handle_client_fd(struct guard_state *st, int cfd) {
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        struct ucred empty = { .pid = 0, .uid = (uid_t)-1, .gid = (gid_t)-1 };
        record_sniff_attempt(st, &empty, "?", "SO_PEERCRED failed");
        close(cfd);
        return;
    }
    char exe[PATH_MAX];
    char reason[96];
    if (!verify_peer_client(st, &cred, exe, sizeof(exe), reason, sizeof(reason))) {
        /* Anti-sniffing tripwire: send 0 bytes, disconnect immediately, record alert */
        record_sniff_attempt(st, &cred, exe, reason);
        close(cfd);
        return;
    }
    send_json_status(st, cfd);
    close(cfd);
}

/* ── Unprivileged self-test (--selftest) ───────────────────────────────── */
static int run_selftest(void) {
    /* 1. Verify FIPS 180-4 SHA-256 against NIST vector ("abc") */
    struct sha256_ctx ctx;
    char hex[65];
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)"abc", 3);
    sha256_final_hex(&ctx, hex);
    if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0) {
        fprintf(stderr, "FAIL: sha256 NIST vector mismatch: %s\n", hex);
        return 1;
    }

    /* 2. Verify CIDR parser & anti-lockout guards */
    struct guard_state st;
    memset(&st, 0, sizeof(st));
    st.rb_fd = st.lpm_v4_fd = st.lpm_v6_fd = st.cfg_fd = -1;
    st.prog_c4_fd = st.prog_c6_fd = st.prog_u4_fd = st.prog_u6_fd = st.prog_exec_fd = st.tp_exec_fd = st.cgroup_fd = -1;
    st.active = true;
    st.enforce = true;
    st.owner_uid = geteuid();
    st.owner_gid = getegid();
    st.selftest_allow_nonroot_exe = true;

    struct allow_list al;
    memset(&al, 0, sizeof(al));
    add_ioc_token(&st, &al, "0.0.0.0/0");
    add_ioc_token(&st, &al, "192.168.1.1/32");
    add_ioc_token(&st, &al, "172.0.0.0/8");
    add_ioc_token(&st, &al, "192.128.0.0/9");
    add_ioc_token(&st, &al, "10.0.0.5/32");
    add_ioc_token(&st, &al, "127.0.0.1/32");
    add_ioc_token(&st, &al, "1.1.1.1/32");
    add_ioc_token(&st, &al, "9.9.9.9/32");
    add_ioc_token(&st, &al, "fe80::1/128");
    add_ioc_token(&st, &al, "::1/128");
    add_ioc_token(&st, &al, "::ffff:127.0.0.1/128");
    add_ioc_token(&st, &al, "2606:4700:4700::1111/128");
    if (st.ioc_v4_count != 0 || st.ioc_v6_count != 0) {
        fprintf(stderr, "FAIL: protected/private/superset CIDR was accepted (v4=%u v6=%u)!\n",
                st.ioc_v4_count, st.ioc_v6_count);
        return 1;
    }
    /* Test /32 allow carved out of /24 deny -> 8 disjoint sub-prefixes */
    al.v4[0].prefixlen = 32;
    inet_pton(AF_INET, "198.51.100.5", al.v4[0].data);
    al.n4 = 1;
    add_ioc_token(&st, &al, "198.51.100.0/24");
    if (st.ioc_v4_count != 8) {
        fprintf(stderr, "FAIL: /32 allow carving from /24 expected 8 prefixes, got %u\n", st.ioc_v4_count);
        return 1;
    }
    al.n4 = 0;
    st.ioc_v4_count = 0;
    st.ioc_v6_count = 0;
    st.ioc_v4_mapped_count = 0;

    add_ioc_token(&st, &al, "162.243.103.246/32");
    add_ioc_token(&st, &al, "2001:db8:dead::/48");
    if (st.ioc_v4_count != 1 || st.ioc_v6_count != 1 || st.ioc_v4_mapped_count != 1) {
        fprintf(stderr, "FAIL: public C2 CIDR / ::ffff: mapped v6 mismatch (v4=%u v6=%u mapped=%u)\n",
                st.ioc_v4_count, st.ioc_v6_count, st.ioc_v4_mapped_count);
        return 1;
    }

    /* 2a-bis. Verify fileless memfd / dev/fd exec path detection */
    if (!is_suspicious_exec_path("/memfd:stage0 (deleted)") ||
        !is_suspicious_exec_path("memfd:payload") ||
        !is_suspicious_exec_path("/dev/fd/3") ||
        is_suspicious_exec_path("/usr/bin/ls")) {
        fprintf(stderr, "FAIL: suspicious exec path classifier mismatch\n");
        return 1;
    }

    /* 2a-ter. Verify zero-packet UDP dport=0 route probes are dropped when unblocked
     * while blocked Tier-1 C2 dport=0 probes are still recorded in recent_blocks. */
    {
        struct guard_state st_ev;
        memset(&st_ev, 0, sizeof(st_ev));
        struct ebpf_event ev_probe;
        memset(&ev_probe, 0, sizeof(ev_probe));
        ev_probe.kind = EV_KIND_CONNECT4;
        ev_probe.proto = IPPROTO_UDP;
        ev_probe.pid = (uint32_t)getpid();
        ev_probe.uid = (uint32_t)geteuid();
        ev_probe.dport = htons(0);
        ev_probe.blocked = 0;
        inet_pton(AF_INET, "35.186.224.9", ev_probe.dst);
        snprintf(ev_probe.comm, sizeof(ev_probe.comm), "ThreadPoolForeg");
        handle_ebpf_event(&st_ev, &ev_probe);
        if (st_ev.recent_conns_count != 0 || st_ev.blocked_total != 0) {
            fprintf(stderr, "FAIL: unblocked UDP dport=0 route probe leaked into recent_conns\n");
            return 1;
        }
        ev_probe.blocked = 1;
        handle_ebpf_event(&st_ev, &ev_probe);
        if (st_ev.recent_blocks_count != 1 || st_ev.blocked_total != 1) {
            fprintf(stderr, "FAIL: blocked Tier-1 C2 dport=0 probe was dropped\n");
            return 1;
        }
    }

    /* 2b. Verify integer-tag index.json parser loads Tier-1 exact + CIDR and skips Tier-2/3 */
    struct guard_state st_idx;
    memset(&st_idx, 0, sizeof(st_idx));
    st_idx.rb_fd = st_idx.lpm_v4_fd = st_idx.lpm_v6_fd = st_idx.cfg_fd = -1;
    const char *sample_idx =
        "{\"version\":1,\"tags\":[[\"local\",1],[\"feodo\",1],[\"drop\",1],[\"et_block\",1],[\"et_comp\",2],[\"cins\",2],[\"tor_exit\",3]],"
        "\"exact\":{\"162.243.103.246\":1,\"198.51.100.77\":5,\"203.0.113.9\":0},"
        "\"v4_tags\":[2,6],\"v4_cidrs\":[\"198.51.100.0/24\",\"203.0.113.0/24\"],"
        "\"v6_tags\":[2,6],\"v6_cidrs\":[\"2001:db8:1::/48\",\"2001:db8:2::/48\"]}";
    parse_index_json_tier1(&st_idx, &al, sample_idx);
    if (st_idx.ioc_v4_count != 3 || st_idx.ioc_v6_count != 1) {
        fprintf(stderr, "FAIL: index.json Tier-1 parser expected v4=3 v6=1, got v4=%u v6=%u\n",
                st_idx.ioc_v4_count, st_idx.ioc_v6_count);
        return 1;
    }

    /* 2c. Verify BTF offset resolution when /sys/kernel/btf/vmlinux is present */
    if (access(DEFAULT_BTF_VMLINUX, R_OK) == 0) {
        int btf_off = resolve_btf_binprm_filename_offset(DEFAULT_BTF_VMLINUX);
        if (btf_off <= 0) {
            fprintf(stderr, "FAIL: could not resolve linux_binprm.filename from BTF (%d)\n", btf_off);
            return 1;
        }
    }

    /* 3. Verify BPF program builders emit non-empty valid instruction arrays (all 5 hooks) */
    struct bpf_insn insns[256];
    if (build_connect4_prog(insns, 256, 3, 4, 5) == 0 ||
        build_connect6_prog(insns, 256, 3, 4, 5) == 0 ||
        build_udp4_sendmsg_prog(insns, 256, 3, 4, 5) == 0 ||
        build_udp6_sendmsg_prog(insns, 256, 3, 4, 5) == 0 ||
        build_exec_prog(insns, 256, 3, 96) == 0 ||
        build_exec_prog(insns, 256, 3, -1) == 0) {
        fprintf(stderr, "FAIL: BPF program builder returned 0\n");
        return 1;
    }

    /* 3b. Verify production verify_peer_client rejects non-root peers even when uid == owner_uid */
    if (geteuid() != 0) {
        struct guard_state st_prod = st;
        st_prod.selftest_allow_nonroot_exe = false;
        struct ucred fake_cred = { .pid = getpid(), .uid = geteuid(), .gid = getegid() };
        char p_exe[PATH_MAX], p_reason[96];
        if (verify_peer_client(&st_prod, &fake_cred, p_exe, sizeof(p_exe), p_reason, sizeof(p_reason))) {
            fprintf(stderr, "FAIL: production verify_peer_client must reject non-root peer!\n");
            return 1;
        }
    }

    /* 4. Live AF_UNIX SO_PEERCRED anti-sniffing & TAMPER_SNIFF test */
    char tdir[] = "/tmp/dotfiles-ebpf-st.XXXXXX";
    if (!mkdtemp(tdir)) {
        perror("mkdtemp");
        return 1;
    }
    chmod(tdir, 0700);
    char sock_p[PATH_MAX], hash_p[PATH_MAX], good_py[PATH_MAX], bad_py[PATH_MAX];
    snprintf(sock_p, sizeof(sock_p), "%s/events.sock", tdir);
    snprintf(hash_p, sizeof(hash_p), "%s/collector-hashes.sha256", tdir);
    snprintf(good_py, sizeof(good_py), "%s/good_client.py", tdir);
    snprintf(bad_py, sizeof(bad_py), "%s/rogue_sniffer.py", tdir);
    snprintf(st.collector_hash_path, sizeof(st.collector_hash_path), "%s", hash_p);

    const char *client_code =
        "import socket, sys\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(sys.argv[1])\n"
        "data = s.recv(16384)\n"
        "s.close()\n"
        "sys.stdout.buffer.write(data)\n";
    FILE *fg = fopen(good_py, "w");
    FILE *fb = fopen(bad_py, "w");
    if (!fg || !fb) return 1;
    fputs(client_code, fg); fclose(fg);
    fputs(client_code, fb); fclose(fb);
    chmod(good_py, 0600);
    chmod(bad_py, 0600);

    char good_sha[65];
    if (sha256_file_nofollow(good_py, good_sha) != 0) return 1;
    FILE *fh = fopen(hash_p, "w");
    if (!fh) return 1;
    fprintf(fh, "%s  %s\n", good_sha, good_py);
    fclose(fh);

    int sfd = create_unix_server(tdir, sock_p, getegid());
    if (sfd < 0) return 1;

    /* 4a. Rogue sniffer script (NOT in collector-hashes.sha256) MUST get 0 bytes & trigger TAMPER_SNIFF */
    char *clean_env[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", NULL };
    int pfd_bad[2];
    if (pipe(pfd_bad) != 0) return 1;
    pid_t pid_bad = fork();
    if (pid_bad == 0) {
        close(sfd);
        close(pfd_bad[0]);
        dup2(pfd_bad[1], STDOUT_FILENO);
        close(pfd_bad[1]);
        execle("/usr/bin/python3", "python3", "-I", "-B", bad_py, sock_p, (char *)NULL, clean_env);
        _exit(127);
    }
    close(pfd_bad[1]);
    struct pollfd pf = { .fd = sfd, .events = POLLIN };
    if (poll(&pf, 1, 3000) > 0) {
        int cfd = accept4(sfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd >= 0) handle_client_fd(&st, cfd);
    }
    char bad_out[256];
    ssize_t bad_n = read(pfd_bad[0], bad_out, sizeof(bad_out));
    close(pfd_bad[0]);
    waitpid(pid_bad, NULL, 0);
    if (bad_n != 0 || st.sniff_total != 1) {
        fprintf(stderr, "FAIL: rogue sniffer was not blocked cleanly (bytes=%zd sniff_total=%" PRIu64 ")\n",
                bad_n, st.sniff_total);
        close(sfd);
        return 1;
    }

    /* 4a-bis. Stdin `-` spoof (`python3 -I - <good_py>`) MUST be blocked & trigger TAMPER_SNIFF */
    int pfd_stdin[2], pin_stdin[2];
    if (pipe(pfd_stdin) != 0 || pipe(pin_stdin) != 0) return 1;
    pid_t pid_stdin = fork();
    if (pid_stdin == 0) {
        close(sfd);
        close(pfd_stdin[0]);
        close(pin_stdin[1]);
        dup2(pin_stdin[0], STDIN_FILENO);
        dup2(pfd_stdin[1], STDOUT_FILENO);
        close(pin_stdin[0]);
        close(pfd_stdin[1]);
        execle("/usr/bin/python3", "python3", "-I", "-B", "-", good_py, sock_p, (char *)NULL, clean_env);
        _exit(127);
    }
    close(pfd_stdin[1]);
    close(pin_stdin[0]);
    const char *stdin_code =
        "import socket, sys\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(sys.argv[2])\n"
        "sys.stdout.buffer.write(s.recv(4096))\n";
    if (write(pin_stdin[1], stdin_code, strlen(stdin_code)) < 0) { /* best effort */ }
    close(pin_stdin[1]);
    if (poll(&pf, 1, 3000) > 0) {
        int cfd = accept4(sfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cfd >= 0) handle_client_fd(&st, cfd);
    }
    char stdin_out[256];
    ssize_t stdin_n = read(pfd_stdin[0], stdin_out, sizeof(stdin_out));
    close(pfd_stdin[0]);
    waitpid(pid_stdin, NULL, 0);
    if (stdin_n != 0 || st.sniff_total != 2) {
        fprintf(stderr, "FAIL: python3 - stdin spoof was NOT blocked (bytes=%zd sniff_total=%" PRIu64 ")\n",
                stdin_n, st.sniff_total);
        close(sfd);
        return 1;
    }

    /* 4b. Authorized SHA-256-matched client MUST receive JSON containing sniff_total:2 */
    int pfd_good[2];
    if (pipe(pfd_good) != 0) return 1;
    pid_t pid_good = fork();
    if (pid_good == 0) {
        close(sfd);
        close(pfd_good[0]);
        dup2(pfd_good[1], STDOUT_FILENO);
        close(pfd_good[1]);
        execle("/usr/bin/python3", "python3", "-I", "-B", good_py, sock_p, (char *)NULL, clean_env);
        _exit(127);
    }
    close(pfd_good[1]);
    if (poll(&pf, 1, 3000) > 0) {
        int cfd = accept4(sfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cfd >= 0) handle_client_fd(&st, cfd);
    }
    char good_out[8192];
    ssize_t good_n = read(pfd_good[0], good_out, sizeof(good_out) - 1);
    close(pfd_good[0]);
    waitpid(pid_good, NULL, 0);
    close(sfd);
    unlink(sock_p); unlink(hash_p); unlink(good_py); unlink(bad_py); rmdir(tdir);

    if (good_n <= 0) {
        fprintf(stderr, "FAIL: authorized client received 0 bytes\n");
        return 1;
    }
    good_out[good_n] = '\0';
    if (!strstr(good_out, "\"sniff_total\":2") || !strstr(good_out, "\"ioc_v4\":1")) {
        fprintf(stderr, "FAIL: authorized JSON missing expected fields: %s\n", good_out);
        return 1;
    }
    printf("dotfiles-ebpf-guard: selftest OK (sha256, anti-lockout LPM, Tier-1 JSON, BTF, BPF insns, SO_PEERCRED + TAMPER_SNIFF)\n");
    return 0;
}

int main(int argc, char **argv) {
    struct guard_state st;
    memset(&st, 0, sizeof(st));
    st.rb_fd = st.lpm_v4_fd = st.lpm_v6_fd = st.cfg_fd = -1;
    st.prog_c4_fd = st.prog_c6_fd = st.prog_u4_fd = st.prog_u6_fd = st.prog_exec_fd = st.tp_exec_fd = st.cgroup_fd = -1;
    st.enforce = true;
    st.owner_uid = 0;
    st.owner_gid = 0;
    snprintf(st.collector_hash_path, sizeof(st.collector_hash_path), "%s", DEFAULT_COLLECTOR_HASH);
    snprintf(st.threat_json_path, sizeof(st.threat_json_path), "%s", DEFAULT_THREAT_JSON);
    snprintf(st.tier1_conf_path, sizeof(st.tier1_conf_path), "%s", DEFAULT_TIER1_CONF);
    snprintf(st.local_deny_path, sizeof(st.local_deny_path), "%s", DEFAULT_LOCAL_DENY);
    snprintf(st.local_allow_path, sizeof(st.local_allow_path), "%s", DEFAULT_LOCAL_ALLOW);

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--selftest") == 0) {
            return run_selftest();
        } else if (strcmp(argv[i], "--enforce") == 0) {
            st.enforce = true;
        } else if (strcmp(argv[i], "--monitor") == 0) {
            st.enforce = false;
        } else if (strncmp(argv[i], "--owner-uid=", 12) == 0) {
            st.owner_uid = (uid_t)strtoul(argv[i] + 12, NULL, 10);
        } else if (strncmp(argv[i], "--owner-gid=", 12) == 0) {
            st.owner_gid = (gid_t)strtoul(argv[i] + 12, NULL, 10);
        } else {
            fprintf(stderr, "usage: dotfiles-ebpf-guard [--enforce|--monitor] [--owner-uid=UID] [--owner-gid=GID] [--selftest]\n");
            return 2;
        }
    }

    if (geteuid() != 0) {
        fprintf(stderr, "dotfiles-ebpf-guard: must run as root (use --selftest for unprivileged checks)\n");
        return 1;
    }

    signal(SIGTERM, on_sigterm);
    signal(SIGINT, on_sigterm);
    signal(SIGHUP, on_sighup);
    signal(SIGPIPE, SIG_IGN);

    if (setup_ebpf(&st) != 0) {
        fprintf(stderr, "dotfiles-ebpf-guard: failed to attach kernel eBPF hooks (%s)\n", strerror(errno));
        teardown_ebpf(&st);
        return 1;
    }
    reload_iocs(&st);

    int sfd = create_unix_server(DEFAULT_SOCK_DIR, DEFAULT_SOCK_PATH, st.owner_gid);
    if (sfd < 0) {
        fprintf(stderr, "dotfiles-ebpf-guard: failed to bind %s (%s)\n", DEFAULT_SOCK_PATH, strerror(errno));
        teardown_ebpf(&st);
        return 1;
    }

    time_t last_reload = time(NULL);
    struct pollfd pfds[2];
    pfds[0].fd = st.rb_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = sfd;
    pfds[1].events = POLLIN;

    while (!g_stop) {
        int rc = poll(pfds, 2, 1000);
        if (rc > 0) {
            if (pfds[0].revents & POLLIN) {
                drain_ringbuf(&st);
            }
            if (pfds[1].revents & POLLIN) {
                for (;;) {
                    int cfd = accept4(sfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
                    if (cfd < 0) break;
                    handle_client_fd(&st, cfd);
                }
            }
        }
        time_t now = time(NULL);
        if (g_reload || (now - last_reload) >= 60) {
            g_reload = 0;
            last_reload = now;
            reload_iocs(&st);
        }
    }

    close(sfd);
    unlink(DEFAULT_SOCK_PATH);
    teardown_ebpf(&st);
    return 0;
}
