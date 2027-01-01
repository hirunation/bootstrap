/*
 * bootstrap v0.1 — Hosted POSIX HAL (B-ABI v1.0 Core5 + Fast5 + File/HTML IO)
 * Implements oe_host_table_t for native build/bin/bootstrap (< 500 KiB stripped).
 * Strict ISO C17 (-D_POSIX_C_SOURCE=200809L) · zero floats · zero system()/popen().
 */
#include "b_abi.h"
#include "oe_abi.h"
#include "oe_bios.h"
#include "oe_crypto.h"
#include "oe_net.h"
#include "oe_slab.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

#define HAL_POSIX_LOOP_CAP      4096u
#define HAL_POSIX_PATH_CAP      512u
#define HAL_POSIX_KEY_MAX       120u
#define HAL_POSIX_MAX_WAIT_NS   50000000LL
#define HAL_POSIX_TPL_MAX_BYTES 4194304u

#define HAL_HTML_BEGIN_MARK "<!--BOE:GENESIS:BEGIN-->"
#define HAL_HTML_END_MARK   "<!--BOE:GENESIS:END-->"

typedef struct {
    uint64_t seed64;
    uint64_t entropy_ctr;
    uint64_t det_clock_ns;
    uint64_t kick_count;
    uint64_t trap_count;
    uint64_t wait_count;
    uint64_t net_tx_count;
    uint64_t net_rx_count;
    uint64_t persist_ops;
    uint64_t synth_ops;
    uint64_t present_frames;
    uint64_t submod_ops;
    uint32_t net_binds;
    int32_t  last_sq_count;
    int32_t  last_kick_flags;
    int32_t  last_log_level;
    int32_t  last_log_code;
    int32_t  last_wait_mask;
    uint32_t loop_head;
    uint32_t loop_tail;
    uint32_t loop_used;
    uint32_t loop_count;
    uint16_t enclave16;
    uint8_t  use_seed;
    uint8_t  det_clock;
    uint8_t  airgap;
    uint8_t  replay_mode;
    uint8_t  verbose_traps;
    uint8_t  present_tty;
    uint8_t  seed32[32];
    uint8_t  loop_buf[HAL_POSIX_LOOP_CAP];
    char     state_dir[HAL_POSIX_PATH_CAP];
} oe_hal_posix_t;

void    oe_hal_posix_seed64_to_32(uint64_t seed64, uint8_t out_seed32[32]);
void    oe_hal_posix_init(oe_hal_posix_t *ctx, uint64_t seed64, bool use_seed,
                          bool airgap, bool replay_mode, const char *state_dir);
void    oe_hal_posix_bind_table(oe_hal_posix_t *ctx, oe_host_table_t *out_tbl);
int32_t oe_hal_posix_entropy_bytes(oe_hal_posix_t *ctx, uint8_t *dst,
                                   uint32_t len);
uint64_t oe_hal_posix_now_mono_us(void);
int32_t oe_hal_posix_read_file(const char *path, uint8_t **out_buf,
                               uint32_t *out_len, uint32_t max_bytes);
int32_t oe_hal_posix_write_file(const char *path, const uint8_t *buf,
                                uint32_t len);
int32_t oe_hal_posix_b64_encode(const uint8_t *in, uint32_t in_len,
                                char *out, uint32_t out_cap, uint32_t *out_len);
int32_t oe_hal_posix_b64url_encode(const uint8_t *in, uint32_t in_len,
                                   char *out, uint32_t out_cap,
                                   uint32_t *out_len);
int32_t oe_hal_posix_export_html(const char *out_path, const uint8_t *boe,
                                 uint32_t boe_len, const char *template_path,
                                 bool airgap);

/* ── Canonical u64 -> 32 B Boot Seed Mapping (LE u64, Zero-Padded) ────────── */
void oe_hal_posix_seed64_to_32(uint64_t seed64, uint8_t out_seed32[32]) {
    memset(out_seed32, 0, 32u);
    oe_store_le64(out_seed32, seed64);
}

uint64_t oe_hal_posix_now_mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    uint64_t sec = (ts.tv_sec > 0) ? (uint64_t)ts.tv_sec : 0u;
    uint64_t nsec = (ts.tv_nsec > 0) ? (uint64_t)ts.tv_nsec : 0u;
    return sec * 1000000ULL + (nsec / 1000ULL);
}

static int64_t hal_ts_to_ns(const struct timespec *ts) {
    if (ts->tv_sec < 0 || ts->tv_nsec < 0) {
        return 0;
    }
    uint64_t sec = (uint64_t)ts->tv_sec;
    uint64_t nsec = (uint64_t)ts->tv_nsec;
    uint64_t max_sec = (uint64_t)INT64_MAX / 1000000000ULL;
    if (sec >= max_sec) {
        return INT64_MAX;
    }
    return (int64_t)(sec * 1000000000ULL + nsec);
}

/* ── Deterministic BLAKE3 Counter-Mode PRNG vs OS CSPRNG ──────────────────── */
static int32_t hal_read_os_entropy(uint8_t *dst, uint32_t len) {
    uint32_t done = 0u;
#if defined(__linux__)
    while (done < len) {
        ssize_t n = getrandom(dst + done, (size_t)(len - done), 0u);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOSYS) {
                break;
            }
            return B_EIO;
        }
        if (n == 0) {
            break;
        }
        done += (uint32_t)n;
    }
    if (done == len) {
        return (int32_t)len;
    }
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return B_EIO;
    }
    while (done < len) {
        ssize_t n = read(fd, dst + done, (size_t)(len - done));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return B_EIO;
        }
        if (n == 0) {
            (void)close(fd);
            return B_EIO;
        }
        done += (uint32_t)n;
    }
    (void)close(fd);
    return (int32_t)len;
}

int32_t oe_hal_posix_entropy_bytes(oe_hal_posix_t *ctx, uint8_t *dst,
                                   uint32_t len) {
    if (ctx == NULL || (dst == NULL && len != 0u)) {
        return B_EINVAL;
    }
    if (len == 0u) {
        return 0;
    }
    if (len > B_ABI_ENTROPY_MAX_LEN) {
        return B_EMSGSIZE;
    }
    if (ctx->replay_mode != 0u) {
        return B_EREPLAY;
    }
    if (ctx->use_seed == 0u) {
        return hal_read_os_entropy(dst, len);
    }
    uint32_t off = 0u;
    uint8_t msg[40];
    uint8_t blk[32];
    memcpy(msg, ctx->seed32, 32u);
    while (off < len) {
        oe_store_le64(msg + 32u, ctx->entropy_ctr);
        ctx->entropy_ctr++;
        oe_blake3_derive_key("bootstrap/v1/posix-det-rng", 26u, msg, 40u,
                             blk, 32u);
        uint32_t take = len - off;
        if (take > 32u) {
            take = 32u;
        }
        memcpy(dst + off, blk, take);
        off += take;
    }
    oe_crypto_wipe(blk, sizeof(blk));
    oe_crypto_wipe(msg, sizeof(msg));
    return (int32_t)len;
}

/* ── Loopback Byte Queue for Deterministic Net Stub ───────────────────────── */
static void hal_loop_write(oe_hal_posix_t *ctx, const uint8_t *src,
                           uint32_t len) {
    for (uint32_t i = 0u; i < len; i++) {
        ctx->loop_buf[ctx->loop_tail] = src[i];
        ctx->loop_tail = (ctx->loop_tail + 1u) % HAL_POSIX_LOOP_CAP;
    }
    ctx->loop_used += len;
}

static void hal_loop_read(oe_hal_posix_t *ctx, uint8_t *dst, uint32_t len) {
    for (uint32_t i = 0u; i < len; i++) {
        dst[i] = ctx->loop_buf[ctx->loop_head];
        ctx->loop_head = (ctx->loop_head + 1u) % HAL_POSIX_LOOP_CAP;
    }
    ctx->loop_used -= len;
}

/* ── Persist Key Sanitizer & Path Builder (Zero Traversal) ────────────────── */
static bool hal_key_valid(const uint8_t *k, uint32_t len) {
    if (k == NULL || len == 0u || len > HAL_POSIX_KEY_MAX) {
        return false;
    }
    if (k[0] == '.') {
        return false;
    }
    for (uint32_t i = 0u; i < len; i++) {
        uint8_t c = k[i];
        bool ok = ((c >= 'A' && c <= 'Z') ||
                   (c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') ||
                   c == '.' || c == '_' || c == '-');
        if (!ok) {
            return false;
        }
        if (c == '.' && i + 1u < len && k[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

static int32_t hal_persist_path(const oe_hal_posix_t *ctx, uint32_t key_off,
                                uint32_t key_len, char out[HAL_POSIX_PATH_CAP]) {
    if (ctx->state_dir[0] == '\0') {
        return B_ENOENT;
    }
    const uint8_t *kp = b_abi_arena_ptr(key_off, key_len);
    if (kp == NULL) {
        return B_EFAULT;
    }
    if (!hal_key_valid(kp, key_len)) {
        return B_EACCES;
    }
    size_t dlen = strlen(ctx->state_dir);
    if (dlen + 1u + (size_t)key_len + 1u > HAL_POSIX_PATH_CAP) {
        return B_EMSGSIZE;
    }
    memcpy(out, ctx->state_dir, dlen);
    out[dlen] = '/';
    memcpy(out + dlen + 1u, kp, key_len);
    out[dlen + 1u + key_len] = '\0';
    return B_OK;
}

static int32_t hal_ensure_dir(const char *dir) {
    struct stat st;
    if (stat(dir, &st) == 0) {
        return S_ISDIR(st.st_mode) ? B_OK : B_EINVAL;
    }
    if (mkdir(dir, 0700) == 0 || errno == EEXIST) {
        return B_OK;
    }
    return B_EIO;
}

static void hal_write_sanitized(FILE *fp, const uint8_t *buf, uint32_t len) {
    uint32_t cap = (len > 160u) ? 160u : len;
    for (uint32_t i = 0u; i < cap; i++) {
        uint8_t c = buf[i];
        if (c == '\0') {
            break;
        }
        if ((c >= 0x20u && c <= 0x7Eu) || c == '\n' || c == '\t') {
            (void)fputc((int)c, fp);
        } else {
            (void)fputc('.', fp);
        }
    }
}

/* ── B-ABI v1.0 Core5 Host Bindings ───────────────────────────────────────── */
static int32_t hal_ring_kick(void *user, int32_t sq_count, int32_t flags) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    if (ctx == NULL || sq_count < 0) {
        return B_EINVAL;
    }
    ctx->kick_count++;
    ctx->last_sq_count = sq_count;
    ctx->last_kick_flags = flags;
    return sq_count;
}

static int64_t hal_host_clock(void *user, int32_t clk_id) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    if (ctx->det_clock != 0u) {
        if (clk_id == B_CLK_MONO_RES_NS || clk_id == B_CLK_WALL_RES_NS) {
            return 1000;
        }
        if (clk_id == B_CLK_MONO_NS || clk_id == B_CLK_WALL_UTC_NS) {
            ctx->det_clock_ns += 1000ULL;
            return (int64_t)ctx->det_clock_ns;
        }
        return B_EINVAL;
    }
    struct timespec ts;
    switch (clk_id) {
    case B_CLK_MONO_NS:
        if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
            return B_EIO;
        }
        return hal_ts_to_ns(&ts);
    case B_CLK_WALL_UTC_NS:
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
            return B_EIO;
        }
        return hal_ts_to_ns(&ts);
    case B_CLK_MONO_RES_NS:
        if (clock_getres(CLOCK_MONOTONIC, &ts) != 0) {
            return B_EIO;
        }
        return hal_ts_to_ns(&ts);
    case B_CLK_WALL_RES_NS:
        if (clock_getres(CLOCK_REALTIME, &ts) != 0) {
            return B_EIO;
        }
        return hal_ts_to_ns(&ts);
    default:
        return B_EINVAL;
    }
}

static int32_t hal_host_entropy(void *user, uint32_t dst_off, uint32_t len) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    if (len > B_ABI_ENTROPY_MAX_LEN) {
        return B_EMSGSIZE;
    }
    uint8_t *dst = b_abi_arena_ptr(dst_off, len);
    if (dst == NULL) {
        return B_EFAULT;
    }
    return oe_hal_posix_entropy_bytes(ctx, dst, len);
}

static int32_t hal_host_log_trap(void *user, int32_t level, int32_t code,
                                 uint32_t msg_off, uint32_t msg_len) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    ctx->trap_count++;
    ctx->last_log_level = level;
    ctx->last_log_code = code;
    if (ctx->verbose_traps != 0u || level >= B_LOG_FATAL) {
        (void)fprintf(stderr, "[oe-hal] level=%d code=%d", level, code);
        if (msg_len > 0u) {
            const uint8_t *mp = b_abi_arena_ptr(msg_off, msg_len);
            if (mp != NULL && level <= B_LOG_WARN) {
                (void)fputs(" msg=", stderr);
                hal_write_sanitized(stderr, mp, msg_len);
            }
        }
        (void)fputc('\n', stderr);
    }
    return B_OK;
}

static int32_t hal_host_wait(void *user, int64_t timeout_ns, int32_t wait_mask) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    ctx->wait_count++;
    ctx->last_wait_mask = wait_mask;
    if (ctx->det_clock != 0u || timeout_ns <= 0) {
        return B_EAGAIN;
    }
    int64_t clamped = (timeout_ns > HAL_POSIX_MAX_WAIT_NS)
                    ? HAL_POSIX_MAX_WAIT_NS : timeout_ns;
    struct timespec req;
    req.tv_sec = 0;
    req.tv_nsec = (long)clamped;
    (void)nanosleep(&req, NULL);
    return B_OK;
}

/* ── B-ABI v1.0 Fast5 Host Bindings ───────────────────────────────────────── */
static int32_t hal_host_net_io(void *user, int32_t op, uint64_t cap_id,
                               uint32_t hdr_off, uint32_t hdr_len,
                               uint32_t buf_off, uint32_t buf_len) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    (void)cap_id;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    if (hdr_len > 0u && b_abi_arena_ptr(hdr_off, hdr_len) == NULL) {
        return B_EFAULT;
    }
    if (ctx->airgap != 0u || ctx->replay_mode != 0u) {
        if (op == B_NET_OVERLAY_INFO && buf_len >= 16u) {
            uint8_t *bp = b_abi_arena_ptr(buf_off, buf_len);
            if (bp == NULL) {
                return B_EFAULT;
            }
            memset(bp, 0, 16u);
            oe_store_le16(bp + 0u, ctx->enclave16);
            bp[2] = (uint8_t)OE_PHY_LOOP;
            bp[3] = 1u; /* airgap / replay local-only */
            return 16;
        }
        return B_EPERM;
    }
    switch (op) {
    case B_NET_BIND:
        ctx->net_binds++;
        return (int32_t)(ctx->net_binds & 0x7FFFFFFFu);
    case B_NET_SEND: {
        if (buf_len > HAL_POSIX_LOOP_CAP - 4u) {
            return B_EMSGSIZE;
        }
        const uint8_t *bp = (buf_len > 0u) ? b_abi_arena_ptr(buf_off, buf_len)
                                           : NULL;
        if (buf_len > 0u && bp == NULL) {
            return B_EFAULT;
        }
        if (4u + buf_len > HAL_POSIX_LOOP_CAP - ctx->loop_used) {
            return B_ENOSPC;
        }
        uint8_t lbuf[4];
        oe_store_le32(lbuf, buf_len);
        hal_loop_write(ctx, lbuf, 4u);
        if (buf_len > 0u) {
            hal_loop_write(ctx, bp, buf_len);
        }
        ctx->loop_count++;
        ctx->net_tx_count++;
        return (int32_t)buf_len;
    }
    case B_NET_RECV: {
        if (ctx->loop_count == 0u || ctx->loop_used < 4u) {
            return B_EAGAIN;
        }
        uint8_t lbuf[4];
        hal_loop_read(ctx, lbuf, 4u);
        uint32_t flen = oe_load_le32(lbuf);
        if (flen > ctx->loop_used) {
            ctx->loop_head = 0u;
            ctx->loop_tail = 0u;
            ctx->loop_used = 0u;
            ctx->loop_count = 0u;
            return B_EPROTO;
        }
        uint8_t *bp = (flen > 0u) ? b_abi_arena_ptr(buf_off, buf_len) : NULL;
        if (flen > 0u && bp == NULL) {
            /* restore impossible without peeking; discard cleanly */
            for (uint32_t i = 0u; i < flen; i++) {
                uint8_t discard = 0u;
                hal_loop_read(ctx, &discard, 1u);
            }
            ctx->loop_count--;
            return B_EFAULT;
        }
        uint32_t take = (flen < buf_len) ? flen : buf_len;
        if (take > 0u) {
            hal_loop_read(ctx, bp, take);
        }
        for (uint32_t i = take; i < flen; i++) {
            uint8_t discard = 0u;
            hal_loop_read(ctx, &discard, 1u);
        }
        ctx->loop_count--;
        ctx->net_rx_count++;
        return (int32_t)take;
    }
    case B_NET_CLOSE:
    case B_NET_CTL:
        return B_OK;
    case B_NET_OVERLAY_INFO: {
        if (buf_len < 16u) {
            return B_EINVAL;
        }
        uint8_t *bp = b_abi_arena_ptr(buf_off, buf_len);
        if (bp == NULL) {
            return B_EFAULT;
        }
        memset(bp, 0, 16u);
        oe_store_le16(bp + 0u, ctx->enclave16);
        bp[2] = (uint8_t)OE_PHY_LOOP;
        bp[3] = 0u;
        return 16;
    }
    default:
        return B_ENOSYS;
    }
}

static int32_t hal_host_persist_io(void *user, int32_t op, uint32_t key_off,
                                   uint32_t key_len, uint64_t off,
                                   uint32_t buf_off, uint32_t buf_len) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    ctx->persist_ops++;
    char path[HAL_POSIX_PATH_CAP];

    switch (op) {
    case B_PER_READ: {
        int32_t prc = hal_persist_path(ctx, key_off, key_len, path);
        if (prc != B_OK) {
            return prc;
        }
        uint8_t *bp = (buf_len > 0u) ? b_abi_arena_ptr(buf_off, buf_len) : NULL;
        if (buf_len > 0u && bp == NULL) {
            return B_EFAULT;
        }
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return (errno == ENOENT) ? B_ENOENT : B_EIO;
        }
        if (off > (uint64_t)INT64_MAX) {
            (void)close(fd);
            return B_EINVAL;
        }
        if (lseek(fd, (off_t)off, SEEK_SET) < 0) {
            (void)close(fd);
            return B_EIO;
        }
        uint32_t got = 0u;
        while (got < buf_len) {
            ssize_t n = read(fd, bp + got, (size_t)(buf_len - got));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                (void)close(fd);
                return B_EIO;
            }
            if (n == 0) {
                break;
            }
            got += (uint32_t)n;
        }
        (void)close(fd);
        return (int32_t)got;
    }
    case B_PER_WRITE: {
        if (ctx->replay_mode != 0u) {
            return B_EREPLAY;
        }
        if (ctx->state_dir[0] == '\0') {
            return B_EPERM;
        }
        int32_t drc = hal_ensure_dir(ctx->state_dir);
        if (drc != B_OK) {
            return drc;
        }
        int32_t prc = hal_persist_path(ctx, key_off, key_len, path);
        if (prc != B_OK) {
            return prc;
        }
        const uint8_t *bp = (buf_len > 0u) ? b_abi_arena_ptr(buf_off, buf_len)
                                           : NULL;
        if (buf_len > 0u && bp == NULL) {
            return B_EFAULT;
        }
        int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0) {
            return B_EIO;
        }
        if (off > (uint64_t)INT64_MAX) {
            (void)close(fd);
            return B_EINVAL;
        }
        if (lseek(fd, (off_t)off, SEEK_SET) < 0) {
            (void)close(fd);
            return B_EIO;
        }
        uint32_t put = 0u;
        while (put < buf_len) {
            ssize_t n = write(fd, bp + put, (size_t)(buf_len - put));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                (void)close(fd);
                return B_EIO;
            }
            put += (uint32_t)n;
        }
        (void)close(fd);
        return (int32_t)put;
    }
    case B_PER_STAT: {
        int32_t prc = hal_persist_path(ctx, key_off, key_len, path);
        if (prc != B_OK) {
            return prc;
        }
        struct stat st;
        if (stat(path, &st) != 0) {
            return (errno == ENOENT) ? B_ENOENT : B_EIO;
        }
        if (buf_len >= 8u) {
            uint8_t *bp = b_abi_arena_ptr(buf_off, buf_len);
            if (bp == NULL) {
                return B_EFAULT;
            }
            uint64_t fsz = (st.st_size > 0) ? (uint64_t)st.st_size : 0u;
            oe_store_le64(bp, fsz);
        }
        return B_OK;
    }
    case B_PER_SYNC: {
        if (ctx->state_dir[0] == '\0') {
            return B_EPERM;
        }
        int fd = open(ctx->state_dir, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return B_ENOENT;
        }
        int rc = fsync(fd);
        (void)close(fd);
        return (rc == 0) ? B_OK : B_EIO;
    }
    case B_PER_LIST: {
        if (ctx->state_dir[0] == '\0') {
            return 0;
        }
        uint8_t *bp = (buf_len > 0u) ? b_abi_arena_ptr(buf_off, buf_len) : NULL;
        if (buf_len > 0u && bp == NULL) {
            return B_EFAULT;
        }
        DIR *dp = opendir(ctx->state_dir);
        if (dp == NULL) {
            return 0;
        }
        uint32_t written = 0u;
        struct dirent *ent;
        while ((ent = readdir(dp)) != NULL) {
            const char *nm = ent->d_name;
            if (nm[0] == '.') {
                continue;
            }
            size_t nlen = strlen(nm);
            if (nlen == 0u || nlen + 1u > (size_t)(buf_len - written)) {
                break;
            }
            memcpy(bp + written, nm, nlen);
            written += (uint32_t)nlen;
            bp[written++] = '\n';
        }
        (void)closedir(dp);
        return (int32_t)written;
    }
    case B_PER_DELETE: {
        if (ctx->replay_mode != 0u) {
            return B_EREPLAY;
        }
        int32_t prc = hal_persist_path(ctx, key_off, key_len, path);
        if (prc != B_OK) {
            return prc;
        }
        if (unlink(path) != 0) {
            return (errno == ENOENT) ? B_ENOENT : B_EIO;
        }
        return B_OK;
    }
    default:
        return B_ENOSYS;
    }
}

static int32_t hal_host_synth_rpc(void *user, int32_t op, uint64_t cap_id,
                                  uint32_t req_off, uint32_t req_len,
                                  uint32_t resp_off, uint32_t resp_cap) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    (void)cap_id;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    ctx->synth_ops++;
    if (req_len > 0u && b_abi_arena_ptr(req_off, req_len) == NULL) {
        return B_EFAULT;
    }
    switch (op) {
    case B_SYN_KEY_STATUS: {
        static const char k_tag[] = "LOCAL_OFFLINE";
        if (resp_cap >= sizeof(k_tag)) {
            uint8_t *rp = b_abi_arena_ptr(resp_off, resp_cap);
            if (rp == NULL) {
                return B_EFAULT;
            }
            memcpy(rp, k_tag, sizeof(k_tag));
        }
        return 0; /* 0 = no external API key; offline deterministic oracle */
    }
    case B_SYN_CANCEL:
        return B_OK;
    case B_SYN_SUBMIT:
    case B_SYN_POLL:
    case B_SYN_DECIDE:
        if (ctx->replay_mode != 0u) {
            return B_EREPLAY;
        }
        return B_ENOSYS;
    default:
        return B_ENOSYS;
    }
}

static int32_t hal_host_present(void *user, int32_t surface_id, int32_t kind,
                                uint32_t cmd_off, uint32_t cmd_len) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    (void)surface_id;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    ctx->present_frames++;
    if (cmd_len == 0u) {
        return 0;
    }
    const uint8_t *cp = b_abi_arena_ptr(cmd_off, cmd_len);
    if (cp == NULL) {
        return B_EFAULT;
    }
    if (kind == B_PRE_TTY_RIO && ctx->present_tty != 0u) {
        hal_write_sanitized(stdout, cp, cmd_len);
    }
    return (int32_t)cmd_len;
}

static int32_t hal_host_submod(void *user, int32_t op, int32_t mod_id,
                               uint32_t off, uint32_t len, int32_t aux) {
    oe_hal_posix_t *ctx = (oe_hal_posix_t *)user;
    (void)mod_id; (void)off; (void)len; (void)aux;
    if (ctx == NULL) {
        return B_EINVAL;
    }
    ctx->submod_ops++;
    if (op == B_SUB_TRAP_INFO) {
        return B_OK;
    }
    return B_ENOSYS;
}

/* ── Public HAL Setup ─────────────────────────────────────────────────────── */
void oe_hal_posix_init(oe_hal_posix_t *ctx, uint64_t seed64, bool use_seed,
                       bool airgap, bool replay_mode, const char *state_dir) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->seed64 = seed64;
    ctx->use_seed = use_seed ? 1u : 0u;
    ctx->airgap = airgap ? 1u : 0u;
    ctx->replay_mode = replay_mode ? 1u : 0u;
    ctx->enclave16 = 0u;
    oe_hal_posix_seed64_to_32(seed64, ctx->seed32);
    if (state_dir != NULL && state_dir[0] != '\0') {
        size_t slen = strlen(state_dir);
        if (slen >= HAL_POSIX_PATH_CAP) {
            slen = HAL_POSIX_PATH_CAP - 1u;
        }
        memcpy(ctx->state_dir, state_dir, slen);
        ctx->state_dir[slen] = '\0';
        while (slen > 1u && ctx->state_dir[slen - 1u] == '/') {
            ctx->state_dir[--slen] = '\0';
        }
    }
}

void oe_hal_posix_bind_table(oe_hal_posix_t *ctx, oe_host_table_t *out_tbl) {
    memset(out_tbl, 0, sizeof(*out_tbl));
    out_tbl->user            = ctx;
    out_tbl->ring_kick       = hal_ring_kick;
    out_tbl->host_clock      = hal_host_clock;
    out_tbl->host_entropy    = hal_host_entropy;
    out_tbl->host_log_trap   = hal_host_log_trap;
    out_tbl->host_wait       = hal_host_wait;
    out_tbl->host_net_io     = hal_host_net_io;
    out_tbl->host_persist_io = hal_host_persist_io;
    out_tbl->host_synth_rpc  = hal_host_synth_rpc;
    out_tbl->host_present    = hal_host_present;
    out_tbl->host_submod     = hal_host_submod;
}

/* ── Safe .boe File IO Helpers ────────────────────────────────────────────── */
int32_t oe_hal_posix_read_file(const char *path, uint8_t **out_buf,
                               uint32_t *out_len, uint32_t max_bytes) {
    if (path == NULL || out_buf == NULL || out_len == NULL || max_bytes == 0u) {
        return B_EINVAL;
    }
    *out_buf = NULL;
    *out_len = 0u;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? B_ENOENT : B_EIO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        (void)close(fd);
        return B_EIO;
    }
    if (S_ISREG(st.st_mode)) {
        if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
            (void)close(fd);
            return B_EMSGSIZE;
        }
        uint32_t sz = (uint32_t)st.st_size;
        uint8_t *buf = (uint8_t *)malloc((size_t)(sz > 0u ? sz : 1u));
        if (buf == NULL) {
            (void)close(fd);
            return B_ENOMEM;
        }
        uint32_t got = 0u;
        while (got < sz) {
            ssize_t n = read(fd, buf + got, (size_t)(sz - got));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                free(buf);
                (void)close(fd);
                return B_EIO;
            }
            if (n == 0) {
                break;
            }
            got += (uint32_t)n;
        }
        (void)close(fd);
        *out_buf = buf;
        *out_len = got;
        return B_OK;
    }
    uint32_t cap = (max_bytes < 4096u) ? max_bytes : 4096u;
    uint32_t got = 0u;
    uint8_t *buf = (uint8_t *)malloc((size_t)cap);
    if (buf == NULL) {
        (void)close(fd);
        return B_ENOMEM;
    }
    for (;;) {
        if (got == cap) {
            if (cap >= max_bytes) {
                uint8_t probe = 0u;
                ssize_t pn = read(fd, &probe, 1u);
                if (pn > 0) {
                    free(buf);
                    (void)close(fd);
                    return B_EMSGSIZE;
                }
                break;
            }
            uint32_t ncap = (cap <= max_bytes / 2u) ? (cap * 2u) : max_bytes;
            uint8_t *nb = (uint8_t *)realloc(buf, (size_t)ncap);
            if (nb == NULL) {
                free(buf);
                (void)close(fd);
                return B_ENOMEM;
            }
            buf = nb;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + got, (size_t)(cap - got));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            (void)close(fd);
            return B_EIO;
        }
        if (n == 0) {
            break;
        }
        got += (uint32_t)n;
    }
    (void)close(fd);
    *out_buf = buf;
    *out_len = got;
    return B_OK;
}

int32_t oe_hal_posix_write_file(const char *path, const uint8_t *buf,
                                uint32_t len) {
    if (path == NULL || (buf == NULL && len != 0u)) {
        return B_EINVAL;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return B_EIO;
    }
    uint32_t put = 0u;
    while (put < len) {
        ssize_t n = write(fd, buf + put, (size_t)(len - put));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return B_EIO;
        }
        put += (uint32_t)n;
    }
    if (close(fd) != 0) {
        return B_EIO;
    }
    return B_OK;
}

/* ── RFC 4648 Base64 & Base64url Encoders ─────────────────────────────────── */
static int32_t hal_b64_impl(const uint8_t *in, uint32_t in_len,
                            const char alphabet[64], bool pad,
                            char *out, uint32_t out_cap, uint32_t *out_len) {
    if ((in == NULL && in_len != 0u) || out == NULL || out_len == NULL) {
        return B_EINVAL;
    }
    uint32_t full = in_len / 3u;
    uint32_t rem = in_len % 3u;
    uint64_t need = (uint64_t)full * 4u + 1u;
    if (rem != 0u) {
        need += pad ? 4u : (uint64_t)(rem + 1u);
    }
    if (need > (uint64_t)out_cap) {
        return B_ENOSPC;
    }
    uint32_t oi = 0u;
    uint32_t ii = 0u;
    for (uint32_t g = 0u; g < full; g++) {
        uint32_t v = ((uint32_t)in[ii] << 16) |
                     ((uint32_t)in[ii + 1u] << 8) |
                     (uint32_t)in[ii + 2u];
        ii += 3u;
        out[oi++] = alphabet[(v >> 18) & 0x3Fu];
        out[oi++] = alphabet[(v >> 12) & 0x3Fu];
        out[oi++] = alphabet[(v >> 6) & 0x3Fu];
        out[oi++] = alphabet[v & 0x3Fu];
    }
    if (rem == 1u) {
        uint32_t v = (uint32_t)in[ii] << 16;
        out[oi++] = alphabet[(v >> 18) & 0x3Fu];
        out[oi++] = alphabet[(v >> 12) & 0x3Fu];
        if (pad) {
            out[oi++] = '=';
            out[oi++] = '=';
        }
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)in[ii] << 16) | ((uint32_t)in[ii + 1u] << 8);
        out[oi++] = alphabet[(v >> 18) & 0x3Fu];
        out[oi++] = alphabet[(v >> 12) & 0x3Fu];
        out[oi++] = alphabet[(v >> 6) & 0x3Fu];
        if (pad) {
            out[oi++] = '=';
        }
    }
    out[oi] = '\0';
    *out_len = oi;
    return B_OK;
}

int32_t oe_hal_posix_b64_encode(const uint8_t *in, uint32_t in_len,
                                char *out, uint32_t out_cap,
                                uint32_t *out_len) {
    static const char k_std[64] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return hal_b64_impl(in, in_len, k_std, true, out, out_cap, out_len);
}

int32_t oe_hal_posix_b64url_encode(const uint8_t *in, uint32_t in_len,
                                   char *out, uint32_t out_cap,
                                   uint32_t *out_len) {
    static const char k_url[64] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return hal_b64_impl(in, in_len, k_url, false, out, out_cap, out_len);
}

/* ── Self-Contained HTML Cartridge Export (Quine Splice or Airgap Stub) ───── */
static void hal_hex_lower(const uint8_t *in, uint32_t n, char *out) {
    static const char k_hex[16] = "0123456789abcdef";
    for (uint32_t i = 0u; i < n; i++) {
        out[i * 2u]      = k_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_hex[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

int32_t oe_hal_posix_export_html(const char *out_path, const uint8_t *boe,
                                 uint32_t boe_len, const char *template_path,
                                 bool airgap) {
    if (out_path == NULL || boe == NULL || boe_len == 0u ||
        boe_len > OE_BOE1_MAX_TOTAL_BYTES) {
        return B_EINVAL;
    }
    uint32_t b64_cap = ((boe_len / 3u) + 1u) * 4u + 4u;
    uint32_t b64u_cap = ((boe_len / 3u) + 1u) * 4u + 4u;
    char *b64 = (char *)malloc((size_t)b64_cap);
    char *b64u = (char *)malloc((size_t)b64u_cap);
    if (b64 == NULL || b64u == NULL) {
        free(b64);
        free(b64u);
        return B_ENOMEM;
    }
    uint32_t b64_len = 0u, b64u_len = 0u;
    int32_t rc = oe_hal_posix_b64_encode(boe, boe_len, b64, b64_cap, &b64_len);
    if (rc == B_OK) {
        rc = oe_hal_posix_b64url_encode(boe, boe_len, b64u, b64u_cap, &b64u_len);
    }
    if (rc != B_OK) {
        free(b64);
        free(b64u);
        return rc;
    }

    uint8_t digest[32];
    char digest_hex[65];
    oe_blake3_hash(boe, boe_len, digest);
    hal_hex_lower(digest, 32u, digest_hex);

    /* If template HTML provided with sentinels, splice base64 island in-place */
    if (template_path != NULL && template_path[0] != '\0') {
        uint8_t *tpl = NULL;
        uint32_t tpl_len = 0u;
        int32_t trc = oe_hal_posix_read_file(template_path, &tpl, &tpl_len,
                                             HAL_POSIX_TPL_MAX_BYTES);
        if (trc == B_OK && tpl != NULL) {
            char *tpl_c = (char *)realloc(tpl, (size_t)tpl_len + 1u);
            if (tpl_c == NULL) {
                free(tpl);
                free(b64);
                free(b64u);
                return B_ENOMEM;
            }
            tpl_c[tpl_len] = '\0';
            char *beg = strstr(tpl_c, HAL_HTML_BEGIN_MARK);
            char *end = (beg != NULL) ? strstr(beg, HAL_HTML_END_MARK) : NULL;
            if (beg != NULL && end != NULL) {
                static const char k_isl_a[] =
                    HAL_HTML_BEGIN_MARK
                    "<script id=\"boe-genesis\" type=\"application/x-boe\">";
                static const char k_isl_b[] = "</script>";
                size_t pfx_len = (size_t)(beg - tpl_c);
                size_t sfx_len = strlen(end);
                size_t tot = pfx_len + (sizeof(k_isl_a) - 1u) + (size_t)b64_len +
                             (sizeof(k_isl_b) - 1u) + sfx_len;
                if (tot <= (size_t)OE_CAP_HTML_CART_BYTES * 8u) {
                    uint8_t *html = (uint8_t *)malloc(tot);
                    if (html != NULL) {
                        size_t cur = 0u;
                        memcpy(html + cur, tpl_c, pfx_len);
                        cur += pfx_len;
                        memcpy(html + cur, k_isl_a, sizeof(k_isl_a) - 1u);
                        cur += sizeof(k_isl_a) - 1u;
                        memcpy(html + cur, b64, (size_t)b64_len);
                        cur += (size_t)b64_len;
                        memcpy(html + cur, k_isl_b, sizeof(k_isl_b) - 1u);
                        cur += sizeof(k_isl_b) - 1u;
                        memcpy(html + cur, end, sfx_len);
                        cur += sfx_len;
                        rc = oe_hal_posix_write_file(out_path, html,
                                                     (uint32_t)cur);
                        free(html);
                        free(tpl_c);
                        free(b64);
                        free(b64u);
                        return rc;
                    }
                }
            }
            free(tpl_c);
        }
    }

    /* Standalone zero-network HTML5 cartridge embedding #boe=v1. & data island */
    static const char k_head[] =
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        "script-src 'none'; style-src 'unsafe-inline'; connect-src 'none'\">\n"
        "<title>bootstrap v0.1 BOE1 Cartridge</title>\n"
        "<style>body{background:#0b0d10;color:#d6deeb;font:13px/1.5 monospace;"
        "padding:24px;margin:0}h1{font-size:15px;margin:0 0 8px}"
        "pre{background:#12161c;border:1px solid #262e3a;padding:12px;"
        "overflow:auto;word-break:break-all;white-space:pre-wrap}</style>\n"
        "</head>\n"
        "<body>\n"
        "<h1>bootstrap v0.1 — BOE1 Offline Cartridge</h1>\n"
        "<pre>";
    static const char k_mid[] =
        "</pre>\n"
        HAL_HTML_BEGIN_MARK
        "<script id=\"boe-genesis\" type=\"application/x-boe\">";
    static const char k_tail[] =
        "</script>"
        HAL_HTML_END_MARK
        "\n</body>\n</html>\n";

    char info[512];
    int info_n = snprintf(info, sizeof(info),
                          "mode: %s\nboe_bytes: %u\nblake3_256: %s\n"
                          "fragment: #boe=v1.",
                          airgap ? "airgap" : "cartridge",
                          boe_len, digest_hex);
    if (info_n < 0 || (size_t)info_n >= sizeof(info)) {
        free(b64);
        free(b64u);
        return B_EMSGSIZE;
    }

    size_t frag_show = (size_t)b64u_len;
    size_t total = (sizeof(k_head) - 1u) + (size_t)info_n + frag_show + 1u +
                   (sizeof(k_mid) - 1u) + (size_t)b64_len +
                   (sizeof(k_tail) - 1u);
    if (total > (size_t)UINT32_MAX) {
        free(b64);
        free(b64u);
        return B_EMSGSIZE;
    }
    uint8_t *out = (uint8_t *)malloc(total);
    if (out == NULL) {
        free(b64);
        free(b64u);
        return B_ENOMEM;
    }
    size_t pos = 0u;
    memcpy(out + pos, k_head, sizeof(k_head) - 1u);
    pos += sizeof(k_head) - 1u;
    memcpy(out + pos, info, (size_t)info_n);
    pos += (size_t)info_n;
    memcpy(out + pos, b64u, frag_show);
    pos += frag_show;
    out[pos++] = '\n';
    memcpy(out + pos, k_mid, sizeof(k_mid) - 1u);
    pos += sizeof(k_mid) - 1u;
    memcpy(out + pos, b64, (size_t)b64_len);
    pos += (size_t)b64_len;
    memcpy(out + pos, k_tail, sizeof(k_tail) - 1u);
    pos += sizeof(k_tail) - 1u;

    rc = oe_hal_posix_write_file(out_path, out, (uint32_t)pos);
    free(out);
    free(b64);
    free(b64u);
    return rc;
}
