/*
 * bootstrap v0.1 — Relocatable OES1 Slab, Lock-Free Rings & P-Radix CoW Engine
 * Zero malloc · zero libc · zero float · zero __int128 · zero raw host pointers
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#include "oe_slab.h"
#include "oe_crypto.h"

/* ── Freestanding Memory Primitives (Volatile Byte Ops Avoid Libc Loop Fold) ─ */
void *oe_memcpy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0u; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *oe_memmove(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0u) {
        return dst;
    }
    if ((uintptr_t)d < (uintptr_t)s) {
        for (size_t i = 0u; i < n; i++) {
            d[i] = s[i];
        }
    } else {
        for (size_t i = n; i > 0u; i--) {
            d[i - 1u] = s[i - 1u];
        }
    }
    return dst;
}

void *oe_memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0u; i < n; i++) {
        d[i] = v;
    }
    return dst;
}

int oe_memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0u; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (pa[i] < pb[i]) ? -1 : 1;
        }
    }
    return 0;
}

/* ── Portable Branch-Free 128-bit & 256-bit Arithmetic ────────────────────── */
oe_u256_t oe_u256_mul128(oe_u128_t a, oe_u128_t b) {
    oe_u128_t p00 = oe_mul64(a.lo, b.lo);
    oe_u128_t p01 = oe_mul64(a.lo, b.hi);
    oe_u128_t p10 = oe_mul64(a.hi, b.lo);
    oe_u128_t p11 = oe_mul64(a.hi, b.hi);

    uint64_t w0 = p00.lo;
    uint64_t w1 = p00.hi + p01.lo;
    uint64_t c1 = (uint64_t)(w1 < p00.hi);
    uint64_t t1 = w1 + p10.lo;
    c1 += (uint64_t)(t1 < w1);
    w1 = t1;

    uint64_t w2 = p01.hi + p10.hi;
    uint64_t c2 = (uint64_t)(w2 < p01.hi);
    uint64_t t2 = w2 + p11.lo;
    c2 += (uint64_t)(t2 < w2);
    w2 = t2;
    t2 = w2 + c1;
    c2 += (uint64_t)(t2 < w2);
    w2 = t2;

    uint64_t w3 = p11.hi + c2;
    oe_u256_t r = { { w0, w1, w2, w3 } };
    return r;
}

bool oe_u128_mul_checked(oe_u128_t a, oe_u128_t b, oe_u128_t *out) {
    if (!out) {
        return false;
    }
    oe_u256_t p = oe_u256_mul128(a, b);
    if ((p.w[2] | p.w[3]) != 0u) {
        return false;
    }
    out->lo = p.w[0];
    out->hi = p.w[1];
    return true;
}

bool oe_u128_div_u64_floor(oe_u128_t num, uint64_t den,
                           oe_u128_t *out_q, uint64_t *out_r) {
    if (den == 0u) {
        return false;
    }
    uint64_t q_hi = num.hi / den;
    uint64_t r = num.hi % den;
    uint64_t lo = num.lo;
    uint64_t q_lo = 0u;

    for (uint32_t i = 0u; i < 64u; i++) {
        uint64_t carry = r >> 63;
        uint64_t bit = lo >> 63;
        lo <<= 1;
        r = (r << 1) | bit;
        uint64_t ge = carry | (uint64_t)(r >= den);
        uint64_t mask = (uint64_t)0u - ge;
        r -= (den & mask);
        q_lo = (q_lo << 1) | ge;
    }

    if (out_q) {
        out_q->lo = q_lo;
        out_q->hi = q_hi;
    }
    if (out_r) {
        *out_r = r;
    }
    return true;
}

bool oe_u128_div_u64_ceil(oe_u128_t num, uint64_t den, oe_u128_t *out_q) {
    if (!out_q) {
        return false;
    }
    oe_u128_t q = { 0u, 0u };
    uint64_t r = 0u;
    if (!oe_u128_div_u64_floor(num, den, &q, &r)) {
        return false;
    }
    uint64_t inc = (uint64_t)(r != 0u);
    *out_q = oe_u128_add(q, oe_u128_from_u64(inc));
    return true;
}

/* ── Internal Hashing & Alignment Helpers ─────────────────────────────────── */
static bool oe_is_pow2_ring(uint32_t n) {
    return (n >= 2u) && (n <= 65536u) && ((n & (n - 1u)) == 0u);
}

static bool oe_slab_range_ok(const oe_machine_t *m, oe_off_t off, uint32_t len) {
    uint64_t byte_off = (uint64_t)off.q8 << 3;
    uint64_t cap = (uint64_t)m->arena_pages * (uint64_t)OE_SLAB_PAGE_BYTES;
    return (byte_off <= cap) && ((uint64_t)len <= (cap - byte_off));
}

static void oe_b3_leaf_page(const uint8_t *page, uint8_t out[32]) {
    static const uint8_t tag = 0x00u;
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    oe_blake3_update(&h, &tag, 1u);
    oe_blake3_update(&h, page, OE_SLAB_PAGE_BYTES);
    oe_blake3_finalize(&h, out, 32u);
}

static void oe_b3_leaf_zero_page(uint8_t out[32]) {
    static const uint8_t tag = 0x00u;
    uint8_t zeros[64];
    oe_memset(zeros, 0, sizeof(zeros));
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    oe_blake3_update(&h, &tag, 1u);
    for (uint32_t off = 0u; off < OE_SLAB_PAGE_BYTES; off += 64u) {
        oe_blake3_update(&h, zeros, sizeof(zeros));
    }
    oe_blake3_finalize(&h, out, 32u);
}

static void oe_b3_leaf_page0_masked(const uint8_t *page0, uint8_t out[32]) {
    static const uint8_t tag = 0x00u;
    uint8_t zeros[32];
    oe_memset(zeros, 0, sizeof(zeros));
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    oe_blake3_update(&h, &tag, 1u);
    /* Mask header_crc32c [12..15] and state_root [64..95] to zero */
    oe_blake3_update(&h, page0, 12u);
    oe_blake3_update(&h, zeros, 4u);
    oe_blake3_update(&h, page0 + 16u, 48u);
    oe_blake3_update(&h, zeros, 32u);
    oe_blake3_update(&h, page0 + 96u, OE_SLAB_PAGE_BYTES - 96u);
    oe_blake3_finalize(&h, out, 32u);
}

static void oe_b3_node(const uint8_t left[32], const uint8_t right[32],
                       uint8_t out[32]) {
    static const uint8_t tag = 0x01u;
    uint8_t buf[65];
    buf[0] = tag;
    oe_memcpy(buf + 1u, left, 32u);
    oe_memcpy(buf + 33u, right, 32u);
    oe_blake3_hash(buf, sizeof(buf), out);
}

/* ── Slab Lifecycle, Allocation & Merkle API ──────────────────────────────── */
uint32_t oe_slab_update_crc(uint8_t *slab) {
    if (!slab) {
        return 0u;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    uint8_t z4[4] = { 0u, 0u, 0u, 0u };
    uint32_t crc = 0u;
    crc = oe_crc32c(crc, slab, 12u);
    crc = oe_crc32c(crc, z4, 4u);
    crc = oe_crc32c(crc, slab + 16u, sizeof(oe_machine_t) - 16u);
    m->header_crc32c = crc;
    return crc;
}

int32_t oe_slab_init(uint8_t *backing, uint32_t cap_bytes) {
    if (!backing) {
        return OE_SLAB_E_ARG;
    }
    if (((uintptr_t)backing & (OE_SLAB_ALIGN_BYTES - 1u)) != 0u) {
        return OE_SLAB_E_ALIGN;
    }
    if (cap_bytes < OE_SLAB_COLD_BYTES) {
        return OE_SLAB_E_NOMEM;
    }

    oe_memset(backing, 0, OE_SLAB_COLD_BYTES);

    oe_machine_t *m = oe_slab_machine(backing);
    m->magic = OE_MAGIC_OES1;
    m->abi_ver = OE_SLAB_ABI_VER;
    m->hash_alg_id = OE_HASH_BLAKE3_256;
    m->boot_mode = OE_BOOT_COLD;
    m->epoch = 1u;
    m->fork_epoch = 1u;
    m->lease_epoch = 1u;
    m->dirty_bitmap = UINT64_MAX;
    m->arena_pages = OE_SLAB_COLD_PAGES;
    m->arena_cap_pages = cap_bytes / OE_SLAB_PAGE_BYTES;
    m->ev_ring_off.q8 = OE_SLAB_OFF_EV_RING_HDR >> 3;
    m->px_ring_off.q8 = OE_SLAB_OFF_PX_RING_HDR >> 3;
    m->tx_log_off.q8  = OE_SLAB_OFF_TX_HDR >> 3;
    m->pradix_off.q8  = 0u;
    m->bump_off.q8    = OE_SLAB_OFF_DATA_START >> 3;
    m->bump_limit_off.q8 = OE_SLAB_COLD_BYTES >> 3;
    m->flags = OE_SLAB_F_MERKLE_DIRTY;

    oe_tx_hdr_t *tx = (oe_tx_hdr_t *)(void *)(backing + OE_SLAB_OFF_TX_HDR);
    tx->magic = OE_MAGIC_ARN1;

    oe_off_t ev_hdr = { OE_SLAB_OFF_EV_RING_HDR >> 3 };
    oe_off_t ev_slots = { OE_SLAB_OFF_EV_SLOTS >> 3 };
    oe_off_t px_hdr = { OE_SLAB_OFF_PX_RING_HDR >> 3 };
    oe_off_t px_slots = { OE_SLAB_OFF_PX_SLOTS >> 3 };

    int32_t rc = oe_ev64_ring_init(backing, ev_hdr, ev_slots, OE_SLAB_RING_SLOTS);
    if (rc != OE_SLAB_OK) {
        return rc;
    }
    rc = oe_ninepx_ring_init(backing, px_hdr, px_slots, OE_SLAB_RING_SLOTS);
    if (rc != OE_SLAB_OK) {
        return rc;
    }

    uint8_t root[32];
    return oe_slab_merkle_root(backing, root);
}

int32_t oe_slab_verify(const uint8_t *slab, uint32_t cap_bytes) {
    if (!slab) {
        return OE_SLAB_E_ARG;
    }
    if (((uintptr_t)slab & (OE_SLAB_ALIGN_BYTES - 1u)) != 0u) {
        return OE_SLAB_E_ALIGN;
    }
    if (cap_bytes < OE_SLAB_COLD_BYTES) {
        return OE_SLAB_E_NOMEM;
    }

    const oe_machine_t *m = oe_slab_cmachine(slab);
    if (m->magic != OE_MAGIC_OES1 || m->abi_ver != OE_SLAB_ABI_VER ||
        m->hash_alg_id != OE_HASH_BLAKE3_256) {
        return OE_SLAB_E_MAGIC;
    }
    uint32_t max_pages = cap_bytes / OE_SLAB_PAGE_BYTES;
    if (m->arena_pages < OE_SLAB_COLD_PAGES || m->arena_pages > max_pages) {
        return OE_SLAB_E_OOB;
    }
    uint64_t arena_bytes = (uint64_t)m->arena_pages * (uint64_t)OE_SLAB_PAGE_BYTES;
    uint64_t bump = (uint64_t)m->bump_off.q8 << 3;
    uint64_t lim = (uint64_t)m->bump_limit_off.q8 << 3;
    if (bump < OE_SLAB_OFF_DATA_START || bump > lim || lim > arena_bytes) {
        return OE_SLAB_E_OOB;
    }

    uint8_t z4[4] = { 0u, 0u, 0u, 0u };
    uint32_t crc = 0u;
    crc = oe_crc32c(crc, slab, 12u);
    crc = oe_crc32c(crc, z4, 4u);
    crc = oe_crc32c(crc, slab + 16u, sizeof(oe_machine_t) - 16u);
    if (crc != m->header_crc32c) {
        return OE_SLAB_E_MAGIC;
    }

    const oe_ring_hdr_t *ev = (const oe_ring_hdr_t *)
        oe_slab_cptr(slab, m->ev_ring_off, (uint32_t)sizeof(oe_ring_hdr_t));
    const oe_ring_hdr_t *px = (const oe_ring_hdr_t *)
        oe_slab_cptr(slab, m->px_ring_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!ev || !px || ev->magic != OE_MAGIC_RNG1 || px->magic != OE_MAGIC_RNG1 ||
        ev->slot_bytes != 64u || px->slot_bytes != 64u) {
        return OE_SLAB_E_MAGIC;
    }
    return OE_SLAB_OK;
}

int32_t oe_slab_alloc(uint8_t *slab, uint32_t bytes, oe_off_t *out_off) {
    if (!slab || !out_off) {
        return OE_SLAB_E_ARG;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }
    if (bytes > (UINT32_MAX - 7u)) {
        return OE_SLAB_E_NOMEM;
    }
    uint32_t q8_need = (bytes + 7u) >> 3;
    uint32_t cur = m->bump_off.q8;
    uint32_t lim = m->bump_limit_off.q8;
    if (cur > lim || q8_need > (lim - cur)) {
        return OE_SLAB_E_NOMEM;
    }

    if (q8_need > 0u) {
        uint32_t start_pg = (cur << 3) / OE_SLAB_PAGE_BYTES;
        uint32_t end_byte = ((cur + q8_need) << 3) - 1u;
        uint32_t end_pg = end_byte / OE_SLAB_PAGE_BYTES;
        oe_memset(slab + ((size_t)cur << 3), 0, (size_t)q8_need << 3);
        for (uint32_t p = start_pg; p <= end_pg && p < 64u; p++) {
            m->dirty_bitmap |= (1ULL << p);
        }
    }

    m->bump_off.q8 = cur + q8_need;
    m->dirty_bitmap |= 1ULL;
    m->flags |= OE_SLAB_F_MERKLE_DIRTY;
    out_off->q8 = cur;
    return OE_SLAB_OK;
}

void *oe_slab_ptr(uint8_t *slab, oe_off_t off, uint32_t len) {
    if (!slab) {
        return NULL;
    }
    const oe_machine_t *m = oe_slab_cmachine(slab);
    if (m->magic != OE_MAGIC_OES1 || !oe_slab_range_ok(m, off, len)) {
        return NULL;
    }
    return slab + ((size_t)off.q8 << 3);
}

const void *oe_slab_cptr(const uint8_t *slab, oe_off_t off, uint32_t len) {
    if (!slab) {
        return NULL;
    }
    const oe_machine_t *m = oe_slab_cmachine(slab);
    if (m->magic != OE_MAGIC_OES1 || !oe_slab_range_ok(m, off, len)) {
        return NULL;
    }
    return slab + ((size_t)off.q8 << 3);
}

void oe_slab_mark_dirty(uint8_t *slab, uint32_t pg_idx) {
    if (!slab) {
        return;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return;
    }
    if (pg_idx < 64u) {
        m->dirty_bitmap |= (1ULL << pg_idx);
        m->flags |= OE_SLAB_F_MERKLE_DIRTY;
    }
}

int32_t oe_slab_merkle_root(uint8_t *slab, uint8_t out_root[32]) {
    if (!slab || !out_root) {
        return OE_SLAB_E_ARG;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }

    if (m->dirty_bitmap != 0u || (m->flags & OE_SLAB_F_MERKLE_DIRTY) != 0u) {
        uint8_t *leaves = slab + OE_SLAB_OFF_MERKLE;
        uint8_t *nodes = leaves + (OE_SLAB_COLD_PAGES * 32u);

        for (uint32_t p = 0u; p < OE_SLAB_COLD_PAGES; p++) {
            if ((m->dirty_bitmap & (1ULL << p)) == 0u) {
                continue;
            }
            uint8_t *dst = leaves + (p * 32u);
            if (p == 0u) {
                oe_b3_leaf_page0_masked(slab, dst);
            } else if (p == OE_SLAB_PG_MERKLE) {
                oe_b3_leaf_zero_page(dst);
            } else {
                oe_b3_leaf_page(slab + ((size_t)p * OE_SLAB_PAGE_BYTES), dst);
            }
        }

        const uint8_t *src_lvl = leaves;
        uint8_t *dst_lvl = nodes;
        uint32_t count = OE_SLAB_COLD_PAGES;
        while (count > 1u) {
            uint32_t next_count = count >> 1;
            for (uint32_t i = 0u; i < next_count; i++) {
                oe_b3_node(src_lvl + (i * 64u), src_lvl + (i * 64u) + 32u,
                           dst_lvl + (i * 32u));
            }
            src_lvl = dst_lvl;
            dst_lvl += (next_count * 32u);
            count = next_count;
        }

        oe_memcpy(m->state_root, src_lvl, 32u);
        m->dirty_bitmap = 0u;
        m->flags &= (uint16_t)(~OE_SLAB_F_MERKLE_DIRTY);
        (void)oe_slab_update_crc(slab);
    }

    oe_memcpy(out_root, m->state_root, 32u);
    return OE_SLAB_OK;
}

/* ── Lock-Free 64 B SPSC Rings (OeEv64 & NinePxFrame64) ───────────────────── */
static int32_t oe_ring_init_common(uint8_t *slab, uint16_t kind,
                                   oe_off_t hdr_off, oe_off_t slots_off,
                                   uint32_t slot_count) {
    if (!slab || !oe_is_pow2_ring(slot_count)) {
        return OE_SLAB_E_ARG;
    }
    if ((hdr_off.q8 & 7u) != 0u || (slots_off.q8 & 7u) != 0u) {
        return OE_SLAB_E_ALIGN;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }
    uint32_t slots_bytes = slot_count * 64u;
    oe_ring_hdr_t *r = (oe_ring_hdr_t *)
        oe_slab_ptr(slab, hdr_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!r || !oe_slab_range_ok(m, slots_off, slots_bytes)) {
        return OE_SLAB_E_OOB;
    }

    oe_memset(r, 0, sizeof(*r));
    r->magic = OE_MAGIC_RNG1;
    r->ring_kind = kind;
    r->flags = OE_RING_F_SPSC;
    r->mask = slot_count - 1u;
    r->slot_bytes = 64u;
    r->slots_off = slots_off;
    return OE_SLAB_OK;
}

static uint32_t oe_ring_count_common(const uint8_t *slab, oe_off_t hdr_off) {
    if (!slab) {
        return 0u;
    }
    const oe_ring_hdr_t *r = (const oe_ring_hdr_t *)
        oe_slab_cptr(slab, hdr_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!r || r->magic != OE_MAGIC_RNG1 || r->slot_bytes != 64u) {
        return 0u;
    }
    uint32_t head = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    return (uint32_t)(head - tail);
}

int32_t oe_ev64_ring_init(uint8_t *slab, oe_off_t hdr_off,
                          oe_off_t slots_off, uint32_t slot_count) {
    int32_t rc = oe_ring_init_common(slab, OE_RING_KIND_OEEV64,
                                     hdr_off, slots_off, slot_count);
    if (rc == OE_SLAB_OK) {
        oe_slab_machine(slab)->ev_ring_off = hdr_off;
    }
    return rc;
}

int32_t oe_ev64_push(uint8_t *slab, const oe_ev64_t *slot) {
    if (!slab || !slot) {
        return OE_SLAB_E_ARG;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }
    oe_ring_hdr_t *r = (oe_ring_hdr_t *)
        oe_slab_ptr(slab, m->ev_ring_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!r || r->magic != OE_MAGIC_RNG1 || r->slot_bytes != 64u) {
        return OE_SLAB_E_MAGIC;
    }
    uint32_t cap = r->mask + 1u;
    uint32_t head = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
    uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    if ((uint32_t)(head - tail) >= cap) {
        r->dropped++;
        return OE_SLAB_E_RING_FULL;
    }
    oe_ev64_t *slots = (oe_ev64_t *)oe_slab_ptr(slab, r->slots_off, cap * 64u);
    if (!slots) {
        return OE_SLAB_E_OOB;
    }
    oe_ev64_t *dst = &slots[head & r->mask];
    dst->magic = OE_MAGIC_OEEV;
    dst->domain = slot->domain;
    dst->flags = slot->flags;
    dst->kind = slot->kind;
    dst->seq = head + 1u;
    dst->tick_lo = slot->tick_lo;
    oe_memcpy(dst->payload, slot->payload, sizeof(dst->payload));
    __atomic_store_n(&r->head, head + 1u, __ATOMIC_RELEASE);
    return OE_SLAB_OK;
}

int32_t oe_ev64_push_bsw1(uint8_t *slab, uint8_t domain, uint16_t kind,
                          uint8_t flags, uint32_t tick_lo,
                          const bsw1_core_t *witness) {
    if (!slab || !witness) {
        return OE_SLAB_E_ARG;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }
    oe_ring_hdr_t *r = (oe_ring_hdr_t *)
        oe_slab_ptr(slab, m->ev_ring_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!r || r->magic != OE_MAGIC_RNG1 || r->slot_bytes != 64u) {
        return OE_SLAB_E_MAGIC;
    }
    uint32_t cap = r->mask + 1u;
    uint32_t head = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
    uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    if ((uint32_t)(head - tail) >= cap) {
        r->dropped++;
        return OE_SLAB_E_RING_FULL;
    }
    oe_ev64_t *slots = (oe_ev64_t *)oe_slab_ptr(slab, r->slots_off, cap * 64u);
    if (!slots) {
        return OE_SLAB_E_OOB;
    }
    /* Zero-copy write directly into SPSC ring slot payload[48] */
    oe_ev64_t *dst = &slots[head & r->mask];
    dst->magic = OE_MAGIC_OEEV;
    dst->domain = domain;
    dst->flags = (uint8_t)(flags | OE_EV_F_ERR | OE_EV_F_BSW1_ZC);
    dst->kind = kind;
    dst->seq = head + 1u;
    dst->tick_lo = tick_lo;
    oe_memcpy(dst->payload, witness, sizeof(*witness));
    __atomic_store_n(&r->head, head + 1u, __ATOMIC_RELEASE);
    return OE_SLAB_OK;
}

int32_t oe_ev64_pop(uint8_t *slab, oe_ev64_t *out) {
    if (!slab || !out) {
        return OE_SLAB_E_ARG;
    }
    const oe_machine_t *m = oe_slab_cmachine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }
    oe_ring_hdr_t *r = (oe_ring_hdr_t *)
        oe_slab_ptr(slab, m->ev_ring_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!r || r->magic != OE_MAGIC_RNG1 || r->slot_bytes != 64u) {
        return OE_SLAB_E_MAGIC;
    }
    uint32_t cap = r->mask + 1u;
    uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_RELAXED);
    uint32_t head = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    if (head == tail) {
        return OE_SLAB_E_RING_EMPTY;
    }
    const oe_ev64_t *slots =
        (const oe_ev64_t *)oe_slab_cptr(slab, r->slots_off, cap * 64u);
    if (!slots) {
        return OE_SLAB_E_OOB;
    }
    oe_memcpy(out, &slots[tail & r->mask], sizeof(*out));
    __atomic_store_n(&r->tail, tail + 1u, __ATOMIC_RELEASE);
    return OE_SLAB_OK;
}

uint32_t oe_ev64_count(const uint8_t *slab) {
    if (!slab) {
        return 0u;
    }
    const oe_machine_t *m = oe_slab_cmachine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return 0u;
    }
    return oe_ring_count_common(slab, m->ev_ring_off);
}

int32_t oe_ninepx_ring_init(uint8_t *slab, oe_off_t hdr_off,
                            oe_off_t slots_off, uint32_t slot_count) {
    int32_t rc = oe_ring_init_common(slab, OE_RING_KIND_NINEPX64,
                                     hdr_off, slots_off, slot_count);
    if (rc == OE_SLAB_OK) {
        oe_slab_machine(slab)->px_ring_off = hdr_off;
    }
    return rc;
}

int32_t oe_ninepx_push(uint8_t *slab, const ninepx_frame64_t *frame) {
    if (!slab || !frame) {
        return OE_SLAB_E_ARG;
    }
    oe_machine_t *m = oe_slab_machine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }
    oe_ring_hdr_t *r = (oe_ring_hdr_t *)
        oe_slab_ptr(slab, m->px_ring_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!r || r->magic != OE_MAGIC_RNG1 || r->slot_bytes != 64u) {
        return OE_SLAB_E_MAGIC;
    }
    uint32_t cap = r->mask + 1u;
    uint32_t head = __atomic_load_n(&r->head, __ATOMIC_RELAXED);
    uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_ACQUIRE);
    if ((uint32_t)(head - tail) >= cap) {
        r->dropped++;
        return OE_SLAB_E_RING_FULL;
    }
    ninepx_frame64_t *slots =
        (ninepx_frame64_t *)oe_slab_ptr(slab, r->slots_off, cap * 64u);
    if (!slots) {
        return OE_SLAB_E_OOB;
    }
    oe_memcpy(&slots[head & r->mask], frame, sizeof(*frame));
    __atomic_store_n(&r->head, head + 1u, __ATOMIC_RELEASE);
    return OE_SLAB_OK;
}

int32_t oe_ninepx_pop(uint8_t *slab, ninepx_frame64_t *out) {
    if (!slab || !out) {
        return OE_SLAB_E_ARG;
    }
    const oe_machine_t *m = oe_slab_cmachine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return OE_SLAB_E_MAGIC;
    }
    oe_ring_hdr_t *r = (oe_ring_hdr_t *)
        oe_slab_ptr(slab, m->px_ring_off, (uint32_t)sizeof(oe_ring_hdr_t));
    if (!r || r->magic != OE_MAGIC_RNG1 || r->slot_bytes != 64u) {
        return OE_SLAB_E_MAGIC;
    }
    uint32_t cap = r->mask + 1u;
    uint32_t tail = __atomic_load_n(&r->tail, __ATOMIC_RELAXED);
    uint32_t head = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    if (head == tail) {
        return OE_SLAB_E_RING_EMPTY;
    }
    const ninepx_frame64_t *slots =
        (const ninepx_frame64_t *)oe_slab_cptr(slab, r->slots_off, cap * 64u);
    if (!slots) {
        return OE_SLAB_E_OOB;
    }
    oe_memcpy(out, &slots[tail & r->mask], sizeof(*out));
    __atomic_store_n(&r->tail, tail + 1u, __ATOMIC_RELEASE);
    return OE_SLAB_OK;
}

uint32_t oe_ninepx_count(const uint8_t *slab) {
    if (!slab) {
        return 0u;
    }
    const oe_machine_t *m = oe_slab_cmachine(slab);
    if (m->magic != OE_MAGIC_OES1) {
        return 0u;
    }
    return oe_ring_count_common(slab, m->px_ring_off);
}

/* ── Anti-ABA Compact gen16 Allocator ─────────────────────────────────────── */
int32_t oe_gen16_alloc(uint16_t *gen16, uint64_t *gen64) {
    if (!gen16 || !gen64) {
        return OE_SLAB_E_ARG;
    }
    if (*gen16 >= OE_GEN16_RETIRE) {
        return (int32_t)BSV_E_GEN_EXHAUST;
    }
    uint16_t next16 = (uint16_t)(*gen16 + 1u);
    if (next16 >= OE_GEN16_RETIRE || *gen64 == UINT64_MAX) {
        *gen16 = OE_GEN16_RETIRE;
        return (int32_t)BSV_E_GEN_EXHAUST;
    }
    *gen16 = next16;
    *gen64 = *gen64 + 1u;
    return OE_SLAB_OK;
}

/* ── Dual-u64-Epoch P-Radix CoW Universe Pool ─────────────────────────────── */
static uint8_t *oe_pradix_page_ptr(oe_universe_pool_t *pool, uint32_t pfn) {
    uint8_t *base = (uint8_t *)(void *)pool;
    return base + ((size_t)pool->pages_off.q8 << 3) +
           ((size_t)pfn * OE_SLAB_PAGE_BYTES);
}

static const uint8_t *oe_pradix_page_cptr(const oe_universe_pool_t *pool,
                                          uint32_t pfn) {
    const uint8_t *base = (const uint8_t *)(const void *)pool;
    return base + ((size_t)pool->pages_off.q8 << 3) +
           ((size_t)pfn * OE_SLAB_PAGE_BYTES);
}

static uint32_t oe_pradix_alloc_l2(oe_universe_pool_t *pool) {
    uint32_t idx = pool->free_l2_head;
    if (idx == OE_PRADIX_NONE || idx >= OE_PRADIX_MAX_L2) {
        return OE_PRADIX_NONE;
    }
    pool->free_l2_head = pool->l2_next[idx];
    pool->l2_next[idx] = OE_PRADIX_NONE;
    pool->free_l2_count--;
    pool->l2_refcnt[idx] = 1u;
    pool->l2_hash_valid[idx] = 0u;
    return idx;
}

static uint32_t oe_pradix_alloc_pfn(oe_universe_pool_t *pool) {
    uint32_t pfn = pool->free_pfn_head;
    if (pfn == OE_PRADIX_NONE || pfn >= pool->max_pfns) {
        return OE_PRADIX_NONE;
    }
    pool->free_pfn_head = pool->pfn_next[pfn];
    pool->pfn_next[pfn] = OE_PRADIX_NONE;
    pool->free_pfn_count--;
    pool->pfn_refcnt[pfn] = 1u;
    pool->next_pfn_gen++;
    pool->pfn_gen[pfn] = pool->next_pfn_gen;
    pool->pfn_hash_dirty[pfn] = 1u;
    return pfn;
}

static void oe_pradix_free_pfn(oe_universe_pool_t *pool, uint32_t pfn) {
    if (pfn >= pool->max_pfns) {
        return;
    }
    if (pool->next_pfn_gen < UINT64_MAX) {
        pool->next_pfn_gen++;
    }
    pool->pfn_gen[pfn] = pool->next_pfn_gen;
    pool->pfn_owner_epoch[pfn] = 0u;
    pool->pfn_hash_dirty[pfn] = 1u;
    pool->pfn_next[pfn] = pool->free_pfn_head;
    pool->free_pfn_head = pfn;
    pool->free_pfn_count++;
}

static void oe_pradix_release_l2(oe_universe_pool_t *pool, uint32_t l2_idx) {
    if (l2_idx == OE_PRADIX_NONE || l2_idx >= OE_PRADIX_MAX_L2) {
        return;
    }
    if (pool->l2_refcnt[l2_idx] == 0u) {
        return;
    }
    pool->l2_refcnt[l2_idx]--;
    if (pool->l2_refcnt[l2_idx] != 0u) {
        return;
    }
    for (uint32_t s = 0u; s < OE_PRADIX_L2_ENTRIES; s++) {
        uint32_t pfn = pool->l2[l2_idx].pfn[s];
        if (pfn == OE_PRADIX_NONE || pfn >= pool->max_pfns) {
            continue;
        }
        if (pool->pfn_refcnt[pfn] > 0u) {
            pool->pfn_refcnt[pfn]--;
            if (pool->pfn_refcnt[pfn] == 0u) {
                oe_pradix_free_pfn(pool, pfn);
            }
        }
        pool->l2[l2_idx].pfn[s] = OE_PRADIX_NONE;
    }
    pool->l2_hash_valid[l2_idx] = 0u;
    pool->l2_next[l2_idx] = pool->free_l2_head;
    pool->free_l2_head = l2_idx;
    pool->free_l2_count++;
}

static oe_universe_desc_t *oe_pradix_get_uni(oe_universe_pool_t *pool,
                                             uint32_t uid) {
    if (!pool || pool->magic != OE_MAGIC_PRDX || uid >= OE_PRADIX_MAX_UNIVERSES) {
        return NULL;
    }
    oe_universe_desc_t *u = &pool->uni[uid];
    return u->active ? u : NULL;
}

static bool oe_pradix_tlb_match(const oe_universe_pool_t *pool,
                                const oe_universe_desc_t *u,
                                uint32_t vpg, uint16_t need_access,
                                uint32_t *out_pfn) {
    const oe_wt_tlb_ent_t *ent = &pool->tlb[vpg & OE_PRADIX_TLB_MASK];
    if (ent->pfn >= pool->max_pfns) {
        return false;
    }
    if (ent->uid == u->uid &&
        ent->vpn == vpg &&
        ent->fork_epoch == u->fork_epoch &&
        ent->pfn_gen == pool->pfn_gen[ent->pfn] &&
        (ent->access & need_access) == need_access) {
        if (out_pfn) {
            *out_pfn = ent->pfn;
        }
        return true;
    }
    return false;
}

int32_t oe_universe_pool_init(uint8_t *backing, uint32_t backing_bytes,
                              uint32_t *out_max_pfns) {
    if (!backing) {
        return OE_SLAB_E_ARG;
    }
    if (((uintptr_t)backing & (OE_SLAB_ALIGN_BYTES - 1u)) != 0u) {
        return OE_SLAB_E_ALIGN;
    }
    uint32_t min_bytes = OE_PRADIX_POOL_MIN_BYTES(1u);
    if (backing_bytes < min_bytes) {
        return OE_SLAB_E_NOMEM;
    }

    uint32_t hdr_bytes = OE_PRADIX_POOL_HDR_BYTES;
    uint32_t max_pfns = (backing_bytes - hdr_bytes) / OE_SLAB_PAGE_BYTES;
    if (max_pfns > OE_PRADIX_MAX_PFNS) {
        max_pfns = OE_PRADIX_MAX_PFNS;
    }

    oe_memset(backing, 0, hdr_bytes);

    oe_universe_pool_t *pool = (oe_universe_pool_t *)(void *)backing;
    pool->magic = OE_MAGIC_PRDX;
    pool->max_pfns = max_pfns;
    pool->pages_off.q8 = hdr_bytes >> 3;
    pool->backing_bytes = backing_bytes;
    pool->global_fork_epoch = 1u;
    pool->next_pfn_gen = 1u;

    for (uint32_t i = 0u; i < OE_PRADIX_MAX_L2; i++) {
        pool->l2_next[i] = (i + 1u < OE_PRADIX_MAX_L2)
                               ? (i + 1u)
                               : OE_PRADIX_NONE;
        for (uint32_t s = 0u; s < OE_PRADIX_L2_ENTRIES; s++) {
            pool->l2[i].pfn[s] = OE_PRADIX_NONE;
        }
    }
    pool->free_l2_head = 0u;
    pool->free_l2_count = OE_PRADIX_MAX_L2;

    for (uint32_t p = 0u; p < max_pfns; p++) {
        pool->pfn_next[p] = (p + 1u < max_pfns) ? (p + 1u) : OE_PRADIX_NONE;
        pool->pfn_hash_dirty[p] = 1u;
    }
    pool->free_pfn_head = 0u;
    pool->free_pfn_count = max_pfns;

    for (uint32_t i = 0u; i < OE_PRADIX_MAX_UNIVERSES; i++) {
        pool->uni[i].uid = i;
        pool->uni[i].parent_uid = OE_PRADIX_NONE;
        for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
            pool->uni[i].l1[k] = OE_PRADIX_NONE;
            pool->uni[i].tx_l1[k] = OE_PRADIX_NONE;
        }
    }

    for (uint32_t t = 0u; t < OE_PRADIX_TLB_ENTRIES; t++) {
        pool->tlb[t].pfn = OE_PRADIX_NONE;
    }

    oe_b3_leaf_zero_page(pool->zero_node_hash[0]);
    for (uint32_t lvl = 1u; lvl < OE_PRADIX_TREE_LEVELS; lvl++) {
        oe_b3_node(pool->zero_node_hash[lvl - 1u],
                   pool->zero_node_hash[lvl - 1u],
                   pool->zero_node_hash[lvl]);
    }

    if (out_max_pfns) {
        *out_max_pfns = max_pfns;
    }
    return OE_SLAB_OK;
}

int32_t oe_universe_create(oe_universe_pool_t *pool, uint32_t num_pages,
                           uint64_t escrow_init, uint32_t *out_uid) {
    if (!pool || !out_uid) {
        return OE_SLAB_E_ARG;
    }
    if (pool->magic != OE_MAGIC_PRDX) {
        return OE_SLAB_E_MAGIC;
    }
    if (num_pages > OE_PRADIX_MAX_VPAGES) {
        return OE_SLAB_E_OOB;
    }
    if (pool->global_fork_epoch >= UINT64_MAX - 2u) {
        return OE_SLAB_E_EPOCH_EXHAUST;
    }

    uint32_t uid = OE_PRADIX_MAX_UNIVERSES;
    for (uint32_t i = 0u; i < OE_PRADIX_MAX_UNIVERSES; i++) {
        if (!pool->uni[i].active) {
            uid = i;
            break;
        }
    }
    if (uid == OE_PRADIX_MAX_UNIVERSES) {
        return OE_SLAB_E_MAX_UNIVERSE;
    }

    oe_universe_desc_t *u = &pool->uni[uid];
    oe_memset(u, 0, sizeof(*u));
    u->uid = uid;
    u->parent_uid = OE_PRADIX_NONE;
    u->num_pages = num_pages;
    u->active = 1u;
    pool->global_fork_epoch++;
    u->fork_epoch = pool->global_fork_epoch;
    u->lease_epoch = 1u;
    u->escrow_rem = escrow_init;
    for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
        u->l1[k] = OE_PRADIX_NONE;
        u->tx_l1[k] = OE_PRADIX_NONE;
    }
    oe_memcpy(u->cached_root,
              pool->zero_node_hash[OE_PRADIX_TREE_LEVELS - 1u], 32u);
    *out_uid = uid;
    return OE_SLAB_OK;
}

int32_t oe_universe_free(oe_universe_pool_t *pool, uint32_t uid) {
    oe_universe_desc_t *u = oe_pradix_get_uni(pool, uid);
    if (!u) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }
    for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
        oe_pradix_release_l2(pool, u->l1[k]);
        u->l1[k] = OE_PRADIX_NONE;
        if (u->tx_active) {
            oe_pradix_release_l2(pool, u->tx_l1[k]);
            u->tx_l1[k] = OE_PRADIX_NONE;
        }
    }
    u->active = 0u;
    u->tx_active = 0u;
    u->escrow_rem = 0u;
    if (pool->global_fork_epoch < UINT64_MAX) {
        pool->global_fork_epoch++;
        u->fork_epoch = pool->global_fork_epoch;
    }
    return OE_SLAB_OK;
}

int32_t oe_universe_fork(oe_universe_pool_t *pool, uint32_t parent_uid,
                         uint32_t fork_flags, uint64_t child_escrow,
                         uint32_t *out_child_uid) {
    if (!pool || !out_child_uid) {
        return OE_SLAB_E_ARG;
    }
    if ((fork_flags & ~OE_UNI_F_MASK) != 0u) {
        return OE_SLAB_E_ARG;
    }
    oe_universe_desc_t *p = oe_pradix_get_uni(pool, parent_uid);
    if (!p) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }
    if (pool->global_fork_epoch >= UINT64_MAX - 3u) {
        return OE_SLAB_E_EPOCH_EXHAUST;
    }

    uint32_t cid = OE_PRADIX_MAX_UNIVERSES;
    for (uint32_t i = 0u; i < OE_PRADIX_MAX_UNIVERSES; i++) {
        if (!pool->uni[i].active) {
            cid = i;
            break;
        }
    }
    if (cid == OE_PRADIX_MAX_UNIVERSES) {
        return OE_SLAB_E_MAX_UNIVERSE;
    }

    uint64_t take = 0u;
    if (child_escrow == 0u) {
        take = p->escrow_rem / 2u;
    } else if (child_escrow > p->escrow_rem) {
        return OE_SLAB_E_ESCROW;
    } else {
        take = child_escrow;
    }
    p->escrow_rem -= take;

    /* Bump BOTH parent and child u64 epochs -> O(1) stale wt_tlb invalidation */
    pool->global_fork_epoch++;
    p->fork_epoch = pool->global_fork_epoch;
    pool->global_fork_epoch++;
    uint64_t child_epoch = pool->global_fork_epoch;

    oe_universe_desc_t *c = &pool->uni[cid];
    oe_memset(c, 0, sizeof(*c));
    c->uid = cid;
    c->parent_uid = parent_uid;
    c->num_pages = p->num_pages;
    c->active = 1u;
    c->root_dirty = p->root_dirty;
    c->flags = (uint8_t)fork_flags;
    c->fork_epoch = child_epoch;
    c->lease_epoch = 1u;
    c->escrow_rem = take;

    for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
        uint32_t l2_idx = p->l1[k];
        c->l1[k] = l2_idx;
        c->tx_l1[k] = OE_PRADIX_NONE;
        if (l2_idx != OE_PRADIX_NONE) {
            pool->l2_refcnt[l2_idx]++;
        }
    }
    oe_memcpy(c->cached_root, p->cached_root, 32u);
    pool->forks_total++;
    *out_child_uid = cid;
    return OE_SLAB_OK;
}

bool oe_universe_tlb_write_ok(const oe_universe_pool_t *pool, uint32_t uid,
                              uint32_t vpg, uint32_t *out_pfn) {
    if (!pool || pool->magic != OE_MAGIC_PRDX || uid >= OE_PRADIX_MAX_UNIVERSES) {
        return false;
    }
    const oe_universe_desc_t *u = &pool->uni[uid];
    if (!u->active || vpg >= u->num_pages) {
        return false;
    }
    return oe_pradix_tlb_match(pool, u, vpg,
                               (uint16_t)(OE_TLB_F_VALID | OE_TLB_F_WRITE),
                               out_pfn);
}

int32_t oe_universe_read_page(oe_universe_pool_t *pool, uint32_t uid,
                              uint32_t vpg,
                              uint8_t out_page[OE_SLAB_PAGE_BYTES]) {
    if (!pool || !out_page) {
        return OE_SLAB_E_ARG;
    }
    oe_universe_desc_t *u = oe_pradix_get_uni(pool, uid);
    if (!u) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }
    if (vpg >= u->num_pages) {
        return OE_SLAB_E_OOB;
    }

    uint32_t pfn = OE_PRADIX_NONE;
    if (oe_pradix_tlb_match(pool, u, vpg,
                            (uint16_t)(OE_TLB_F_VALID | OE_TLB_F_READ),
                            &pfn)) {
        pool->tlb_hits++;
        oe_memcpy(out_page, oe_pradix_page_cptr(pool, pfn), OE_SLAB_PAGE_BYTES);
        return OE_SLAB_OK;
    }

    pool->tlb_misses++;
    uint32_t k = vpg >> 6;
    uint32_t s = vpg & 63u;
    uint32_t l2_idx = u->l1[k];
    if (l2_idx == OE_PRADIX_NONE) {
        oe_memset(out_page, 0, OE_SLAB_PAGE_BYTES);
        return OE_SLAB_OK;
    }
    pfn = pool->l2[l2_idx].pfn[s];
    if (pfn == OE_PRADIX_NONE) {
        oe_memset(out_page, 0, OE_SLAB_PAGE_BYTES);
        return OE_SLAB_OK;
    }

    oe_memcpy(out_page, oe_pradix_page_cptr(pool, pfn), OE_SLAB_PAGE_BYTES);

    uint16_t access = (uint16_t)(OE_TLB_F_VALID | OE_TLB_F_READ);
    if (pool->l2_refcnt[l2_idx] == 1u &&
        pool->pfn_refcnt[pfn] == 1u &&
        pool->pfn_owner_epoch[pfn] == u->fork_epoch) {
        access |= OE_TLB_F_WRITE;
    }
    oe_wt_tlb_ent_t *ent = &pool->tlb[vpg & OE_PRADIX_TLB_MASK];
    ent->fork_epoch = u->fork_epoch;
    ent->pfn_gen = pool->pfn_gen[pfn];
    ent->uid = uid;
    ent->vpn = vpg;
    ent->pfn = pfn;
    ent->access = access;
    ent->pad = 0u;
    return OE_SLAB_OK;
}

int32_t oe_universe_write_page(oe_universe_pool_t *pool, uint32_t uid,
                               uint32_t vpg,
                               const uint8_t src_page[OE_SLAB_PAGE_BYTES]) {
    if (!pool || !src_page) {
        return OE_SLAB_E_ARG;
    }
    oe_universe_desc_t *u = oe_pradix_get_uni(pool, uid);
    if (!u) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }
    if (vpg >= u->num_pages) {
        return OE_SLAB_E_OOB;
    }

    uint32_t k = vpg >> 6;
    uint32_t s = vpg & 63u;
    uint32_t pfn = OE_PRADIX_NONE;

    if (oe_pradix_tlb_match(pool, u, vpg,
                            (uint16_t)(OE_TLB_F_VALID | OE_TLB_F_WRITE),
                            &pfn)) {
        pool->tlb_hits++;
        oe_memcpy(oe_pradix_page_ptr(pool, pfn), src_page, OE_SLAB_PAGE_BYTES);
        pool->pfn_hash_dirty[pfn] = 1u;
        pool->l2_hash_valid[u->l1[k]] = 0u;
        u->root_dirty = 1u;
        return OE_SLAB_OK;
    }

    pool->tlb_misses++;
    uint32_t cur_l2 = u->l1[k];
    bool need_l2 = (cur_l2 == OE_PRADIX_NONE) || (pool->l2_refcnt[cur_l2] > 1u);
    uint32_t old_pfn = (cur_l2 != OE_PRADIX_NONE)
                           ? pool->l2[cur_l2].pfn[s]
                           : OE_PRADIX_NONE;
    bool l2_split = (cur_l2 != OE_PRADIX_NONE) && (pool->l2_refcnt[cur_l2] > 1u);
    bool need_pfn = (old_pfn == OE_PRADIX_NONE) ||
                    (pool->pfn_refcnt[old_pfn] > 1u) || l2_split;

    /* Atomic free-resource check before mutating radix state */
    if (need_l2 && pool->free_l2_count == 0u) {
        return OE_SLAB_E_NOMEM;
    }
    if (need_pfn && pool->free_pfn_count == 0u) {
        return OE_SLAB_E_NOMEM;
    }
    if (need_pfn && pool->next_pfn_gen >= UINT64_MAX - 1u) {
        return OE_SLAB_E_EPOCH_EXHAUST;
    }

    uint32_t l2_idx = cur_l2;
    if (cur_l2 == OE_PRADIX_NONE) {
        l2_idx = oe_pradix_alloc_l2(pool);
        for (uint32_t j = 0u; j < OE_PRADIX_L2_ENTRIES; j++) {
            pool->l2[l2_idx].pfn[j] = OE_PRADIX_NONE;
        }
        u->l1[k] = l2_idx;
    } else if (l2_split) {
        uint32_t new_l2 = oe_pradix_alloc_l2(pool);
        oe_memcpy(&pool->l2[new_l2], &pool->l2[cur_l2], sizeof(oe_pradix_l2_t));
        for (uint32_t j = 0u; j < OE_PRADIX_L2_ENTRIES; j++) {
            uint32_t sp = pool->l2[new_l2].pfn[j];
            if (sp != OE_PRADIX_NONE) {
                pool->pfn_refcnt[sp]++;
            }
        }
        pool->l2_refcnt[cur_l2]--;
        u->l1[k] = new_l2;
        l2_idx = new_l2;
        pool->cow_splits++;
    }

    old_pfn = pool->l2[l2_idx].pfn[s];
    if (old_pfn == OE_PRADIX_NONE) {
        pfn = oe_pradix_alloc_pfn(pool);
        pool->l2[l2_idx].pfn[s] = pfn;
    } else if (pool->pfn_refcnt[old_pfn] > 1u) {
        pfn = oe_pradix_alloc_pfn(pool);
        pool->pfn_refcnt[old_pfn]--;
        pool->l2[l2_idx].pfn[s] = pfn;
        pool->cow_splits++;
    } else {
        pfn = old_pfn;
    }

    pool->pfn_owner_epoch[pfn] = u->fork_epoch;
    oe_memcpy(oe_pradix_page_ptr(pool, pfn), src_page, OE_SLAB_PAGE_BYTES);
    pool->pfn_hash_dirty[pfn] = 1u;
    pool->l2_hash_valid[l2_idx] = 0u;
    u->root_dirty = 1u;

    oe_wt_tlb_ent_t *ent = &pool->tlb[vpg & OE_PRADIX_TLB_MASK];
    ent->fork_epoch = u->fork_epoch;
    ent->pfn_gen = pool->pfn_gen[pfn];
    ent->uid = uid;
    ent->vpn = vpg;
    ent->pfn = pfn;
    ent->access = (uint16_t)(OE_TLB_F_VALID | OE_TLB_F_READ | OE_TLB_F_WRITE);
    ent->pad = 0u;
    return OE_SLAB_OK;
}

int32_t oe_universe_merkle_root(oe_universe_pool_t *pool, uint32_t uid,
                                uint8_t out_root[32]) {
    if (!pool || !out_root) {
        return OE_SLAB_E_ARG;
    }
    oe_universe_desc_t *u = oe_pradix_get_uni(pool, uid);
    if (!u) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }

    if (u->root_dirty) {
        uint8_t l1_nodes[OE_PRADIX_L1_ENTRIES / 2u][32];
        uint8_t lvl_buf[OE_PRADIX_L2_ENTRIES / 2u][32];

        for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
            uint32_t l2_idx = u->l1[k];
            if (l2_idx == OE_PRADIX_NONE || pool->l2_hash_valid[l2_idx]) {
                continue;
            }
            for (uint32_t s = 0u; s < OE_PRADIX_L2_ENTRIES; s++) {
                uint32_t pfn = pool->l2[l2_idx].pfn[s];
                if (pfn != OE_PRADIX_NONE && pool->pfn_hash_dirty[pfn]) {
                    oe_b3_leaf_page(oe_pradix_page_cptr(pool, pfn),
                                    pool->pfn_hash[pfn]);
                    pool->pfn_hash_dirty[pfn] = 0u;
                }
            }
            for (uint32_t i = 0u; i < (OE_PRADIX_L2_ENTRIES / 2u); i++) {
                uint32_t pl = pool->l2[l2_idx].pfn[i * 2u];
                uint32_t pr = pool->l2[l2_idx].pfn[i * 2u + 1u];
                const uint8_t *hl = (pl != OE_PRADIX_NONE)
                                        ? pool->pfn_hash[pl]
                                        : pool->zero_node_hash[0];
                const uint8_t *hr = (pr != OE_PRADIX_NONE)
                                        ? pool->pfn_hash[pr]
                                        : pool->zero_node_hash[0];
                oe_b3_node(hl, hr, lvl_buf[i]);
            }
            uint32_t cnt = OE_PRADIX_L2_ENTRIES / 2u;
            while (cnt > 1u) {
                uint32_t nxt = cnt >> 1;
                for (uint32_t i = 0u; i < nxt; i++) {
                    oe_b3_node(lvl_buf[i * 2u], lvl_buf[i * 2u + 1u],
                               lvl_buf[i]);
                }
                cnt = nxt;
            }
            oe_memcpy(pool->l2_hash[l2_idx], lvl_buf[0], 32u);
            pool->l2_hash_valid[l2_idx] = 1u;
        }

        for (uint32_t i = 0u; i < (OE_PRADIX_L1_ENTRIES / 2u); i++) {
            uint32_t kl = u->l1[i * 2u];
            uint32_t kr = u->l1[i * 2u + 1u];
            const uint8_t *hl = (kl != OE_PRADIX_NONE)
                                    ? pool->l2_hash[kl]
                                    : pool->zero_node_hash[6];
            const uint8_t *hr = (kr != OE_PRADIX_NONE)
                                    ? pool->l2_hash[kr]
                                    : pool->zero_node_hash[6];
            oe_b3_node(hl, hr, l1_nodes[i]);
        }
        uint32_t l1_cnt = OE_PRADIX_L1_ENTRIES / 2u;
        while (l1_cnt > 1u) {
            uint32_t nxt = l1_cnt >> 1;
            for (uint32_t i = 0u; i < nxt; i++) {
                oe_b3_node(l1_nodes[i * 2u], l1_nodes[i * 2u + 1u],
                           l1_nodes[i]);
            }
            l1_cnt = nxt;
        }

        oe_memcpy(u->cached_root, l1_nodes[0], 32u);
        u->root_dirty = 0u;
    }

    oe_memcpy(out_root, u->cached_root, 32u);
    return OE_SLAB_OK;
}

/* ── O(1) Persistent P-Radix Transactions ─────────────────────────────────── */
int32_t oe_tx_begin(oe_universe_pool_t *pool, uint32_t uid) {
    oe_universe_desc_t *u = oe_pradix_get_uni(pool, uid);
    if (!u) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }
    if (u->tx_active) {
        return OE_SLAB_E_TX_ACTIVE;
    }
    if (pool->global_fork_epoch >= UINT64_MAX - 2u) {
        return OE_SLAB_E_EPOCH_EXHAUST;
    }

    for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
        uint32_t l2_idx = u->l1[k];
        u->tx_l1[k] = l2_idx;
        if (l2_idx != OE_PRADIX_NONE) {
            pool->l2_refcnt[l2_idx]++;
        }
    }
    u->tx_saved_escrow = u->escrow_rem;
    u->tx_saved_num_pages = u->num_pages;
    u->tx_saved_root_dirty = u->root_dirty;
    u->tx_saved_fork_epoch = u->fork_epoch;
    oe_memcpy(u->tx_saved_root, u->cached_root, 32u);

    /* Advance fork_epoch so pre-tx writable wt_tlb entries miss cleanly */
    pool->global_fork_epoch++;
    u->fork_epoch = pool->global_fork_epoch;
    u->tx_active = 1u;
    return OE_SLAB_OK;
}

int32_t oe_tx_commit(oe_universe_pool_t *pool, uint32_t uid) {
    oe_universe_desc_t *u = oe_pradix_get_uni(pool, uid);
    if (!u) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }
    if (!u->tx_active) {
        return OE_SLAB_E_TX_NONE;
    }
    for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
        oe_pradix_release_l2(pool, u->tx_l1[k]);
        u->tx_l1[k] = OE_PRADIX_NONE;
    }
    u->tx_active = 0u;
    return OE_SLAB_OK;
}

int32_t oe_tx_abort(oe_universe_pool_t *pool, uint32_t uid) {
    oe_universe_desc_t *u = oe_pradix_get_uni(pool, uid);
    if (!u) {
        return OE_SLAB_E_BAD_UNIVERSE;
    }
    if (!u->tx_active) {
        return OE_SLAB_E_TX_NONE;
    }
    if (pool->global_fork_epoch >= UINT64_MAX - 2u) {
        return OE_SLAB_E_EPOCH_EXHAUST;
    }
    for (uint32_t k = 0u; k < OE_PRADIX_L1_ENTRIES; k++) {
        oe_pradix_release_l2(pool, u->l1[k]);
        u->l1[k] = u->tx_l1[k];
        u->tx_l1[k] = OE_PRADIX_NONE;
    }
    u->escrow_rem = u->tx_saved_escrow;
    u->num_pages = u->tx_saved_num_pages;
    u->root_dirty = u->tx_saved_root_dirty;
    oe_memcpy(u->cached_root, u->tx_saved_root, 32u);

    /* Advance fork_epoch so any wt_tlb entries from aborted tx cannot hit */
    pool->global_fork_epoch++;
    u->fork_epoch = pool->global_fork_epoch;
    u->tx_active = 0u;
    return OE_SLAB_OK;
}
