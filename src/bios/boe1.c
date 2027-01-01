/*
 * bootstrap v0.1 — Canonical BOE1 Container Codec & Verifier (-Oz Stage-0 lean)
 * 64B Header + 64B Section Table (19 ascending 4CC tags) + 64B BFTR Footer
 * BLAKE3-256 Merkle/root digests · Castagnoli CRC32C · Ed25519 ESIG · META TLV
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero raw ptrs
 */
#include "oe_bios.h"
#include "oe_crypto.h"

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define BOE_LE 1
#else
#define BOE_LE 0
#endif

static __attribute__((noinline)) void b_cpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    while (n-- != 0u) *dp++ = *sp++;
}

static __attribute__((noinline)) void b_set(void *d, uint8_t v, size_t n) {
    uint8_t *dp = (uint8_t *)d;
    while (n-- != 0u) *dp++ = v;
}

static uint16_t b_r16(const uint8_t *p) {
#if BOE_LE
    uint16_t v; __builtin_memcpy(&v, p, 2u); return v;
#else
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
#endif
}

static uint32_t b_r32(const uint8_t *p) {
#if BOE_LE
    uint32_t v; __builtin_memcpy(&v, p, 4u); return v;
#else
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
#endif
}

static void b_w16(uint8_t *p, uint16_t v) {
#if BOE_LE
    __builtin_memcpy(p, &v, 2u);
#else
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
#endif
}

static void b_w32(uint8_t *p, uint32_t v) {
#if BOE_LE
    __builtin_memcpy(p, &v, 4u);
#else
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
#endif
}

static void b_w64(uint8_t *p, uint64_t v) {
#if BOE_LE
    __builtin_memcpy(p, &v, 8u);
#else
    b_w32(p, (uint32_t)v); b_w32(p + 4u, (uint32_t)(v >> 32));
#endif
}

/* Strictly ASCII-ascending 19-tag registry + excl(bit7)|cap_shift (0=>96B) */
static const uint32_t k_tag_id[OE_BOE1_TAG_COUNT] = {
    OE_TAG_9PNS, OE_TAG_APAG, OE_TAG_ARDX, OE_TAG_BKIR, OE_TAG_BMNF,
    OE_TAG_BRM1, OE_TAG_CAPS, OE_TAG_CERT, OE_TAG_CLU1, OE_TAG_ESIG,
    OE_TAG_EXHD, OE_TAG_META, OE_TAG_NETS, OE_TAG_PQSG, OE_TAG_PROV,
    OE_TAG_REGS, OE_TAG_THME, OE_TAG_TRAC, OE_TAG_WASM
};
static const uint8_t k_tag_meta[OE_BOE1_TAG_COUNT] = {
    22u, 24u, 24u, 15u, 0x8Eu, 16u, 16u, 0x90u, 17u, 0x80u,
    7u, 0x8Eu, 16u, 0x8Eu, 0x8Eu, 14u, 0x8Eu, 20u, 17u
};

static uint32_t b_cap(uint8_t m) {
    uint8_t sh = (uint8_t)(m & 0x7Fu);
    return (sh != 0u) ? (1u << sh) : 96u;
}

static __attribute__((noinline)) int32_t b_tag_idx(uint32_t tag) {
    for (uint32_t i = 0u; i < OE_BOE1_TAG_COUNT; i++) {
        if (k_tag_id[i] == tag) return (int32_t)i;
    }
    return -1;
}

int32_t boe1_tag_cmp(uint32_t a, uint32_t b) {
    uint32_t ba = ((a & 0xFFu) << 24) | ((a & 0xFF00u) << 8) | ((a >> 8) & 0xFF00u) | (a >> 24);
    uint32_t bb = ((b & 0xFFu) << 24) | ((b & 0xFF00u) << 8) | ((b >> 8) & 0xFF00u) | (b >> 24);
    return (int32_t)(ba > bb) - (int32_t)(ba < bb);
}

uint32_t boe1_tag_inflate_cap(uint32_t tag) {
    int32_t idx = b_tag_idx(tag);
    return (idx >= 0) ? b_cap(k_tag_meta[idx]) : 0u;
}

bool boe1_tag_is_known(uint32_t tag) {
    return b_tag_idx(tag) >= 0;
}

static __attribute__((noinline)) bool b_crc64(const uint8_t p[64], uint32_t off) {
    static const uint8_t z4[4] = { 0u, 0u, 0u, 0u };
    return oe_crc32c(oe_crc32c(oe_crc32c(0u, p, off), z4, 4u),
                     p + off + 4u, 60u - off) == b_r32(p + off);
}

static __attribute__((noinline)) int32_t b_meta_ok(const uint8_t *m, uint32_t len) {
    if (len > OE_BOE1_MAX_META_BYTES || (len != 0u && m == NULL)) return OE_BIOS_E_META;
    for (uint32_t o = 0u; o < len; ) {
        if (len - o < 3u || m[o] == 0u) return OE_BIOS_E_META;
        uint32_t vl = b_r16(m + o + 1u);
        o += 3u;
        if (vl > len - o) return OE_BIOS_E_META;
        o += vl;
    }
    return OE_BIOS_OK;
}

static __attribute__((noinline)) void b_hash_root(const uint8_t *buf,
                                                  const boe1_sec_ent_t *s,
                                                  uint16_t sc, uint64_t ne,
                                                  uint8_t out_r[32]) {
    uint8_t c8[8]; b_w64(c8, ne);
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    oe_blake3_update(&h, (const uint8_t *)"BOE1:ROOT", 10u);
    oe_blake3_update(&h, buf, 12u);
    oe_blake3_update(&h, c8, 8u);
    for (uint16_t i = 0u; i < sc; i++) {
        if (s[i].tag != OE_TAG_ESIG) oe_blake3_update(&h, (const uint8_t *)&s[i], 64u);
    }
    oe_blake3_finalize(&h, out_r, 32u);
}

static __attribute__((noinline)) void b_hash_exec(const uint8_t *buf,
                                                  const boe1_sec_ent_t *s,
                                                  uint16_t sc, uint8_t out_e[32]) {
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    oe_blake3_update(&h, (const uint8_t *)"BOE1:EXEC", 10u);
    for (uint16_t i = 0u; i < sc; i++) {
        int32_t ti = b_tag_idx(s[i].tag);
        if ((s[i].sec_flags & OE_BOE1_SF_EXCL_EXEC_HASH) != 0u ||
            (ti >= 0 && (k_tag_meta[ti] & 0x80u) != 0u)) continue;
        uint8_t m12[12];
        b_w32(m12, s[i].tag); b_w64(m12 + 4u, s[i].raw_len);
        oe_blake3_update(&h, m12, 12u);
        const uint8_t *dp = (s[i].tag == OE_TAG_BRM1 &&
                             (s[i].sec_flags & OE_BOE1_SF_EXCL_INNER_CERT) != 0u &&
                             s[i].sec_codec == 0u && s[i].stored_len >= 256u)
                            ? (buf + (uint32_t)s[i].data_off + 0x40u) : s[i].digest;
        oe_blake3_update(&h, dp, 32u);
    }
    oe_blake3_finalize(&h, out_e, 32u);
}

int32_t boe1_meta_get(const uint8_t *meta, uint32_t meta_len, uint8_t key_id,
                      const uint8_t **out_val, uint16_t *out_len) {
    if (out_val == NULL || out_len == NULL || key_id == 0u) return OE_BIOS_E_ARG;
    int32_t rc = b_meta_ok(meta, meta_len);
    if (rc != OE_BIOS_OK) return rc;
    for (uint32_t o = 0u; o < meta_len; ) {
        uint8_t k = meta[o]; uint16_t vl = b_r16(meta + o + 1u); o += 3u;
        if (k == key_id) { *out_val = meta + o; *out_len = vl; return OE_BIOS_OK; }
        o += vl;
    }
    return OE_BIOS_E_META;
}

int32_t boe1_meta_append(uint8_t *buf, uint32_t cap, uint32_t *io_len,
                         uint8_t key_id, const uint8_t *val, uint16_t val_len) {
    if (buf == NULL || io_len == NULL || key_id == 0u || (val_len != 0u && val == NULL)) {
        return OE_BIOS_E_ARG;
    }
    uint32_t cur = *io_len, need = 3u + val_len;
    if (cur > cap || need > cap - cur || cur + need > OE_BOE1_MAX_META_BYTES) {
        return OE_BIOS_E_OUT_SMALL;
    }
    buf[cur] = key_id; b_w16(buf + cur + 1u, val_len);
    if (val_len != 0u) b_cpy(buf + cur + 3u, val, val_len);
    *io_len = cur + need;
    return OE_BIOS_OK;
}

int32_t boe1_write(uint8_t *out, uint32_t out_cap,
                   const boe1_sec_in_t *secs, uint16_t sec_count,
                   uint16_t flags, uint64_t created_tick,
                   const uint8_t sign_seed32[32], uint32_t *out_len) {
    if (out == NULL || out_len == NULL || secs == NULL) return OE_BIOS_E_ARG;
    if (sec_count == 0u || sec_count > OE_BOE1_MAX_SECS) return OE_BIOS_E_BOUNDS;
    bool do_sign = (sign_seed32 != NULL);
    uint16_t total_secs = do_sign ? (uint16_t)(sec_count + 1u) : sec_count;
    if (total_secs > OE_BOE1_MAX_SECS) return OE_BIOS_E_BOUNDS;

    boe1_sec_in_t sorted[OE_BOE1_MAX_SECS];
    for (uint16_t i = 0u; i < sec_count; i++) {
        uint32_t cap = boe1_tag_inflate_cap(secs[i].tag);
        if (cap == 0u || (do_sign && secs[i].tag == OE_TAG_ESIG) ||
            secs[i].sec_codec > 1u || (secs[i].len != 0u && secs[i].data == NULL)) {
            return OE_BIOS_E_ARG;
        }
        uint32_t rl = (secs[i].raw_len != 0u) ? secs[i].raw_len : secs[i].len;
        if (rl > cap) return OE_BIOS_E_BOMB;
        if (secs[i].tag == OE_TAG_META && secs[i].sec_codec == 0u &&
            b_meta_ok(secs[i].data, secs[i].len) != 0) return OE_BIOS_E_META;
        b_cpy(&sorted[i], &secs[i], sizeof(secs[i]));
        sorted[i].raw_len = rl;
        if (sorted[i].tag == OE_TAG_BRM1 || sorted[i].tag == OE_TAG_EXHD ||
            sorted[i].align_log2 == 0u) sorted[i].align_log2 = 6u;
        else if (sorted[i].align_log2 != 6u && sorted[i].align_log2 != 12u) return OE_BIOS_E_ALIGN;
    }
    if (do_sign) {
        b_set(&sorted[sec_count], 0u, sizeof(boe1_sec_in_t));
        sorted[sec_count].tag = OE_TAG_ESIG; sorted[sec_count].len = OE_BOE1_ESIG_BYTES;
        sorted[sec_count].raw_len = OE_BOE1_ESIG_BYTES;
        sorted[sec_count].sec_flags = OE_BOE1_SF_EXCL_EXEC_HASH;
        sorted[sec_count].align_log2 = 6u;
    }
    for (uint16_t i = 1u; i < total_secs; i++) {
        boe1_sec_in_t k; b_cpy(&k, &sorted[i], sizeof(k));
        uint16_t j = i;
        while (j > 0u && boe1_tag_cmp(sorted[j - 1u].tag, k.tag) > 0) {
            b_cpy(&sorted[j], &sorted[j - 1u], sizeof(k)); j--;
        }
        b_cpy(&sorted[j], &k, sizeof(k));
    }
    for (uint16_t i = 1u; i < total_secs; i++) {
        if (sorted[i - 1u].tag == sorted[i].tag) return OE_BIOS_E_TAG_ORDER;
    }

    uint32_t cursor = 64u + (uint32_t)total_secs * 64u;
    boe1_sec_ent_t ents[OE_BOE1_MAX_SECS];
    int32_t esig_idx = -1;
    for (uint16_t i = 0u; i < total_secs; i++) {
        uint32_t mask = (1u << (uint32_t)sorted[i].align_log2) - 1u;
        if (cursor > UINT32_MAX - mask) return OE_BIOS_E_BOUNDS;
        uint32_t next = (cursor + mask) & ~mask;
        if (sorted[i].len > UINT32_MAX - next || next + sorted[i].len > out_cap) {
            return (sorted[i].len > UINT32_MAX - next) ? OE_BIOS_E_BOUNDS : OE_BIOS_E_OUT_SMALL;
        }
        if (next > cursor) b_set(out + cursor, 0u, next - cursor);
        cursor = next;
        b_set(&ents[i], 0u, 64u);
        ents[i].tag = sorted[i].tag; ents[i].sec_flags = sorted[i].sec_flags;
        ents[i].sec_codec = sorted[i].sec_codec; ents[i].align_log2 = sorted[i].align_log2;
        ents[i].data_off = cursor; ents[i].stored_len = sorted[i].len;
        ents[i].raw_len = sorted[i].raw_len;
        if (sorted[i].tag == OE_TAG_ESIG && do_sign) esig_idx = (int32_t)i;
        else if (sorted[i].len != 0u) {
            if (sorted[i].tag == OE_TAG_BRM1) ents[i].sec_flags |= OE_BOE1_SF_EXCL_INNER_CERT;
            b_cpy(out + cursor, sorted[i].data, sorted[i].len);
            oe_blake3_hash(sorted[i].data, sorted[i].len, ents[i].digest);
        } else oe_blake3_hash(NULL, 0u, ents[i].digest);
        cursor += sorted[i].len;
    }

    if (cursor > UINT32_MAX - 63u) return OE_BIOS_E_BOUNDS;
    uint32_t ftr_off = (cursor + 63u) & ~63u;
    if (ftr_off > UINT32_MAX - 64u) return OE_BIOS_E_BOUNDS;
    uint32_t total_len = ftr_off + 64u;
    if (total_len > OE_BOE1_MAX_TOTAL_BYTES) return OE_BIOS_E_BOMB;
    if (total_len > out_cap) return OE_BIOS_E_OUT_SMALL;
    if (ftr_off > cursor) b_set(out + cursor, 0u, ftr_off - cursor);

    uint16_t hflags = (uint16_t)(((flags | OE_BOE1_F_HAS_BFTR) & ~OE_BOE1_F_STREAMING) |
                                 (do_sign ? OE_BOE1_F_HAS_SIG : 0u));
    b_set(out, 0u, 64u);
    b_w32(out, OE_MAGIC_BOE1); b_w16(out + 4u, OE_BOE1_VERSION);
    b_w16(out + 6u, hflags); out[8] = OE_HASH_BLAKE3_256;
    b_w16(out + 10u, total_secs); b_w64(out + 16u, total_len);
    b_w64(out + 24u, created_tick);

    uint8_t h_root[32];
    uint64_t ne = 0u;
    for (uint16_t i = 0u; i < total_secs; i++) ne += (ents[i].tag != OE_TAG_ESIG);
    b_hash_root(out, ents, total_secs, ne, h_root);
    b_cpy(out + 32u, h_root, 32u);
    b_w32(out + 12u, oe_crc32c(0u, out, 64u));

    if (do_sign && esig_idx >= 0) {
        uint8_t pk[32], sk64[64], sig[64];
        oe_ed25519_keygen(sign_seed32, pk, sk64);
        oe_ed25519_sign(sk64, h_root, 32u, sig);
        oe_crypto_wipe(sk64, 64u);
        uint8_t *ep = out + ents[esig_idx].data_off;
        b_cpy(ep, pk, 32u); b_cpy(ep + 32u, sig, 64u);
        oe_blake3_hash(ep, OE_BOE1_ESIG_BYTES, ents[esig_idx].digest);
    }
    b_cpy(out + 64u, ents, (size_t)total_secs * 64u);
    uint8_t *fp = out + ftr_off;
    b_set(fp, 0u, 64u);
    b_w32(fp, OE_MAGIC_BFTR); b_w16(fp + 4u, total_secs); b_w16(fp + 6u, hflags);
    b_w64(fp + 16u, 64u); b_w64(fp + 24u, total_len); b_cpy(fp + 32u, h_root, 32u);
    b_w32(fp + 8u, oe_crc32c(0u, fp, 64u));
    *out_len = total_len;
    return OE_BIOS_OK;
}

/* Shared compact walk used by boe1_parse and boe1_verify */
static int32_t b_walk(const uint8_t *buf, uint32_t len, boe1_parsed_t *out, bool ver) {
    if (buf == NULL || out == NULL || len < 64u) return OE_BIOS_E_BOUNDS;
    if (len > OE_BOE1_MAX_TOTAL_BYTES) return OE_BIOS_E_BOMB;
    b_set(out, 0u, sizeof(*out));
    b_cpy(&out->hdr, buf, 64u);

    uint16_t sc = b_r16(buf + 10u), fl = b_r16(buf + 6u);
    if (b_r32(buf) != OE_MAGIC_BOE1) return OE_BIOS_E_MAGIC;
    if (buf[8] != OE_HASH_BLAKE3_256) return OE_BIOS_E_HASH_ALG;
    if (b_r16(buf + 4u) != OE_BOE1_VERSION || buf[9] > 1u) return OE_BIOS_E_VERSION;
    if (!b_crc64(buf, 12u)) return OE_BIOS_E_CRC;
    uint32_t htl_lo = b_r32(buf + 16u), htl_hi = b_r32(buf + 20u);
    if (sc == 0u || sc > OE_BOE1_MAX_SECS || htl_hi != 0u ||
        (htl_lo != len && !(htl_lo == 0u && (fl & OE_BOE1_F_STREAMING) != 0u))) {
        return OE_BIOS_E_BOUNDS;
    }

    uint32_t toc_end = 64u + (uint32_t)sc * 64u, ftr_start = len;
    if (toc_end > len) return OE_BIOS_E_BOUNDS;
    if ((fl & OE_BOE1_F_HAS_BFTR) != 0u) {
        if (len < 128u) return OE_BIOS_E_BOUNDS;
        ftr_start = len - 64u;
        const uint8_t *fp = buf + ftr_start;
        b_cpy(&out->ftr, fp, 64u);
        if (b_r32(fp) != OE_MAGIC_BFTR) return OE_BIOS_E_MAGIC;
        if (!b_crc64(fp, 8u)) return OE_BIOS_E_CRC;
        if (b_r32(fp + 12u) != 0u || b_r16(fp + 4u) != sc ||
            b_r32(fp + 16u) != 64u || b_r32(fp + 20u) != 0u ||
            b_r32(fp + 24u) != len || b_r32(fp + 28u) != 0u) return OE_BIOS_E_BOUNDS;
        out->has_ftr = 1u;
    }

    out->sec_count = sc;
    uint32_t total_raw = 0u;
    int32_t prev_ti = -1;
    uint8_t dig[32];
    for (uint16_t i = 0u; i < sc; i++) {
        const uint8_t *sp = buf + 64u + (uint32_t)i * 64u;
        b_cpy(&out->secs[i], sp, 64u);
        int32_t ti = b_tag_idx(b_r32(sp));
        if (ti < 0) return OE_BIOS_E_MAGIC;
        if (ti <= prev_ti) return OE_BIOS_E_TAG_ORDER;
        prev_ti = ti;
        uint32_t off = b_r32(sp + 8u), sl = b_r32(sp + 16u), rl = b_r32(sp + 24u);
        uint8_t codec = sp[6], al2 = sp[7];
        if ((b_r32(sp + 12u) | b_r32(sp + 20u) | b_r32(sp + 28u)) != 0u ||
            codec > 1u || (al2 != 6u && al2 != 12u) ||
            (off & ((1u << al2) - 1u)) != 0u ||
            off < toc_end || off > ftr_start || sl > ftr_start - off) return OE_BIOS_E_BOUNDS;
        if (rl > b_cap(k_tag_meta[ti]) || rl > OE_BOE1_MAX_TOTAL_BYTES - total_raw) {
            return OE_BIOS_E_BOMB;
        }
        if (codec == 0u) {
            if (sl != rl) return OE_BIOS_E_BOUNDS;
        } else if (rl > 4096u && rl > ((sl != 0u) ? sl : 1u) * 128u) {
            return OE_BIOS_E_BOMB;
        }
        total_raw += rl;
        for (uint16_t j = 0u; sl != 0u && j < i; j++) {
            const uint8_t *jp = buf + 64u + (uint32_t)j * 64u;
            uint32_t b0 = b_r32(jp + 8u), bl = b_r32(jp + 16u);
            if (bl != 0u && off < b0 + bl && b0 < off + sl) return OE_BIOS_E_BOUNDS;
        }
        const uint8_t *dp = buf + off;
        if (ti == 10) {
            if (sl != 128u || codec != 0u) return OE_BIOS_E_EXHD;
            b_cpy(&out->exhd, dp, 128u);
            if (b_r32(dp) != OE_MAGIC_EXHD || dp[4] > OE_BOOT_REPLAY || b_r16(dp + 0x32u) != 0u) {
                return OE_BIOS_E_EXHD;
            }
            out->has_exhd = 1u;
        } else if (ti == 9) {
            if (sl != OE_BOE1_ESIG_BYTES || codec != 0u) return OE_BIOS_E_ESIG;
            b_cpy(out->esig_pk, dp, OE_BOE1_ESIG_BYTES);
            out->has_esig = 1u;
        } else if (ti == 11 && codec == 0u && b_meta_ok(dp, sl) != 0) {
            return OE_BIOS_E_META;
        }
        if (ver && codec == 0u) {
            oe_blake3_hash(dp, sl, dig);
            if (!oe_crypto_ct_eq(dig, sp + 32u, 32u)) return OE_BIOS_E_DIGEST;
        }
    }

    b_hash_root(buf, out->secs, sc, (uint64_t)sc - (uint64_t)out->has_esig, out->h_root);
    if (!ver) b_hash_exec(buf, out->secs, sc, out->h_exec);
    if (ver) {
        if (!oe_crypto_ct_eq(buf + 32u, out->h_root, 32u) ||
            (out->has_ftr != 0u && !oe_crypto_ct_eq(buf + ftr_start + 32u, out->h_root, 32u))) {
            return OE_BIOS_E_DIGEST;
        }
        if (((fl & OE_BOE1_F_HAS_SIG) != 0u && out->has_esig == 0u) ||
            (out->has_esig != 0u && !oe_ed25519_verify(out->esig_pk, out->h_root, 32u, out->esig_sig))) {
            return OE_BIOS_E_ESIG;
        }
    }
    return OE_BIOS_OK;
}

int32_t boe1_parse(const uint8_t *buf, uint32_t len, boe1_parsed_t *out) {
    return b_walk(buf, len, out, false);
}

int32_t boe1_verify(const uint8_t *buf, uint32_t len, boe1_parsed_t *out_opt) {
    boe1_parsed_t local;
    return b_walk(buf, len, (out_opt != NULL) ? out_opt : &local, true);
}

int32_t boe1_find_section(const boe1_parsed_t *p, uint32_t tag,
                          const uint8_t *buf,
                          const uint8_t **out_ptr, uint32_t *out_len) {
    if (p == NULL || buf == NULL || out_ptr == NULL || out_len == NULL) return OE_BIOS_E_ARG;
    for (uint16_t i = 0u; i < p->sec_count; i++) {
        if (p->secs[i].tag == tag) {
            *out_ptr = buf + (uint32_t)p->secs[i].data_off;
            *out_len = (uint32_t)p->secs[i].stored_len;
            return OE_BIOS_OK;
        }
    }
    return OE_BIOS_E_BOUNDS;
}
