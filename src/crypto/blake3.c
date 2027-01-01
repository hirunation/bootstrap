/*
 * bootstrap v0.1 — Freestanding BLAKE3-256 + CGA-v6 + Constant-Time Helpers
 * Implements official BLAKE3 v1.0: hash, keyed MAC, derive_key & multi-block XOF.
 * Zero libc · zero malloc · zero float · zero __int128 · zero raw pointers
 */
#include "oe_crypto.h"

#define B3_CHUNK_START         (1u << 0)
#define B3_CHUNK_END           (1u << 1)
#define B3_PARENT              (1u << 2)
#define B3_ROOT                (1u << 3)
#define B3_KEYED_HASH          (1u << 4)
#define B3_DERIVE_KEY_CONTEXT  (1u << 5)
#define B3_DERIVE_KEY_MATERIAL (1u << 6)

static const uint32_t B3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t B3_MSG_PERM[16] = {
    2u, 6u, 3u, 10u, 7u, 0u, 4u, 13u,
    1u, 11u, 12u, 5u, 9u, 14u, 15u, 8u
};

static uint32_t b3_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t b3_load32_le(const uint8_t p[4]) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8u)
         | ((uint32_t)p[2] << 16u)
         | ((uint32_t)p[3] << 24u);
}

static void b3_store32_le(uint8_t p[4], uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void b3_words_from_le(uint32_t out[8], const uint8_t in[32]) {
    for (size_t i = 0u; i < 8u; i++) {
        out[i] = b3_load32_le(in + (i * 4u));
    }
}

static void b3_words_to_le(uint8_t out[32], const uint32_t in[8]) {
    for (size_t i = 0u; i < 8u; i++) {
        b3_store32_le(out + (i * 4u), in[i]);
    }
}

static void b3_g(uint32_t s[16], size_t a, size_t b, size_t c, size_t d,
                 uint32_t mx, uint32_t my) {
    s[a] = s[a] + s[b] + mx;
    s[d] = b3_rotr32(s[d] ^ s[a], 16u);
    s[c] = s[c] + s[d];
    s[b] = b3_rotr32(s[b] ^ s[c], 12u);
    s[a] = s[a] + s[b] + my;
    s[d] = b3_rotr32(s[d] ^ s[a], 8u);
    s[c] = s[c] + s[d];
    s[b] = b3_rotr32(s[b] ^ s[c], 7u);
}

static void b3_compress(const uint32_t cv[8],
                        const uint8_t block[OE_BLAKE3_BLOCK_LEN],
                        uint8_t block_len, uint64_t counter,
                        uint8_t flags, uint32_t out[16]) {
    uint32_t m[16];
    uint32_t s[16];
    uint32_t perm[16];

    for (size_t i = 0u; i < 16u; i++) {
        m[i] = b3_load32_le(block + (i * 4u));
    }
    for (size_t i = 0u; i < 8u; i++) {
        s[i] = cv[i];
    }
    s[8]  = B3_IV[0];
    s[9]  = B3_IV[1];
    s[10] = B3_IV[2];
    s[11] = B3_IV[3];
    s[12] = (uint32_t)(counter & 0xFFFFFFFFULL);
    s[13] = (uint32_t)(counter >> 32u);
    s[14] = (uint32_t)block_len;
    s[15] = (uint32_t)flags;

    for (size_t r = 0u; r < 7u; r++) {
        b3_g(s, 0u, 4u, 8u,  12u, m[0],  m[1]);
        b3_g(s, 1u, 5u, 9u,  13u, m[2],  m[3]);
        b3_g(s, 2u, 6u, 10u, 14u, m[4],  m[5]);
        b3_g(s, 3u, 7u, 11u, 15u, m[6],  m[7]);
        b3_g(s, 0u, 5u, 10u, 15u, m[8],  m[9]);
        b3_g(s, 1u, 6u, 11u, 12u, m[10], m[11]);
        b3_g(s, 2u, 7u, 8u,  13u, m[12], m[13]);
        b3_g(s, 3u, 4u, 9u,  14u, m[14], m[15]);
        if (r < 6u) {
            for (size_t i = 0u; i < 16u; i++) {
                perm[i] = m[B3_MSG_PERM[i]];
            }
            for (size_t i = 0u; i < 16u; i++) {
                m[i] = perm[i];
            }
        }
    }

    for (size_t i = 0u; i < 8u; i++) {
        out[i]      = s[i] ^ s[i + 8u];
        out[i + 8u] = s[i + 8u] ^ cv[i];
    }
}

static void b3_parent_cv(const uint8_t left_cv[32], const uint8_t right_cv[32],
                         const uint32_t key_words[8], uint8_t flags,
                         uint8_t out_cv[32]) {
    uint8_t block[OE_BLAKE3_BLOCK_LEN];
    uint32_t words[16];
    for (size_t i = 0u; i < 32u; i++) {
        block[i]       = left_cv[i];
        block[i + 32u] = right_cv[i];
    }
    b3_compress(key_words, block, (uint8_t)OE_BLAKE3_BLOCK_LEN, 0u,
                (uint8_t)(flags | B3_PARENT), words);
    b3_words_to_le(out_cv, words);
}

static void b3_output_root(const uint32_t cv[8],
                           const uint8_t block[OE_BLAKE3_BLOCK_LEN],
                           uint8_t block_len, uint64_t counter, uint8_t flags,
                           uint8_t *out, size_t out_len) {
    uint64_t out_blk = 0u;
    size_t written = 0u;
    while (written < out_len) {
        uint32_t words[16];
        uint8_t bytes[64];
        size_t take = out_len - written;
        if (take > 64u) {
            take = 64u;
        }
        b3_compress(cv, block, block_len, out_blk,
                    (uint8_t)(flags | B3_ROOT), words);
        for (size_t i = 0u; i < 16u; i++) {
            b3_store32_le(bytes + (i * 4u), words[i]);
        }
        for (size_t i = 0u; i < take; i++) {
            out[written + i] = bytes[i];
        }
        written += take;
        out_blk++;
    }
    (void)counter;
}

static void b3_init_internal(oe_blake3_hasher_t *h,
                             const uint32_t key_words[8], uint8_t flags) {
    h->chunk_counter = 0u;
    for (size_t i = 0u; i < 8u; i++) {
        h->key_words[i] = key_words[i];
        h->cv[i]        = key_words[i];
    }
    for (size_t i = 0u; i < OE_BLAKE3_BLOCK_LEN; i++) {
        h->buf[i] = 0u;
    }
    h->buf_len           = 0u;
    h->blocks_compressed = 0u;
    h->flags             = flags;
    h->cv_stack_len      = 0u;
    h->reserved[0]       = 0u;
    h->reserved[1]       = 0u;
    h->reserved[2]       = 0u;
    h->reserved[3]       = 0u;
}

static void b3_push_cv(oe_blake3_hasher_t *h, const uint8_t new_cv[32],
                       uint64_t total_chunks) {
    uint8_t cur[32];
    for (size_t i = 0u; i < 32u; i++) {
        cur[i] = new_cv[i];
    }
    while ((total_chunks & 1ULL) == 0ULL && h->cv_stack_len > 0u) {
        h->cv_stack_len--;
        const uint8_t *left = h->cv_stack + ((size_t)h->cv_stack_len * 32u);
        b3_parent_cv(left, cur, h->key_words, h->flags, cur);
        total_chunks >>= 1u;
    }
    if (h->cv_stack_len < OE_BLAKE3_MAX_DEPTH) {
        uint8_t *dst = h->cv_stack + ((size_t)h->cv_stack_len * 32u);
        for (size_t i = 0u; i < 32u; i++) {
            dst[i] = cur[i];
        }
        h->cv_stack_len++;
    }
}

void oe_blake3_init(oe_blake3_hasher_t *h) {
    b3_init_internal(h, B3_IV, 0u);
}

void oe_blake3_init_keyed(oe_blake3_hasher_t *h, const uint8_t key[32]) {
    uint32_t kw[8];
    b3_words_from_le(kw, key);
    b3_init_internal(h, kw, (uint8_t)B3_KEYED_HASH);
    oe_crypto_wipe(kw, sizeof(kw));
}

void oe_blake3_init_derive_key(oe_blake3_hasher_t *h,
                               const char *ctx, size_t ctx_len) {
    oe_blake3_hasher_t ch;
    uint8_t ctx_key[32];
    uint32_t kw[8];
    b3_init_internal(&ch, B3_IV, (uint8_t)B3_DERIVE_KEY_CONTEXT);
    if (ctx != NULL && ctx_len > 0u) {
        oe_blake3_update(&ch, (const uint8_t *)ctx, ctx_len);
    }
    oe_blake3_finalize(&ch, ctx_key, OE_BLAKE3_OUT_LEN);
    b3_words_from_le(kw, ctx_key);
    b3_init_internal(h, kw, (uint8_t)B3_DERIVE_KEY_MATERIAL);
    oe_crypto_wipe(ctx_key, sizeof(ctx_key));
    oe_crypto_wipe(kw, sizeof(kw));
}

void oe_blake3_update(oe_blake3_hasher_t *h, const uint8_t *in, size_t len) {
    while (len > 0u) {
        uint32_t chunk_pos = ((uint32_t)h->blocks_compressed * OE_BLAKE3_BLOCK_LEN)
                           + (uint32_t)h->buf_len;
        if (chunk_pos == OE_BLAKE3_CHUNK_LEN) {
            uint32_t words[16];
            uint8_t chunk_cv[32];
            uint8_t end_flags = (uint8_t)(h->flags | B3_CHUNK_END);
            b3_compress(h->cv, h->buf, (uint8_t)OE_BLAKE3_BLOCK_LEN,
                        h->chunk_counter, end_flags, words);
            b3_words_to_le(chunk_cv, words);
            uint64_t next_chunk = h->chunk_counter + 1ULL;
            b3_push_cv(h, chunk_cv, next_chunk);
            h->chunk_counter = next_chunk;
            for (size_t i = 0u; i < 8u; i++) {
                h->cv[i] = h->key_words[i];
            }
            for (size_t i = 0u; i < OE_BLAKE3_BLOCK_LEN; i++) {
                h->buf[i] = 0u;
            }
            h->buf_len = 0u;
            h->blocks_compressed = 0u;
        } else if (h->buf_len == OE_BLAKE3_BLOCK_LEN) {
            uint32_t words[16];
            uint8_t blk_flags = h->flags;
            if (h->blocks_compressed == 0u) {
                blk_flags = (uint8_t)(blk_flags | B3_CHUNK_START);
            }
            b3_compress(h->cv, h->buf, (uint8_t)OE_BLAKE3_BLOCK_LEN,
                        h->chunk_counter, blk_flags, words);
            for (size_t i = 0u; i < 8u; i++) {
                h->cv[i] = words[i];
            }
            h->blocks_compressed++;
            h->buf_len = 0u;
        }

        size_t take = (size_t)OE_BLAKE3_BLOCK_LEN - (size_t)h->buf_len;
        if (take > len) {
            take = len;
        }
        for (size_t i = 0u; i < take; i++) {
            h->buf[(size_t)h->buf_len + i] = in[i];
        }
        h->buf_len = (uint8_t)((size_t)h->buf_len + take);
        in += take;
        len -= take;
    }
}

void oe_blake3_finalize(const oe_blake3_hasher_t *h,
                        uint8_t *out, size_t out_len) {
    uint8_t block[OE_BLAKE3_BLOCK_LEN];
    for (size_t i = 0u; i < (size_t)h->buf_len; i++) {
        block[i] = h->buf[i];
    }
    for (size_t i = (size_t)h->buf_len; i < OE_BLAKE3_BLOCK_LEN; i++) {
        block[i] = 0u;
    }

    uint8_t chunk_flags = (uint8_t)(h->flags | B3_CHUNK_END);
    if (h->blocks_compressed == 0u) {
        chunk_flags = (uint8_t)(chunk_flags | B3_CHUNK_START);
    }

    if (h->cv_stack_len == 0u) {
        b3_output_root(h->cv, block, h->buf_len, h->chunk_counter,
                       chunk_flags, out, out_len);
        return;
    }

    uint32_t words[16];
    uint8_t cur_cv[32];
    b3_compress(h->cv, block, h->buf_len, h->chunk_counter, chunk_flags, words);
    b3_words_to_le(cur_cv, words);

    uint8_t depth = h->cv_stack_len;
    while (depth > 1u) {
        depth--;
        const uint8_t *left = h->cv_stack + ((size_t)depth * 32u);
        b3_parent_cv(left, cur_cv, h->key_words, h->flags, cur_cv);
    }

    const uint8_t *left_root = h->cv_stack;
    uint8_t parent_blk[OE_BLAKE3_BLOCK_LEN];
    for (size_t i = 0u; i < 32u; i++) {
        parent_blk[i]       = left_root[i];
        parent_blk[i + 32u] = cur_cv[i];
    }
    b3_output_root(h->key_words, parent_blk, (uint8_t)OE_BLAKE3_BLOCK_LEN, 0u,
                   (uint8_t)(h->flags | B3_PARENT), out, out_len);
}

void oe_blake3_hash(const uint8_t *in, size_t len, uint8_t out[32]) {
    oe_blake3_hasher_t h;
    oe_blake3_init(&h);
    if (in != NULL && len > 0u) {
        oe_blake3_update(&h, in, len);
    }
    oe_blake3_finalize(&h, out, OE_BLAKE3_OUT_LEN);
}

void oe_blake3_keyed_hash(const uint8_t key[32],
                          const uint8_t *in, size_t len, uint8_t out[32]) {
    oe_blake3_hasher_t h;
    oe_blake3_init_keyed(&h, key);
    if (in != NULL && len > 0u) {
        oe_blake3_update(&h, in, len);
    }
    oe_blake3_finalize(&h, out, OE_BLAKE3_OUT_LEN);
    oe_crypto_wipe(&h, sizeof(h));
}

void oe_blake3_derive_key(const char *ctx, size_t ctx_len,
                          const uint8_t *ikm, size_t ikm_len,
                          uint8_t *out, size_t out_len) {
    oe_blake3_hasher_t h;
    oe_blake3_init_derive_key(&h, ctx, ctx_len);
    if (ikm != NULL && ikm_len > 0u) {
        oe_blake3_update(&h, ikm, ikm_len);
    }
    oe_blake3_finalize(&h, out, out_len);
    oe_crypto_wipe(&h, sizeof(h));
}

void oe_derive_cga_v6(const uint8_t pk[32], uint16_t enclave16,
                      uint8_t out_ip6[16]) {
    uint8_t msg[40];
    uint8_t iid[8];
    /* Exact 128-bit local ULA prefix: fd00:b007:0000:<enclave16>::/64 */
    out_ip6[0] = 0xFDu;
    out_ip6[1] = 0x00u;
    out_ip6[2] = 0xB0u;
    out_ip6[3] = 0x07u;
    out_ip6[4] = 0x00u;
    out_ip6[5] = 0x00u;
    out_ip6[6] = (uint8_t)(enclave16 >> 8u);
    out_ip6[7] = (uint8_t)(enclave16 & 0xFFu);

    for (size_t i = 0u; i < 8u; i++) {
        msg[i] = out_ip6[i];
    }
    for (size_t i = 0u; i < 32u; i++) {
        msg[8u + i] = pk[i];
    }
    oe_blake3_derive_key(OE_CGA_IID_CTX, sizeof(OE_CGA_IID_CTX) - 1u,
                         msg, sizeof(msg), iid, sizeof(iid));
    for (size_t i = 0u; i < 8u; i++) {
        out_ip6[8u + i] = iid[i];
    }
}

bool oe_crypto_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

void oe_crypto_wipe(void *buf, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0u; i < len; i++) {
        p[i] = 0u;
    }
}
