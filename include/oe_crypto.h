/*
 * bootstrap v0.1 — Freestanding ISO C17 Cryptographic Primitives
 * BLAKE3-256 (hash, keyed MAC, derive_key/XOF) · CRC32C (Castagnoli)
 * RFC 8032 Ed25519 (private SHA-512, shared fe25519) · RFC 7748 X25519
 * RFC 8439 ChaCha20-Poly1305 & XChaCha20-Poly1305 · CGA-v6 ULA derivation
 * Zero libc · zero malloc · zero float · zero __int128 · zero raw pointers
 */
#ifndef BOOTSTRAP_OE_CRYPTO_H
#define BOOTSTRAP_OE_CRYPTO_H

#include "oe_abi.h"

/* ── Canonical Lengths & Status Codes ─────────────────────────────────────── */
#define OE_BLAKE3_OUT_LEN       32u
#define OE_BLAKE3_KEY_LEN       32u
#define OE_BLAKE3_BLOCK_LEN     64u
#define OE_BLAKE3_CHUNK_LEN     1024u
#define OE_BLAKE3_MAX_DEPTH     32u   /* Up to 2^32 * 1024 B (4 TiB) streams   */

#define OE_ED25519_SEED_LEN     32u
#define OE_ED25519_PK_LEN       32u
#define OE_ED25519_SK_LEN       64u
#define OE_ED25519_SIG_LEN      64u
#define OE_X25519_KEY_LEN       32u

#define OE_XCHACHA_KEY_LEN      32u
#define OE_XCHACHA_NONCE_LEN    24u
#define OE_CHACHA_NONCE_LEN     12u
#define OE_POLY1305_TAG_LEN     16u
#define OE_CGA_V6_LEN           16u

#define OE_CRYPTO_OK             0
#define OE_CRYPTO_ERR_AUTH      (-1)
#define OE_CRYPTO_ERR_PARAM     (-2)
#define OE_CRYPTO_ERR_SELFTEST  (-3)

#define OE_CGA_IID_CTX          "bootstrap/v1/cga-iid64"

/* ── BLAKE3-256 Streaming Hasher State (Zero Padding, 1168 B) ─────────────── */
typedef struct {
    uint64_t chunk_counter;
    uint32_t key_words[8];
    uint32_t cv[8];
    uint8_t  buf[OE_BLAKE3_BLOCK_LEN];
    uint8_t  cv_stack[OE_BLAKE3_MAX_DEPTH * OE_BLAKE3_OUT_LEN];
    uint8_t  buf_len;
    uint8_t  blocks_compressed;
    uint8_t  flags;
    uint8_t  cv_stack_len;
    uint8_t  reserved[4];
} oe_blake3_hasher_t;
_Static_assert(sizeof(oe_blake3_hasher_t) == 1168u, "oe_blake3_hasher_t == 1168B");

/* ── BLAKE3-256 (Sole Canonical Runtime Hash: OE_HASH_BLAKE3_256 = 2) ─────── */
void oe_blake3_init(oe_blake3_hasher_t *h);
void oe_blake3_init_keyed(oe_blake3_hasher_t *h, const uint8_t key[32]);
void oe_blake3_init_derive_key(oe_blake3_hasher_t *h,
                               const char *ctx, size_t ctx_len);
void oe_blake3_update(oe_blake3_hasher_t *h, const uint8_t *in, size_t len);
void oe_blake3_finalize(const oe_blake3_hasher_t *h,
                        uint8_t *out, size_t out_len);

void oe_blake3_hash(const uint8_t *in, size_t len, uint8_t out[32]);
void oe_blake3_keyed_hash(const uint8_t key[32],
                          const uint8_t *in, size_t len, uint8_t out[32]);
void oe_blake3_derive_key(const char *ctx, size_t ctx_len,
                          const uint8_t *ikm, size_t ikm_len,
                          uint8_t *out, size_t out_len);

/* ── Castagnoli CRC32C (0x82F63B78u, incremental: pass init=0u to start) ──── */
uint32_t oe_crc32c(uint32_t init, const uint8_t *buf, size_t len);

/* ── RFC 8032 Ed25519 (private SHA-512, strict canonical checks) ──────────── */
void oe_ed25519_keygen(const uint8_t seed[32],
                       uint8_t pk[32], uint8_t sk64[64]);
void oe_ed25519_sign(const uint8_t sk64[64],
                     const uint8_t *msg, size_t len, uint8_t sig[64]);
bool oe_ed25519_verify(const uint8_t pk[32],
                       const uint8_t *msg, size_t len, const uint8_t sig[64]);

/* ── RFC 7748 X25519 (shares fe25519 with Ed25519; rejects all-zero output) ─ */
/* Returns OE_CRYPTO_OK (0) if non-zero, OE_CRYPTO_ERR_AUTH (-1) on low-order */
int oe_x25519_scalarmult(const uint8_t sk[32],
                         const uint8_t peer_pk[32], uint8_t out[32]);

/* ── RFC 8439 ChaCha20-Poly1305 & XChaCha20-Poly1305 (HChaCha20) ──────────── */
void oe_chacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce12[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]);
int  oe_chacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce12[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[16], uint8_t *pt);

void oe_xchacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce24[24],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t pt_len,
                                uint8_t *ct, uint8_t tag[16]);
int  oe_xchacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce24[24],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ct, size_t ct_len,
                                const uint8_t tag[16], uint8_t *pt);

/* ── CGA-v6 ULA Derivation: fd00:b007:0000:<enclave16>:<IID64> ────────────── */
/* IID64 = BLAKE3_derive_key("bootstrap/v1/cga-iid64", prefix64 || pk[32])[0..7] */
void oe_derive_cga_v6(const uint8_t pk[32], uint16_t enclave16,
                      uint8_t out_ip6[16]);

/* ── Constant-Time Helpers & Self-Test ────────────────────────────────────── */
bool oe_crypto_ct_eq(const uint8_t *a, const uint8_t *b, size_t len);
void oe_crypto_wipe(void *buf, size_t len);
int  oe_crypto_selftest(void);

#endif /* BOOTSTRAP_OE_CRYPTO_H */
