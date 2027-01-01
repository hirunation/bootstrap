/*
 * bootstrap v0.1 — Default Provisioning BROM1 + BSC1 + Signed BOE1 Builder
 * Lives in Tier-1 / native / test harnesses — excluded from Stage-0 sigma0.wasm
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero raw ptrs
 */
#include "oe_bios.h"
#include "oe_crypto.h"
#include "oe_vm.h"

static void bd_cpy(uint8_t *d, const uint8_t *s, size_t n) {
    for (size_t i = 0u; i < n; i++) d[i] = s[i];
}

static void bd_set(uint8_t *d, uint8_t v, size_t n) {
    for (size_t i = 0u; i < n; i++) d[i] = v;
}

static uint32_t bd_strlen(const char *s) {
    uint32_t n = 0u;
    while (s[n] != '\0') n++;
    return n;
}

static uint64_t bd_r64(const uint8_t *p) {
    uint64_t lo = (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
                  ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24);
    uint64_t hi = (uint64_t)p[4] | ((uint64_t)p[5] << 8) |
                  ((uint64_t)p[6] << 16) | ((uint64_t)p[7] << 24);
    return lo | (hi << 32);
}

static void bd_w16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void bd_w32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void bd_w64(uint8_t *p, uint64_t v) {
    bd_w32(p, (uint32_t)v);
    bd_w32(p + 4u, (uint32_t)(v >> 32));
}

static bool bd_align_up(uint32_t v, uint32_t align, uint32_t *out) {
    uint32_t m = align - 1u;
    if (v > UINT32_MAX - m) return false;
    *out = (v + m) & ~m;
    return true;
}

static uint32_t bd_nat64_ipv4(uint16_t enclave16, uint8_t host_id) {
    if (enclave16 <= 0x3FFFu) {
        return (100u << 24) | ((64u + ((uint32_t)enclave16 >> 8)) << 16) |
               (((uint32_t)enclave16 & 0xFFu) << 8) |
               ((host_id == 0u) ? 1u : (uint32_t)host_id);
    }
    return (100u << 24) | (127u << 16) | ((uint32_t)enclave16 & 0xFFFFu);
}

static void bd_encode_brom_hdr(uint8_t out[256], const brom1_hdr_t *h) {
    bd_set(out, 0u, 256u);
    bd_w32(out + 0x00u, h->magic);
    bd_w16(out + 0x04u, h->ver);
    out[0x06u] = h->hash_alg_id;
    out[0x07u] = h->entropy_policy;
    bd_w32(out + 0x08u, h->profile_flags);
    bd_w32(out + 0x0Cu, h->tbvm_max_steps);
    bd_w64(out + 0x10u, h->requested_cap_mask);
    bd_w32(out + 0x18u, h->section_count);
    bd_w32(out + 0x1Cu, h->total_len);
    bd_w64(out + 0x20u, h->min_arena_bytes);
    bd_w64(out + 0x28u, h->max_arena_bytes);
    bd_w32(out + 0x30u, h->issuer_key_off);
    bd_w32(out + 0x34u, 0u);
    bd_w64(out + 0x38u, h->boot_epoch_floor);
    bd_cpy(out + 0x40u, h->h_core, 32u);
    bd_cpy(out + 0x60u, h->h_rom,  32u);
    for (uint32_t i = 0u; i < OE_BROM1_SEC_COUNT; i++) {
        bd_w32(out + 0x80u + i * 8u, h->sec_tbl[i].off);
        bd_w32(out + 0x84u + i * 8u, h->sec_tbl[i].len);
    }
    bd_w32(out + 0xC0u, h->min_sigma0_ver);
    bd_w32(out + 0xC4u, h->checker_id);
    bd_w32(out + 0xC8u, h->clu_isa_ver);
    bd_w32(out + 0xCCu, h->ninepx_ver);
    bd_w32(out + 0xD0u, h->init_cap_slot);
    bd_w32(out + 0xD4u, h->virt_clock_hz);
    bd_w64(out + 0xD8u, h->default_fuel_slice);
    bd_cpy(out + 0xE0u, h->reserved_zero, 32u);
    bd_w32(out + 0x34u, oe_crc32c(0u, out, 256u));
}

static void bd_encode_insn(uint8_t out[8], uint8_t op, uint8_t dst,
                           uint8_t s1, uint8_t s2, int32_t imm) {
    out[0] = op;
    out[1] = dst;
    out[2] = s1;
    out[3] = s2;
    bd_w32(out + 4u, (uint32_t)imm);
}

static const char *const k_root_ns[11] = {
    "/bios", "/clu", "/ctl", "/key", "/mem",
    "/net",  "/ns",  "/proc","/proof","/snap","/synth"
};

static int32_t bd_build_bsc1(uint8_t *out, uint32_t out_cap, uint32_t *out_len,
                             const uint8_t h_core[32], uint64_t req_caps,
                             bool airgap, const uint8_t *tbvm_bytes,
                             uint32_t tbvm_len) {
    uint8_t img_root[32];
    oe_blake3_hash(h_core, 32u, img_root);

    uint32_t sec_count  = 5u;
    uint32_t merkle_len = 48u;
    uint32_t cap_len    = 8u + 56u;
    uint32_t ns_len     = 8u + 11u * 56u;
    uint32_t clu_len    = 8u + 40u + tbvm_len;
    uint32_t net_len    = airgap ? 8u : (8u + 2u * 32u + 72u);
    uint32_t dir_off    = 64u;
    uint32_t body_off   = dir_off + sec_count * 16u;
    uint32_t total_len  = body_off + merkle_len + cap_len + ns_len + clu_len + net_len;
    if (total_len > out_cap || total_len > BSC1_MAX_CERT_BYTES) {
        return OE_BIOS_E_OUT_SMALL;
    }
    bd_set(out, 0u, total_len);

    bd_w32(out + 0x00u, OE_MAGIC_BSC1);
    bd_w16(out + 0x04u, BSC1_VERSION);
    out[0x06u] = OE_HASH_BLAKE3_256;
    out[0x07u] = (uint8_t)sec_count;
    bd_w32(out + 0x08u, BSC1_F_DET_STRICT);
    bd_w32(out + 0x0Cu, total_len);
    bd_w64(out + 0x10u, 1u);
    bd_w32(out + 0x18u, OE_BROM1_MAX_STEPS);
    bd_w16(out + 0x1Cu, 1u);
    bd_cpy(out + 0x20u, img_root, 32u);

    uint32_t lens[5] = { merkle_len, cap_len, ns_len, clu_len, net_len };
    uint32_t offs[5];
    uint32_t cur = body_off;
    for (uint32_t i = 0u; i < 5u; i++) {
        offs[i] = cur;
        uint8_t *d = out + dir_off + i * 16u;
        d[0] = (uint8_t)(i + 1u);
        bd_w32(d + 4u, cur);
        bd_w32(d + 8u, lens[i]);
        cur += lens[i];
    }

    /* SEC_MERKLE (kind=1) */
    bd_w32(out + offs[0], 32u);

    /* SEC_CAP (kind=2) */
    uint8_t *sc = out + offs[1];
    bd_w16(sc + 0u, 1u);
    bd_w16(sc + 2u, 1u);
    bd_w16(sc + 4u, OE_S0_GENESIS_ESCROW);
    bd_w16(sc + 6u, BSC1_MAX_SYNTH_DEPTH);
    uint8_t *c0 = sc + 8u;
    uint64_t rights = req_caps | BSC1_R_READ | BSC1_R_WRITE | BSC1_R_EXEC_CLU |
                      BSC1_R_NS_WALK | BSC1_R_NS_STAT | BSC1_R_NS_MOUNT;
    if (!airgap) rights |= (BSC1_R_NET_TX | BSC1_R_NET_RX);
    uint16_t cflags = BSC1_CAP_F_DELEGABLE | (airgap ? 0u : BSC1_CAP_F_UNIQUE_LEASE);
    bd_w64(c0 + 0u,  1u);
    bd_w64(c0 + 8u,  0u);
    bd_w64(c0 + 16u, rights);
    bd_w64(c0 + 24u, 0xFFFFFFFFULL);
    bd_w16(c0 + 38u, cflags);
    bd_w16(c0 + 40u, OE_S0_GENESIS_ESCROW);
    bd_w16(c0 + 46u, 0xFFFFu);
    bd_w64(c0 + 48u, OE_CLU_DOM_BOOT_BIT | OE_CLU_DOM_REFINE_BIT | OE_CLU_DOM_USER_BIT);

    /* SEC_NS (kind=3) */
    uint8_t *sn = out + offs[2];
    bd_w16(sn + 0u, 11u);
    uint64_t proof_lo = bd_r64(h_core) | 1ULL;
    for (uint32_t i = 0u; i < 11u; i++) {
        uint8_t *e = sn + 8u + i * 56u;
        uint32_t plen = bd_strlen(k_root_ns[i]);
        uint8_t nflags = BSC1_NS_F_HAS_PROOF_REF;
        if (i == 2u || i == 3u || i == 8u) nflags |= BSC1_NS_F_LOCKED_SYSTEM;
        bd_w64(e + 0u, 1u);
        e[13] = nflags;
        e[14] = (uint8_t)plen;
        bd_cpy(e + 16u, (const uint8_t *)k_root_ns[i], plen);
        bd_w64(e + 48u, proof_lo);
    }

    /* SEC_CLU (kind=4) */
    uint8_t *sl = out + offs[3];
    bd_w16(sl + 0u, 1u);
    uint8_t *pd = sl + 8u;
    bd_w16(pd + 0u,  1u);
    pd[4] = TBVM1_DOM_BOOT;
    bd_w16(pd + 6u,  TBVM1_CLU_F_DET);
    bd_w32(pd + 8u,  256u);
    bd_w32(pd + 12u, 65536u);
    bd_w16(pd + 16u, (uint16_t)(tbvm_len / 8u));
    bd_w64(pd + 24u, OE_CLU_DOM_BOOT_BIT);
    bd_cpy(pd + 40u, tbvm_bytes, tbvm_len);

    /* SEC_NET (kind=5) */
    uint8_t *nt = out + offs[4];
    if (!airgap) {
        bd_w16(nt + 0u, 2u);
        bd_w16(nt + 2u, 1u);
        uint8_t *n0 = nt + 8u, *n1 = n0 + 32u, *ed = n1 + 32u;
        bd_w16(n0 + 0u, 1u); bd_w16(n0 + 2u, 0u); bd_w32(n0 + 4u, 1500u);
        bd_w64(n0 + 8u, 10000000u); bd_w64(n0 + 16u, 1000000u);
        bd_w16(n1 + 0u, 2u); bd_w16(n1 + 2u, 1u); bd_w32(n1 + 4u, 1500u);
        bd_w64(n1 + 8u, 10000000u); bd_w64(n1 + 16u, 1000000u);
        bd_w64(n1 + 24u, 1000000u);
        bd_w16(ed + 0u, 1u); bd_w16(ed + 2u, 1u); bd_w16(ed + 4u, 2u);
        bd_w16(ed + 6u, BSC1_NET_E_NAT64_V4);
        bd_w64(ed + 8u, 1u); bd_w64(ed + 16u, 65536u); bd_w64(ed + 24u, 1024u);
        bd_w64(ed + 32u, 1000000u); bd_w64(ed + 40u, 2000000u);
        bd_w64(ed + 48u, 65536u); bd_w64(ed + 56u, 10000000u);
        bd_w32(ed + 64u, 64u); bd_w32(ed + 68u, 100000u);
    }

    *out_len = total_len;
    return OE_BIOS_OK;
}

int32_t oe_brom1_build_default(uint8_t *out_boe, uint32_t out_cap,
                               uint32_t *out_len,
                               const uint8_t issuer_seed32[32],
                               uint16_t enclave16,
                               uint32_t profile_flags,
                               const boe1_exhd_t *exhd_opt) {
    if (out_boe == NULL || out_len == NULL) return OE_BIOS_E_ARG;
    bool airgap = (profile_flags & OE_BROM_PF_AIRGAP) != 0u;

    uint8_t tbvm_sec[72];
    for (uint32_t i = 0u; i < 7u; i++) {
        int32_t sub = (i < 3u) ? (int32_t)i : (int32_t)(i + 1u);
        bd_encode_insn(tbvm_sec + i * 8u, TBVM1_OP_BOOT_LATCH, 0u, 0u, 0u, sub);
    }
    bd_encode_insn(tbvm_sec + 56u, TBVM1_OP_IMM,  1u, 0u, 0u, 0);
    bd_encode_insn(tbvm_sec + 64u, TBVM1_OP_HALT, 0u, 0u, 0u, 0);

    uint8_t clu_sec[32];
    bd_set(clu_sec, 0u, sizeof(clu_sec));
    bd_w32(clu_sec + 0u,  OE_MAGIC_CLU1);
    bd_w16(clu_sec + 4u,  1u);
    bd_w16(clu_sec + 6u,  4u);
    bd_w32(clu_sec + 8u,  256u);
    bd_w32(clu_sec + 12u, OE_CAP_CLU_CORE_BYTES);

    static const char *const k_vbus[8] = {
        "tty0", "clu0", "ent0", "clk0", "blk0", "net0", "synth0", "proof0"
    };
    uint8_t vbus_sec[4u + 8u * 32u];
    bd_set(vbus_sec, 0u, sizeof(vbus_sec));
    bd_w32(vbus_sec, 8u);
    for (uint32_t i = 0u; i < 8u; i++) {
        uint8_t *d = vbus_sec + 4u + i * 32u;
        bd_w16(d + 0u, (uint16_t)i);
        d[2] = (uint8_t)(i + 1u);
        d[3] = (i <= 3u || i == 7u) ? OE_VBUS_F_MANDATORY : 0u;
        d[4] = (uint8_t)i;
        d[5] = (uint8_t)i;
        bd_w32(d + 8u,  (OE_S0_VBUS_OFF + i * 256u) >> 3);
        bd_w32(d + 12u, 256u);
        bd_cpy(d + 16u, (const uint8_t *)k_vbus[i], bd_strlen(k_vbus[i]));
    }

    uint8_t nsmf_sec[4u + 11u * 32u];
    bd_set(nsmf_sec, 0u, sizeof(nsmf_sec));
    bd_w32(nsmf_sec, 11u);
    for (uint32_t i = 0u; i < 11u; i++) {
        uint8_t *m = nsmf_sec + 4u + i * 32u;
        uint8_t fl = 0u;
        if (i == 0u) fl |= (OE_NSMF_F_BOOT_ONLY | OE_NSMF_F_READONLY);
        if (i == 2u || i == 3u || i == 8u) fl |= OE_NSMF_F_LOCKED_SYS;
        if (i == 8u) fl |= OE_NSMF_F_READONLY;
        bd_w16(m + 0u, (uint16_t)i);
        m[2] = fl;
        m[3] = 0xFFu;
        bd_w32(m + 4u, i + 1u);
        bd_cpy(m + 8u, (const uint8_t *)k_root_ns[i], bd_strlen(k_root_ns[i]));
    }

    uint8_t netp_sec[64];
    bd_set(netp_sec, 0u, sizeof(netp_sec));
    bd_w16(netp_sec + 0u, enclave16);
    netp_sec[2] = (uint8_t)(airgap ? 1u : 2u);
    netp_sec[9] = (uint8_t)(airgap ? 0u : 1u);
    bd_w32(netp_sec + 12u, airgap ? 0u : bd_nat64_ipv4(enclave16, 1u));
    netp_sec[16] = 0xFDu; netp_sec[17] = 0x00u;
    netp_sec[18] = 0xB0u; netp_sec[19] = 0x07u;
    netp_sec[22] = (uint8_t)(enclave16 >> 8);
    netp_sec[23] = (uint8_t)(enclave16 & 0xFFu);
    bd_w64(netp_sec + 32u, 65536u);
    bd_w64(netp_sec + 40u, 1024u);
    bd_w64(netp_sec + 48u, 1000000u);
    bd_w64(netp_sec + 56u, 2000000u);

    uint8_t keys_sec[96];
    bd_set(keys_sec, 0u, sizeof(keys_sec));
    bd_cpy(keys_sec, (const uint8_t *)"bootstrap-genesis-v1", 20u);
    uint32_t keys_len = 64u, issuer_off = 0u;
    if (issuer_seed32 != NULL && (profile_flags & OE_BROM_PF_REQ_ISSUER_SIG) != 0u) {
        uint8_t pk[32], sk[64];
        oe_ed25519_keygen(issuer_seed32, pk, sk);
        oe_crypto_wipe(sk, sizeof(sk));
        bd_w16(keys_sec + 32u, 1u);
        bd_w16(keys_sec + 34u, 1u);
        bd_cpy(keys_sec + 64u, pk, 32u);
        keys_len = 96u;
        issuer_off = 64u;
    }

    uint8_t meta_sec[128];
    uint32_t meta_len = 0u;
    const char *prof = airgap ? "airgap" : "default";
    if ((profile_flags & OE_BROM_PF_MESH) != 0u) prof = "mesh";
    else if ((profile_flags & OE_BROM_PF_SCICOMP) != 0u) prof = "scicomp";
    (void)boe1_meta_append(meta_sec, sizeof(meta_sec), &meta_len,
                           OE_META_TITLE, (const uint8_t *)"bootstrap-genesis", 17u);
    (void)boe1_meta_append(meta_sec, sizeof(meta_sec), &meta_len,
                           OE_META_PROFILE, (const uint8_t *)prof, bd_strlen(prof) <= 65535u ? (uint16_t)bd_strlen(prof) : 0u);

    uint64_t req_caps = OE_CAP_DEFAULT_ALL;
    if (airgap) req_caps &= ~OE_CAP_NET_OVERLAY;
    uint32_t pflags = profile_flags | OE_BROM_PF_ALLOW_WARM | OE_BROM_PF_ALLOW_FORK;

    uint8_t rom_buf[8192];
    bd_set(rom_buf, 0u, sizeof(rom_buf));
    brom1_hdr_t hdr;
    bd_set((uint8_t *)&hdr, 0u, sizeof(hdr));
    hdr.magic              = OE_MAGIC_BROM1;
    hdr.ver                = OE_BROM1_VERSION;
    hdr.hash_alg_id        = OE_HASH_BLAKE3_256;
    hdr.entropy_policy     = OE_ENT_HW_OR_DET;
    hdr.profile_flags      = pflags;
    hdr.tbvm_max_steps     = OE_BROM1_MAX_STEPS;
    hdr.requested_cap_mask = req_caps;
    hdr.section_count      = OE_BROM1_SEC_COUNT;
    hdr.min_arena_bytes    = OE_BROM1_MIN_ARENA;
    hdr.max_arena_bytes    = 64u * 1024u * 1024u;
    hdr.issuer_key_off     = issuer_off;
    hdr.min_sigma0_ver     = OE_BROM1_SIGMA0_VER;
    hdr.checker_id         = OE_BROM1_CHECKER_ID;
    hdr.clu_isa_ver        = OE_BROM1_CLU_ISA_VER;
    hdr.ninepx_ver         = OE_BROM1_9PX_VER;
    hdr.init_cap_slot      = 1u;
    hdr.virt_clock_hz      = 1000000u;
    hdr.default_fuel_slice = 65536u;

    const uint8_t *sd[6] = { tbvm_sec, clu_sec, vbus_sec, nsmf_sec, netp_sec, keys_sec };
    uint32_t sl[6] = {
        (uint32_t)sizeof(tbvm_sec), (uint32_t)sizeof(clu_sec),
        (uint32_t)sizeof(vbus_sec), (uint32_t)sizeof(nsmf_sec),
        (uint32_t)sizeof(netp_sec), keys_len
    };
    uint32_t cursor = 256u;
    for (uint32_t i = 0u; i < 6u; i++) {
        if (!bd_align_up(cursor, 64u, &cursor) || cursor + sl[i] > sizeof(rom_buf)) {
            return OE_BIOS_E_OUT_SMALL;
        }
        hdr.sec_tbl[i].off = cursor;
        hdr.sec_tbl[i].len = sl[i];
        bd_cpy(rom_buf + cursor, sd[i], sl[i]);
        cursor += sl[i];
    }

    uint32_t est_cert_len = 64u + 5u * 16u + 48u + (8u + 56u) +
                            (8u + 11u * 56u) + (8u + 40u + (uint32_t)sizeof(tbvm_sec)) +
                            (airgap ? 8u : (8u + 2u * 32u + 72u));
    uint32_t cert_off = 0u, meta_off = 0u, rom_len = 0u;
    if (!bd_align_up(cursor, 64u, &cert_off) ||
        !bd_align_up(cert_off + est_cert_len, 64u, &meta_off) ||
        !bd_align_up(meta_off + meta_len, 64u, &rom_len) ||
        rom_len > sizeof(rom_buf)) {
        return OE_BIOS_E_OUT_SMALL;
    }
    hdr.total_len = rom_len;
    hdr.sec_tbl[OE_BROM_SEC_CERT].off = cert_off;
    hdr.sec_tbl[OE_BROM_SEC_CERT].len = est_cert_len;
    hdr.sec_tbl[OE_BROM_SEC_META].off = meta_off;
    hdr.sec_tbl[OE_BROM_SEC_META].len = meta_len;
    bd_cpy(rom_buf + meta_off, meta_sec, meta_len);

    bd_encode_brom_hdr(rom_buf, &hdr);
    uint8_t h_core[32], h_rom_tmp[32];
    int32_t rc = oe_brom1_compute_digests(rom_buf, rom_len, h_core, h_rom_tmp);
    if (rc != OE_BIOS_OK) return rc;

    uint8_t cert_buf[2048];
    uint32_t cert_len = 0u;
    rc = bd_build_bsc1(cert_buf, sizeof(cert_buf), &cert_len,
                       h_core, req_caps, airgap, tbvm_sec, (uint32_t)sizeof(tbvm_sec));
    if (rc != OE_BIOS_OK) return rc;
    if (cert_len != est_cert_len) return OE_BIOS_E_BOUNDS;
    bd_cpy(rom_buf + cert_off, cert_buf, cert_len);

    uint8_t h_core_final[32], h_rom_final[32];
    rc = oe_brom1_compute_digests(rom_buf, rom_len, h_core_final, h_rom_final);
    if (rc != OE_BIOS_OK) return rc;
    if (!oe_crypto_ct_eq(h_core, h_core_final, 32u)) return OE_BIOS_E_DIGEST;
    bd_cpy(hdr.h_core, h_core_final, 32u);
    bd_cpy(hdr.h_rom,  h_rom_final,  32u);
    bd_encode_brom_hdr(rom_buf, &hdr);

    uint8_t exhd_wire[128];
    boe1_sec_in_t secs[3];
    uint16_t nsecs = 0u;
    secs[nsecs].tag        = OE_TAG_BRM1;
    secs[nsecs].data       = rom_buf;
    secs[nsecs].len        = rom_len;
    secs[nsecs].raw_len    = rom_len;
    secs[nsecs].sec_flags  = OE_BOE1_SF_REQUIRED_TO_BOOT | OE_BOE1_SF_EXCL_INNER_CERT;
    secs[nsecs].sec_codec  = OE_BOE1_CODEC_RAW;
    secs[nsecs].align_log2 = 6u;
    nsecs++;

    secs[nsecs].tag        = OE_TAG_META;
    secs[nsecs].data       = meta_sec;
    secs[nsecs].len        = meta_len;
    secs[nsecs].raw_len    = meta_len;
    secs[nsecs].sec_flags  = OE_BOE1_SF_EXCL_EXEC_HASH;
    secs[nsecs].sec_codec  = OE_BOE1_CODEC_RAW;
    secs[nsecs].align_log2 = 6u;
    nsecs++;

    uint16_t boe_flags = airgap ? OE_BOE1_F_AIRGAP_ONLY : 0u;
    if (exhd_opt != NULL) {
        bd_set(exhd_wire, 0u, sizeof(exhd_wire));
        bd_w32(exhd_wire + 0x00u, OE_MAGIC_EXHD);
        exhd_wire[0x04] = exhd_opt->boot_mode;
        exhd_wire[0x05] = (exhd_opt->page_shift != 0u) ? exhd_opt->page_shift : 12u;
        exhd_wire[0x06] = exhd_opt->phy_min_tier;
        exhd_wire[0x07] = exhd_opt->exhd_flags;
        bd_w32(exhd_wire + 0x08u, exhd_opt->min_host_caps);
        bd_w32(exhd_wire + 0x0Cu, exhd_opt->arena_pages);
        bd_w64(exhd_wire + 0x10u, exhd_opt->logical_cycle);
        bd_w64(exhd_wire + 0x18u, exhd_opt->fork_epoch);
        bd_w64(exhd_wire + 0x20u, exhd_opt->lease_epoch);
        bd_w64(exhd_wire + 0x28u, exhd_opt->escrow_quota);
        bd_w16(exhd_wire + 0x30u, exhd_opt->enclave16);
        bd_w32(exhd_wire + 0x34u, exhd_opt->wall_hint_ms);
        bd_w64(exhd_wire + 0x38u, exhd_opt->clu_table_ver);
        bd_cpy(exhd_wire + 0x40u, exhd_opt->genesis_id, 32u);
        bd_cpy(exhd_wire + 0x60u, exhd_opt->parent_root, 32u);
        if (exhd_opt->boot_mode == OE_BOOT_REPLAY) boe_flags |= OE_BOE1_F_REPLAY_TAINT;
        if (exhd_opt->boot_mode != OE_BOOT_COLD) boe_flags |= OE_BOE1_F_HAS_LIVE_EXEC;
        secs[nsecs].tag        = OE_TAG_EXHD;
        secs[nsecs].data       = exhd_wire;
        secs[nsecs].len        = 128u;
        secs[nsecs].raw_len    = 128u;
        secs[nsecs].sec_flags  = 0u;
        secs[nsecs].sec_codec  = OE_BOE1_CODEC_RAW;
        secs[nsecs].align_log2 = 6u;
        nsecs++;
    }

    return boe1_write(out_boe, out_cap, secs, nsecs, boe_flags, 0u,
                      issuer_seed32, out_len);
}
