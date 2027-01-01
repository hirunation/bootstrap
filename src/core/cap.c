/*
 * bootstrap v0.1 — CapSlot64 Capability Lattice, /synth Escrow & /key Handle Core
 * Zero malloc · zero libc · zero float · zero __int128 · zero raw host pointers
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#include "oe_cap.h"
#include "oe_crypto.h"
#include "oe_slab.h"

#define OE_CAP_MAC_BUF_LEN   196u  /* dom(4) + root_id(32) + slot(64) + ext(96) */
#define OE_CAP_MAC_TAG_DOM   0x31504143u  /* "CAP1" LE */
#define OE_CAP_KEY_DOM_MAC   0x4D504143u  /* "CAPM" LE */
#define OE_CAP_KEY_DOM_FP8   0x3150464Bu  /* "KFP1" LE */
#define OE_CAP_KEY_DOM_KDF   0x31444B4Bu  /* "KKD1" LE */
#define OE_CAP_ROOT_DOM      0x3154524Fu  /* "ORT1" LE */

#define OE_CAP_REPLAY_STRIP  (OE_CAP_R_EXT_EGRESS | OE_CAP_R_SYNTH | OE_CAP_R_UNIQUE_LEASE)
#define OE_CAP_FORK_STRIP    (OE_CAP_R_UNIQUE_LEASE | OE_CAP_R_EXT_EGRESS)

static inline bool cap_tbl_ok(const oe_cap_table_t *t) {
    return t && t->magic == OE_MAGIC_CAPT && t->abi_ver == OE_CAP_ABI_VER;
}

static inline bool cap_vault_ok(const oe_key_vault_t *v) {
    return v && v->magic == OE_MAGIC_KEYV;
}

static void cap_mac_compute(const oe_cap_table_t *t, uint32_t idx, uint8_t out[32]) {
    const oe_cap_slot64_t *s = &t->slots[idx];
    const oe_cap_ext_t *e = &t->ext[idx];
    uint8_t msg[OE_CAP_MAC_BUF_LEN];
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    oe_store_le32(msg, OE_CAP_MAC_TAG_DOM);
    oe_memcpy(msg + 4, t->root_id, 32u);
    oe_memcpy(msg + 36, s, 64u);
    oe_memcpy(msg + 100, e, 96u);
#else
    oe_store_le32(msg + 0, OE_CAP_MAC_TAG_DOM);
    oe_memcpy(msg + 4, t->root_id, 32u);
    oe_store_le64(msg + 36, s->cap_id);
    oe_store_le64(msg + 44, s->parent_id);
    oe_store_le64(msg + 52, s->rights);
    oe_store_le64(msg + 60, s->clu_mask);
    oe_store_le64(msg + 68, s->epoch);
    oe_store_le32(msg + 76, s->owner_dom);
    oe_store_le32(msg + 80, s->path_hash32);
    oe_store_le16(msg + 84, s->gen16);
    oe_store_le16(msg + 86, s->flags);
    oe_store_le16(msg + 88, s->scope_lo);
    oe_store_le16(msg + 90, s->scope_hi);
    oe_store_le16(msg + 92, s->ext_idx);
    oe_store_le16(msg + 94, s->parent_idx);
    msg[96] = s->depth;
    msg[97] = s->synth_depth;
    msg[98] = s->epoch_hint8;
    msg[99] = s->hash_alg_id;
    oe_store_le64(msg + 100, e->nbf_ns);
    oe_store_le64(msg + 108, e->exp_ns);
    oe_store_le64(msg + 116, e->lease_epoch);
    oe_store_le64(msg + 124, e->nonce);
    oe_store_le64(msg + 132, e->escrow_rem);
    oe_store_le64(msg + 140, e->escrow_spent);
    oe_store_le64(msg + 148, e->rev_epoch_min);
    oe_store_le64(msg + 156, e->gas_rem);
    oe_store_le64(msg + 164, e->net_bytes_rem);
    oe_store_le32(msg + 172, e->path_off.q8);
    oe_store_le32(msg + 176, e->path_len);
    oe_store_le32(msg + 180, e->caveat_off.q8);
    oe_store_le16(msg + 184, e->caveat_len);
    oe_store_le16(msg + 186, e->budget_mode);
    oe_store_le64(msg + 188, e->proof_ref_lo);
#endif
    oe_blake3_keyed_hash(t->mac_key, msg, sizeof(msg), out);
    oe_crypto_wipe(msg, sizeof(msg));
}

static bool cap_mac_ok(const oe_cap_table_t *t, uint32_t idx) {
    uint8_t exp[32];
    cap_mac_compute(t, idx, exp);
    bool ok = oe_crypto_ct_eq(exp, t->ext[idx].mac, 32u);
    oe_crypto_wipe(exp, sizeof(exp));
    return ok;
}

static void cap_kdf32(const uint8_t key[32], uint32_t dom,
                      const uint8_t in32[32], uint8_t out[32]) {
    uint8_t buf[36];
    oe_store_le32(buf, dom);
    oe_memcpy(buf + 4, in32, 32u);
    oe_blake3_keyed_hash(key, buf, 36u, out);
    oe_crypto_wipe(buf, 36u);
}

static int32_t cap_resolve(const oe_cap_table_t *t, uint64_t cid) {
    if (!cap_tbl_ok(t)) return OE_CAP_E_MAGIC;
    if (!cid) return OE_CAP_E_NOT_FOUND;
    uint32_t i = (uint32_t)(cid & OE_CAP_SLOT_MASK);
    const oe_cap_slot64_t *s = &t->slots[i];
    if (s->flags & OE_CAP_F_REVOKED) return OE_CAP_E_REVOKED;
    if (s->cap_id != cid || !(s->flags & OE_CAP_F_ACTIVE) || s->ext_idx != i)
        return OE_CAP_E_NOT_FOUND;
    return (int32_t)i;
}

static int32_t cap_gen_step(uint16_t *g16, uint64_t *g64, uint32_t *fault) {
    uint16_t n = (uint16_t)(*g16 + 1u);
    if (*g16 >= OE_GEN16_RETIRE || n >= OE_GEN16_RETIRE || *g64 == UINT64_MAX) {
        *g16 = OE_GEN16_RETIRE;
        if (fault) *fault = BSV_E_GEN_EXHAUST;
        return OE_CAP_E_GEN_EXHAUST;
    }
    *g16 = n;
    *g64 += 1u;
    return OE_CAP_OK;
}

static void cap_kill(oe_cap_table_t *t, uint32_t i) {
    oe_cap_slot64_t *s = &t->slots[i];
    oe_cap_ext_t *e = &t->ext[i];
    if (!(s->flags & OE_CAP_F_ACTIVE)) return;
    t->escrow_burned += e->escrow_rem;
    t->escrow_spent_closed += e->escrow_spent;
    t->active_count--;
    oe_crypto_wipe(e, sizeof(*e));
    oe_crypto_wipe(s, sizeof(*s));
    s->flags = OE_CAP_F_REVOKED;
    s->ext_idx = s->parent_idx = OE_CAP_IDX_NONE;
}

static void cap_mode_strip(uint8_t mode, uint64_t *r, uint16_t *f) {
    if (mode == OE_BOOT_CLONE_FORK) {
        *r &= ~OE_CAP_FORK_STRIP;
        *f = (uint16_t)((*f & ~OE_CAP_F_UNIQUE_LEASE) | OE_CAP_F_FORK_STRIPPED);
    } else if (mode == OE_BOOT_REPLAY || (*f & OE_CAP_F_REPLAY_CONFINED)) {
        *r &= ~OE_CAP_REPLAY_STRIP;
        *f = (uint16_t)((*f & ~OE_CAP_F_UNIQUE_LEASE) | OE_CAP_F_REPLAY_CONFINED);
    }
}

static int32_t cap_ttl_ok(uint64_t nbf, uint64_t exp, uint16_t f, uint64_t r,
                          uint64_t depth, uint64_t now) {
    if (nbf >= exp || now < nbf || now >= exp) return OE_CAP_E_EXPIRED;
    if (((f & OE_CAP_F_REMOTE) || (depth && (r & OE_CAP_R_DELEG_REMOTE))) &&
        (exp - now) > OE_CAP_REMOTE_LEASE_TTL_NS)
        return OE_CAP_E_LEASE_TTL;
    return OE_CAP_OK;
}

static int32_t cap_verify_i(const oe_cap_table_t *t, uint32_t i,
                            uint64_t rr, uint64_t rm,
                            uint16_t lo, uint16_t hi,
                            uint64_t now, uint8_t h8) {
    const oe_cap_slot64_t *s = &t->slots[i];
    const oe_cap_ext_t *e = &t->ext[i];
    if (s->hash_alg_id != OE_HASH_BLAKE3_256 || s->gen16 >= OE_GEN16_RETIRE ||
        s->depth > OE_CAP_MAX_DEPTH || s->synth_depth > OE_CAP_MAX_SYNTH_DEPTH)
        return OE_CAP_E_MAC;
    if (s->parent_id ? (s->parent_id >= s->cap_id || !s->depth) : (s->depth != 0u))
        return OE_CAP_E_CYCLE;
    uint8_t eh = oe_cap_epoch_hint8(s->epoch);
    if (s->epoch < t->min_live_epoch || s->epoch > t->auth_epoch ||
        e->rev_epoch_min < t->rev_epoch || s->epoch_hint8 != eh || h8 != eh)
        return OE_CAP_E_EPOCH_STALE;
    if (!cap_mac_ok(t, i)) return OE_CAP_E_MAC;
    int32_t rc = cap_ttl_ok(e->nbf_ns, e->exp_ns, s->flags, s->rights,
                            s->depth, now);
    if (rc != OE_CAP_OK) return rc;
    if (!oe_caps_monotonic(s->rights, rr, 0u, false) ||
        !oe_caps_monotonic(s->clu_mask, rm, 0u, false))
        return OE_CAP_E_DENIED;
    return oe_cap_scope_contained(s->scope_lo, s->scope_hi, lo, hi)
               ? OE_CAP_OK : OE_CAP_E_SCOPE;
}

static int32_t cap_open_valid(const oe_cap_table_t *t, uint64_t cid, uint64_t now) {
    int32_t i = cap_resolve(t, cid);
    if (i < 0) return i;
    const oe_cap_slot64_t *s = &t->slots[i];
    int32_t rc = cap_verify_i(t, (uint32_t)i, 0u, 0u, s->scope_lo, s->scope_hi,
                              now, s->epoch_hint8);
    return (rc == OE_CAP_OK) ? i : rc;
}

static int32_t cap_slot_reserve(oe_cap_table_t *t, uint64_t pid) {
    if (t->retired) return -OE_CAP_E_GEN_EXHAUST;
    uint32_t i = 0u;
    for (; i < OE_CAP_TABLE_SLOTS; i++)
        if (!(t->slots[i].flags & OE_CAP_F_ACTIVE)) break;
    if (i == OE_CAP_TABLE_SLOTS) return OE_CAP_E_FULL;
    if (t->next_cap_id >= (1ULL << 58)) return OE_CAP_E_EPOCH_EXHAUST;
    uint64_t cid = (t->next_cap_id << 6) | (uint64_t)i;
    if (pid && pid >= cid) return OE_CAP_E_CYCLE;
    int32_t rc = cap_gen_step(&t->gen16_next, &t->gen64_next, &t->last_fault_code);
    if (rc != OE_CAP_OK) { t->retired = 1u; return -OE_CAP_E_GEN_EXHAUST; }
    t->next_cap_id++;
    oe_memset(&t->slots[i], 0, 64u);
    oe_memset(&t->ext[i], 0, 128u);
    t->slots[i].cap_id = cid;
    t->slots[i].parent_id = pid;
    return (int32_t)i;
}

static uint64_t cap_slot_finalize(oe_cap_table_t *t, uint32_t i) {
    oe_cap_slot64_t *s = &t->slots[i];
    oe_cap_ext_t *e = &t->ext[i];
    s->epoch = t->auth_epoch;
    s->gen16 = t->gen16_next;
    s->flags |= OE_CAP_F_ACTIVE;
    s->ext_idx = (uint16_t)i;
    s->epoch_hint8 = oe_cap_epoch_hint8(s->epoch);
    s->hash_alg_id = OE_HASH_BLAKE3_256;
    e->lease_epoch = t->next_lease_epoch++;
    e->nonce = t->next_nonce++;
    cap_mac_compute(t, i, e->mac);
    t->active_count++;
    return s->cap_id;
}

static bool cap_path_ok(const char *p, uint32_t len) {
    if (!p || !len || p[0] != '/') return false;
    uint32_t seg = 0u, dots = 0u;
    for (uint32_t i = 1u; i < len; i++) {
        uint8_t c = (uint8_t)p[i];
        if (c < 0x21u || c > 0x7Eu) return false;
        if (c == '/') {
            if (!seg || (seg == dots && dots <= 2u)) return false;
            seg = dots = 0u;
        } else {
            seg++;
            dots += (uint32_t)(c == '.');
        }
    }
    return len == 1u || (seg && !(seg == dots && dots <= 2u));
}

/* ── RootId256 & Capability Table Lifecycle ───────────────────────────────── */
void oe_cap_derive_root_id(const uint8_t pk_ed[32], const uint8_t pk_x[32],
                           const uint8_t pq_leaf[32], const uint8_t genesis_tag[32],
                           uint8_t out_root_id[32]) {
    uint8_t k[32], m[128];
    oe_memset(k, 0, 32u);
    oe_store_le32(k, OE_CAP_ROOT_DOM);
    oe_memcpy(m, pk_ed, 32u);
    oe_memcpy(m + 32, pk_x, 32u);
    oe_memcpy(m + 64, pq_leaf, 32u);
    oe_memcpy(m + 96, genesis_tag, 32u);
    oe_blake3_keyed_hash(k, m, 128u, out_root_id);
    oe_crypto_wipe(m, 128u);
}

int32_t oe_cap_table_init(oe_cap_table_t *tbl, const uint8_t root_id[32],
                          const uint8_t seed32[32], uint64_t init_escrow,
                          uint8_t boot_mode) {
    if (!tbl || !root_id || !seed32 || boot_mode > OE_BOOT_REPLAY)
        return OE_CAP_E_ARG;
    oe_crypto_wipe(tbl, sizeof(*tbl));
    tbl->magic = OE_MAGIC_CAPT;
    tbl->abi_ver = OE_CAP_ABI_VER;
    tbl->auth_epoch = tbl->min_live_epoch = tbl->last_scrub_epoch = 1u;
    tbl->rev_epoch = tbl->next_cap_id = tbl->next_nonce = 1u;
    tbl->next_lease_epoch = tbl->gen64_next = 1u;
    tbl->gen16_next = 1u;
    tbl->boot_mode = boot_mode;
    tbl->escrow_root_total = tbl->escrow_unissued = init_escrow;
    oe_memcpy(tbl->root_id, root_id, 32u);
    cap_kdf32(seed32, OE_CAP_KEY_DOM_MAC, tbl->root_id, tbl->mac_key);
    return OE_CAP_OK;
}

void oe_cap_table_wipe(oe_cap_table_t *tbl) {
    if (tbl) oe_crypto_wipe(tbl, sizeof(*tbl));
}

int32_t oe_cap_mint_root(oe_cap_table_t *tbl, uint64_t rights,
                         uint64_t clu_mask, uint32_t owner_dom,
                         uint16_t flags, uint64_t init_escrow,
                         uint64_t now_ns, uint64_t ttl_ns,
                         uint64_t *out_cap_id) {
    if (!cap_tbl_ok(tbl) || !out_cap_id) return OE_CAP_E_ARG;
    if (init_escrow > tbl->escrow_unissued) return OE_CAP_E_ESCROW_LOW;
    uint16_t f = (uint16_t)(flags & ~(OE_CAP_F_REVOKED | OE_CAP_F_ACTIVE));
    cap_mode_strip(tbl->boot_mode, &rights, &f);
    uint64_t exp_ns = UINT64_MAX;
    if (ttl_ns) {
        if ((UINT64_MAX - now_ns) < ttl_ns) return OE_CAP_E_LEASE_TTL;
        exp_ns = now_ns + ttl_ns;
    } else if (f & OE_CAP_F_REMOTE) {
        return OE_CAP_E_LEASE_TTL;
    }
    if (cap_ttl_ok(now_ns, exp_ns, f, rights, 0u, now_ns) != OE_CAP_OK)
        return OE_CAP_E_LEASE_TTL;
    int32_t i = cap_slot_reserve(tbl, 0u);
    if (i < 0) return (i == -OE_CAP_E_GEN_EXHAUST) ? OE_CAP_E_GEN_EXHAUST : i;
    oe_cap_slot64_t *s = &tbl->slots[i];
    oe_cap_ext_t *e = &tbl->ext[i];
    s->rights = rights;
    s->clu_mask = clu_mask;
    s->owner_dom = owner_dom;
    s->flags = f;
    s->scope_hi = 0xFFFFu;
    s->parent_idx = OE_CAP_IDX_NONE;
    e->nbf_ns = now_ns;
    e->exp_ns = exp_ns;
    e->escrow_rem = init_escrow;
    e->rev_epoch_min = tbl->rev_epoch;
    e->gas_rem = e->net_bytes_rem = UINT64_MAX;
    *out_cap_id = cap_slot_finalize(tbl, (uint32_t)i);
    tbl->escrow_unissued -= init_escrow;
    return OE_CAP_OK;
}

int32_t oe_cap_derive(oe_cap_table_t *tbl, uint64_t parent_cap_id,
                      const oe_cap_derive_spec_t *sp, uint64_t now_ns,
                      uint64_t *out_child_cap_id) {
    if (!sp || !out_child_cap_id) return OE_CAP_E_ARG;
    int32_t pi = cap_open_valid(tbl, parent_cap_id, now_ns);
    if (pi < 0) return pi;
    const oe_cap_slot64_t *ps = &tbl->slots[pi];
    const oe_cap_ext_t *pe = &tbl->ext[pi];
    if (!(ps->flags & OE_CAP_F_DELEGABLE)) return OE_CAP_E_NO_DELEGATE;
    if (ps->depth >= OE_CAP_MAX_DEPTH) return OE_CAP_E_DEPTH;
    if (!oe_caps_monotonic(ps->rights, sp->rights, 0u, false) ||
        !oe_caps_monotonic(ps->clu_mask, sp->clu_mask, 0u, false))
        return OE_CAP_E_ESCALATE;
    if (!oe_cap_scope_contained(ps->scope_lo, ps->scope_hi, sp->scope_lo, sp->scope_hi))
        return OE_CAP_E_SCOPE;
    uint64_t cr = sp->rights;
    uint16_t cf = (uint16_t)(sp->flags & ~(OE_CAP_F_REVOKED | OE_CAP_F_ACTIVE));
    if (((ps->flags & OE_CAP_F_REVOCABLE) && !(cf & OE_CAP_F_REVOCABLE)) ||
        ((cf & OE_CAP_F_UNIQUE_LEASE) && !(ps->flags & OE_CAP_F_UNIQUE_LEASE)))
        return OE_CAP_E_ESCALATE;
    cf |= (uint16_t)(ps->flags & (OE_CAP_F_REMOTE | OE_CAP_F_REPLAY_CONFINED));
    if (cr & OE_CAP_R_DELEG_REMOTE) cf |= OE_CAP_F_REMOTE;
    cap_mode_strip(tbl->boot_mode, &cr, &cf);
    uint64_t cnbf = sp->nbf_ns ? sp->nbf_ns : pe->nbf_ns;
    uint64_t cexp = (sp->exp_ns == UINT64_MAX) ? pe->exp_ns : sp->exp_ns;
    if (cnbf < pe->nbf_ns || cexp > pe->exp_ns || cnbf >= cexp)
        return OE_CAP_E_ESCALATE;
    if ((cf & OE_CAP_F_REMOTE) &&
        (cexp <= now_ns || (cexp - now_ns) > OE_CAP_REMOTE_LEASE_TTL_NS))
        return OE_CAP_E_LEASE_TTL;
    uint32_t cph = (sp->path_hash32 | sp->path_len) ? sp->path_hash32 : ps->path_hash32;
    if (ps->path_hash32 && cph != ps->path_hash32 &&
        !(sp->derive_flags & OE_CAP_DERIVE_F_PATH_SUBSET))
        return OE_CAP_E_SCOPE;
    uint64_t cgas = sp->gas_req ? sp->gas_req : pe->gas_rem;
    uint64_t cnet = sp->net_bytes_req ? sp->net_bytes_req : pe->net_bytes_rem;
    if ((pe->proof_ref_lo && sp->proof_ref_lo && sp->proof_ref_lo != pe->proof_ref_lo) ||
        sp->caveat_len > OE_CAP_MAX_CAVEAT_LEN ||
        (sp->caveat_len && sp->caveat_len < pe->caveat_len) ||
        cgas > pe->gas_rem || cnet > pe->net_bytes_rem)
        return OE_CAP_E_ESCALATE;
    uint64_t cesc = 0u, pkeep = pe->escrow_rem;
    uint8_t csd = ps->synth_depth;
    bool fk = (sp->derive_flags & OE_CAP_DERIVE_F_ESCROW_FORK) || sp->escrow_req;
    if (fk) {
        if (ps->synth_depth >= OE_CAP_MAX_SYNTH_DEPTH) return OE_CAP_E_ESCROW_DEPTH;
        csd++;
        if (sp->escrow_req == OE_CAP_ESCROW_SPLIT_HALF) {
            cesc = pe->escrow_rem >> 1;
            pkeep = pe->escrow_rem - cesc;
        } else if (sp->escrow_req > pe->escrow_rem) {
            return OE_CAP_E_ESCROW_LOW;
        } else {
            cesc = sp->escrow_req;
            pkeep = pe->escrow_rem - cesc;
        }
    }
    int32_t ci = cap_slot_reserve(tbl, ps->cap_id);
    if (ci < 0) return (ci == -OE_CAP_E_GEN_EXHAUST) ? OE_CAP_E_GEN_EXHAUST : ci;
    ps = &tbl->slots[pi];
    pe = &tbl->ext[pi];
    oe_cap_slot64_t *cs = &tbl->slots[ci];
    oe_cap_ext_t *ce = &tbl->ext[ci];
    cs->rights = cr;
    cs->clu_mask = sp->clu_mask;
    cs->owner_dom = sp->owner_dom ? sp->owner_dom : ps->owner_dom;
    cs->path_hash32 = cph;
    cs->flags = cf;
    cs->scope_lo = sp->scope_lo;
    cs->scope_hi = sp->scope_hi;
    cs->parent_idx = (uint16_t)pi;
    cs->depth = (uint8_t)(ps->depth + 1u);
    cs->synth_depth = csd;
    ce->nbf_ns = cnbf;
    ce->exp_ns = cexp;
    ce->escrow_rem = cesc;
    ce->rev_epoch_min = pe->rev_epoch_min;
    ce->gas_rem = cgas;
    ce->net_bytes_rem = cnet;
    ce->path_off = sp->path_len ? sp->path_off : pe->path_off;
    ce->path_len = sp->path_len ? sp->path_len : pe->path_len;
    ce->caveat_off = sp->caveat_len ? sp->caveat_off : pe->caveat_off;
    ce->caveat_len = sp->caveat_len ? sp->caveat_len : pe->caveat_len;
    ce->budget_mode = (uint16_t)(pe->budget_mode | (fk ? OE_CAP_BM_ESCROW_CHILD : 0u));
    ce->proof_ref_lo = pe->proof_ref_lo ? pe->proof_ref_lo : sp->proof_ref_lo;
    *out_child_cap_id = cap_slot_finalize(tbl, (uint32_t)ci);
    oe_cap_ext_t *pm = &tbl->ext[pi];
    bool dirty = fk;
    if (fk) pm->escrow_rem = pkeep;
    if (pm->budget_mode & OE_CAP_BM_SPLIT_LINEAR) {
        if (sp->gas_req) { pm->gas_rem -= cgas; dirty = true; }
        if (sp->net_bytes_req) { pm->net_bytes_rem -= cnet; dirty = true; }
    }
    if (dirty) cap_mac_compute(tbl, (uint32_t)pi, pm->mac);
    return OE_CAP_OK;
}

int32_t oe_cap_verify(const oe_cap_table_t *tbl, uint64_t cap_id,
                      uint64_t req_rights, uint64_t req_clu_mask,
                      uint16_t req_scope_lo, uint16_t req_scope_hi,
                      uint64_t now_ns, uint8_t hint8) {
    int32_t i = cap_resolve(tbl, cap_id);
    if (i < 0) return i;
    return cap_verify_i(tbl, (uint32_t)i, req_rights, req_clu_mask,
                        req_scope_lo, req_scope_hi, now_ns, hint8);
}

bool oe_cap_fast_ok(const oe_cap_table_t *tbl, uint64_t cap_id,
                    uint64_t req_rights, uint64_t req_clu_mask,
                    uint64_t now_ns, uint8_t hint8) {
    int32_t i = cap_resolve(tbl, cap_id);
    if (i < 0) return false;
    const oe_cap_slot64_t *s = &tbl->slots[i];
    return cap_verify_i(tbl, (uint32_t)i, req_rights, req_clu_mask,
                        s->scope_lo, s->scope_hi, now_ns, hint8) == OE_CAP_OK;
}

const oe_cap_slot64_t *oe_cap_lookup(const oe_cap_table_t *tbl, uint64_t cap_id) {
    int32_t i = cap_resolve(tbl, cap_id);
    return (i >= 0) ? &tbl->slots[i] : NULL;
}

bool oe_cap_path_is_subset(const char *parent_pat, uint32_t parent_len,
                           const char *child_pat, uint32_t child_len) {
    if (!cap_path_ok(parent_pat, parent_len) || !cap_path_ok(child_pat, child_len))
        return false;
    if (parent_len == 1u) return true;
    return child_len >= parent_len && !oe_memcmp(parent_pat, child_pat, parent_len) &&
           (child_len == parent_len || child_pat[parent_len] == '/');
}

/* ── Revocation, Epoch / gen16 ABA Guards, Remote Renewal & CLONE_FORK ────── */
int32_t oe_cap_revoke(oe_cap_table_t *tbl, uint64_t cap_id) {
    int32_t ri = cap_resolve(tbl, cap_id);
    if (ri < 0) return ri;
    if (!(tbl->slots[ri].flags & OE_CAP_F_REVOCABLE)) return OE_CAP_E_NOT_REVOCABLE;
    uint64_t mask = 1ULL << (uint32_t)ri;
    while (mask) {
        for (uint32_t i = 0u; i < OE_CAP_TABLE_SLOTS; i++) {
            uint64_t bit = 1ULL << i;
            if (!(mask & bit)) continue;
            uint64_t pid = tbl->slots[i].cap_id;
            mask &= ~bit;
            cap_kill(tbl, i);
            for (uint32_t j = 0u; j < OE_CAP_TABLE_SLOTS; j++)
                if ((tbl->slots[j].flags & OE_CAP_F_ACTIVE) &&
                    tbl->slots[j].parent_id == pid)
                    mask |= 1ULL << j;
        }
    }
    return OE_CAP_OK;
}

int32_t oe_cap_epoch_scrub(oe_cap_table_t *tbl, uint64_t min_live_epoch) {
    if (!cap_tbl_ok(tbl)) return OE_CAP_E_MAGIC;
    if (min_live_epoch < tbl->min_live_epoch || min_live_epoch > tbl->auth_epoch)
        return OE_CAP_E_EPOCH_STALE;
    tbl->min_live_epoch = min_live_epoch;
    tbl->last_scrub_epoch = tbl->auth_epoch;
    for (uint32_t i = 0u; i < OE_CAP_TABLE_SLOTS; i++)
        if ((tbl->slots[i].flags & OE_CAP_F_ACTIVE) &&
            tbl->slots[i].epoch < min_live_epoch)
            cap_kill(tbl, i);
    return OE_CAP_OK;
}

int32_t oe_cap_epoch_bump(oe_cap_table_t *tbl, uint64_t delta) {
    if (!cap_tbl_ok(tbl)) return OE_CAP_E_MAGIC;
    if (!delta || (UINT64_MAX - tbl->auth_epoch) < delta)
        return OE_CAP_E_EPOCH_EXHAUST;
    tbl->auth_epoch += delta;
    return ((tbl->auth_epoch - tbl->last_scrub_epoch) >= OE_CAP_SCRUB_INTERVAL)
               ? oe_cap_epoch_scrub(tbl, tbl->min_live_epoch) : OE_CAP_OK;
}

int32_t oe_cap_gen16_next(oe_cap_table_t *tbl, uint16_t *out_gen16,
                          uint64_t *out_gen64) {
    if (!cap_tbl_ok(tbl) || !out_gen16 || !out_gen64) return OE_CAP_E_ARG;
    int32_t rc = tbl->retired ? OE_CAP_E_GEN_EXHAUST
                              : cap_gen_step(&tbl->gen16_next, &tbl->gen64_next,
                                             &tbl->last_fault_code);
    if (rc != OE_CAP_OK) {
        tbl->retired = 1u;
        tbl->last_fault_code = BSV_E_GEN_EXHAUST;
        return rc;
    }
    *out_gen16 = tbl->gen16_next;
    *out_gen64 = tbl->gen64_next;
    return OE_CAP_OK;
}

int32_t oe_cap_remote_renew(oe_cap_table_t *tbl, uint64_t cap_id,
                            uint64_t now_ns, uint64_t ttl_ns) {
    if (!ttl_ns || ttl_ns > OE_CAP_REMOTE_LEASE_TTL_NS ||
        (UINT64_MAX - now_ns) < ttl_ns)
        return OE_CAP_E_LEASE_TTL;
    int32_t i = cap_open_valid(tbl, cap_id, now_ns);
    if (i < 0) return i;
    const oe_cap_slot64_t *s = &tbl->slots[i];
    if (!(s->flags & OE_CAP_F_REMOTE)) return OE_CAP_E_ARG;
    uint64_t nexp = now_ns + ttl_ns;
    if (s->parent_id) {
        int32_t pi = cap_resolve(tbl, s->parent_id);
        if (pi < 0) return pi;
        if (nexp > tbl->ext[pi].exp_ns) return OE_CAP_E_LEASE_TTL;
    }
    oe_cap_ext_t *e = &tbl->ext[i];
    e->exp_ns = nexp;
    e->lease_epoch = tbl->next_lease_epoch++;
    cap_mac_compute(tbl, (uint32_t)i, e->mac);
    return OE_CAP_OK;
}

int32_t oe_cap_clone_fork(oe_cap_table_t *dst_tbl, const oe_cap_table_t *src_tbl,
                          const uint8_t child_root_id[32],
                          const uint8_t child_seed32[32]) {
    if (!dst_tbl || !cap_tbl_ok(src_tbl) || !child_root_id || !child_seed32 ||
        dst_tbl == src_tbl || oe_crypto_ct_eq(src_tbl->root_id, child_root_id, 32u))
        return OE_CAP_E_ARG;
    oe_memcpy(dst_tbl, src_tbl, sizeof(*dst_tbl));
    oe_memcpy(dst_tbl->root_id, child_root_id, 32u);
    cap_kdf32(child_seed32, OE_CAP_KEY_DOM_MAC, dst_tbl->root_id, dst_tbl->mac_key);
    dst_tbl->boot_mode = OE_BOOT_CLONE_FORK;
    dst_tbl->escrow_root_total = dst_tbl->escrow_unissued = 0u;
    dst_tbl->escrow_burned = dst_tbl->escrow_spent_closed = 0u;
    for (uint32_t i = 0u; i < OE_CAP_TABLE_SLOTS; i++) {
        oe_cap_slot64_t *s = &dst_tbl->slots[i];
        if (s->flags & OE_CAP_F_ACTIVE) {
            oe_cap_ext_t *e = &dst_tbl->ext[i];
            cap_mode_strip(OE_BOOT_CLONE_FORK, &s->rights, &s->flags);
            e->escrow_rem = e->escrow_spent = 0u;
            cap_mac_compute(dst_tbl, i, e->mac);
        }
    }
    return OE_CAP_OK;
}

/* ── Conserved /synth Escrow (D_max <= 3, 50/50 Floor Split) ──────────────── */
int32_t oe_cap_escrow_fork(oe_cap_table_t *tbl, uint64_t parent_cap_id,
                           uint64_t req_amt, uint64_t now_ns,
                           uint64_t *out_child_cap_id) {
    int32_t pi = cap_resolve(tbl, parent_cap_id);
    if (pi < 0) return pi;
    const oe_cap_slot64_t *ps = &tbl->slots[pi];
    const oe_cap_ext_t *pe = &tbl->ext[pi];
    oe_cap_derive_spec_t sp;
    oe_memset(&sp, 0, sizeof(sp));
    sp.rights = (ps->flags & OE_CAP_F_REMOTE)
                    ? ps->rights
                    : (ps->rights & ~OE_CAP_R_DELEG_REMOTE);
    sp.clu_mask = ps->clu_mask;
    sp.nbf_ns = pe->nbf_ns;
    sp.exp_ns = pe->exp_ns;
    sp.escrow_req = req_amt;
    sp.owner_dom = ps->owner_dom;
    sp.flags = ps->flags;
    sp.scope_lo = ps->scope_lo;
    sp.scope_hi = ps->scope_hi;
    sp.derive_flags = OE_CAP_DERIVE_F_ESCROW_FORK;
    return oe_cap_derive(tbl, parent_cap_id, &sp, now_ns, out_child_cap_id);
}

int32_t oe_cap_escrow_spend(oe_cap_table_t *tbl, uint64_t cap_id,
                            uint64_t amt, uint64_t now_ns) {
    int32_t i = cap_open_valid(tbl, cap_id, now_ns);
    if (i < 0) return i;
    oe_cap_ext_t *e = &tbl->ext[i];
    if (amt > e->escrow_rem) return OE_CAP_E_ESCROW_LOW;
    e->escrow_rem -= amt;
    e->escrow_spent += amt;
    cap_mac_compute(tbl, (uint32_t)i, e->mac);
    return OE_CAP_OK;
}

int32_t oe_cap_escrow_audit(const oe_cap_table_t *tbl, uint64_t *out_live_rem,
                            uint64_t *out_live_spent,
                            uint64_t *out_accounted_total) {
    if (!cap_tbl_ok(tbl)) return OE_CAP_E_MAGIC;
    uint64_t rem = 0u, sp = 0u;
    for (uint32_t i = 0u; i < OE_CAP_TABLE_SLOTS; i++) {
        if (!(tbl->slots[i].flags & OE_CAP_F_ACTIVE)) continue;
        uint64_t r = tbl->ext[i].escrow_rem, s = tbl->ext[i].escrow_spent;
        rem += r; sp += s;
        if (rem < r || sp < s) return OE_CAP_E_ESCROW_LOW;
    }
    uint64_t t = rem, u;
    u = sp; t += u; if (t < u) return OE_CAP_E_ESCROW_LOW;
    u = tbl->escrow_burned; t += u; if (t < u) return OE_CAP_E_ESCROW_LOW;
    u = tbl->escrow_spent_closed; t += u; if (t < u) return OE_CAP_E_ESCROW_LOW;
    u = tbl->escrow_unissued; t += u; if (t < u) return OE_CAP_E_ESCROW_LOW;
    if (out_live_rem) *out_live_rem = rem;
    if (out_live_spent) *out_live_spent = sp;
    if (out_accounted_total) *out_accounted_total = t;
    return (t == tbl->escrow_root_total) ? OE_CAP_OK : OE_CAP_E_ESCROW_LOW;
}

/* ── Opaque /key Handle Vault (Zero Raw Secret Exposure) ──────────────────── */
static uint64_t key_right(uint8_t k) {
    return (k == OE_KEY_K_SEAL) ? OE_CAP_R_KEY_SEAL :
           (k == OE_KEY_K_DERIVE || k == OE_KEY_K_SEED) ? OE_CAP_R_KEY_DERIVE :
           OE_CAP_R_KEY_SIGN;
}

static void key_wipe_i(oe_key_vault_t *v, uint32_t i) {
    oe_key_entry_t *ent = &v->entries[i];
    if (ent->state == OE_KEY_ST_ACTIVE) v->active_count--;
    oe_crypto_wipe(ent, sizeof(*ent));
    ent->state = OE_KEY_ST_REVOKED;
}

static int32_t key_chk_cap(const oe_cap_table_t *c, uint64_t cid,
                           uint64_t rr, uint64_t now) {
    int32_t i = cap_resolve(c, cid);
    if (i < 0) return i;
    const oe_cap_slot64_t *s = &c->slots[i];
    return cap_verify_i(c, (uint32_t)i, rr, 0u, s->scope_lo, s->scope_hi,
                        now, s->epoch_hint8);
}

static int32_t key_open(oe_key_vault_t *v, const oe_cap_table_t *c,
                        oe_key_handle_t h, uint64_t rr, uint64_t now) {
    if (!cap_vault_ok(v) || !cap_tbl_ok(c) || h.slot >= OE_CAP_KEY_SLOTS)
        return OE_CAP_E_ARG;
    const oe_key_entry_t *e = &v->entries[h.slot];
    if (e->state != OE_KEY_ST_ACTIVE || e->gen16 != h.gen16 ||
        e->bound_cap_id != h.cap_id || e->key_kind != h.key_kind)
        return OE_CAP_E_NOT_FOUND;
    int32_t rc = key_chk_cap(c, e->bound_cap_id, rr, now);
    if (rc == OE_CAP_E_REVOKED || rc == OE_CAP_E_NOT_FOUND ||
        rc == OE_CAP_E_EPOCH_STALE)
        key_wipe_i(v, h.slot);
    return rc;
}

static int32_t key_put(oe_key_vault_t *v, const oe_cap_table_t *c,
                       uint64_t cid, uint8_t kind, const uint8_t sec[32],
                       const uint8_t pub_opt[32], oe_key_handle_t *out_h) {
    uint32_t i = 0u;
    for (; i < OE_CAP_KEY_SLOTS; i++)
        if (v->entries[i].state != OE_KEY_ST_ACTIVE) break;
    if (i == OE_CAP_KEY_SLOTS) return OE_CAP_E_FULL;
    int32_t rc = cap_gen_step(&v->gen16_next, &v->gen64_next, NULL);
    if (rc != OE_CAP_OK) return rc;
    oe_key_entry_t *e = &v->entries[i];
    oe_crypto_wipe(e, sizeof(*e));
    oe_memcpy(e->secret, sec, 32u);
    oe_memcpy(e->pub_id, pub_opt ? pub_opt : v->root_id, 32u);
    uint8_t fp[32];
    oe_blake3_keyed_hash(v->fp_key, e->secret, 32u, fp);
    oe_memcpy(e->key_fp8, fp, 8u);
    oe_crypto_wipe(fp, 32u);
    e->bound_cap_id = cid;
    e->epoch = c->auth_epoch;
    e->gen16 = v->gen16_next;
    e->key_kind = kind;
    e->state = OE_KEY_ST_ACTIVE;
    v->active_count++;
    out_h->cap_id = cid;
    out_h->slot = i;
    out_h->gen16 = e->gen16;
    out_h->key_kind = kind;
    return OE_CAP_OK;
}

int32_t oe_key_vault_init(oe_key_vault_t *vault, const uint8_t root_id[32],
                          const uint8_t fp_seed32[32]) {
    if (!vault || !root_id || !fp_seed32) return OE_CAP_E_ARG;
    oe_crypto_wipe(vault, sizeof(*vault));
    vault->magic = OE_MAGIC_KEYV;
    vault->gen16_next = 1u;
    vault->gen64_next = 1u;
    oe_memcpy(vault->root_id, root_id, 32u);
    cap_kdf32(fp_seed32, OE_CAP_KEY_DOM_FP8, vault->root_id, vault->fp_key);
    return OE_CAP_OK;
}

int32_t oe_key_vault_import(oe_key_vault_t *vault, const oe_cap_table_t *caps,
                            uint64_t bound_cap_id, uint8_t key_kind,
                            const uint8_t secret32[32],
                            const uint8_t pub_id_opt[32], uint64_t now_ns,
                            oe_key_handle_t *out_handle) {
    if (!cap_vault_ok(vault) || !cap_tbl_ok(caps) || !secret32 || !out_handle ||
        key_kind < OE_KEY_K_SEED || key_kind > OE_KEY_K_API)
        return OE_CAP_E_ARG;
    int32_t rc = key_chk_cap(caps, bound_cap_id, key_right(key_kind), now_ns);
    return (rc == OE_CAP_OK)
               ? key_put(vault, caps, bound_cap_id, key_kind, secret32, pub_id_opt, out_handle)
               : rc;
}

int32_t oe_key_vault_stat(oe_key_vault_t *vault, const oe_cap_table_t *caps,
                          oe_key_handle_t handle, uint64_t now_ns,
                          oe_key_info_t *out_info) {
    if (!out_info) return OE_CAP_E_ARG;
    int32_t rc = key_open(vault, caps, handle, 0u, now_ns);
    if (rc != OE_CAP_OK) return rc;
    const oe_key_entry_t *e = &vault->entries[handle.slot];
    oe_memcpy(out_info->pub_id, e->pub_id, 32u);
    oe_memcpy(out_info->key_fp8, e->key_fp8, 8u);
    out_info->slot = handle.slot;
    out_info->gen16 = e->gen16;
    out_info->key_kind = e->key_kind;
    out_info->state = e->state;
    return OE_CAP_OK;
}

int32_t oe_key_vault_mac(oe_key_vault_t *vault, const oe_cap_table_t *caps,
                         oe_key_handle_t handle, uint64_t req_right,
                         uint64_t now_ns, const uint8_t *msg, size_t msg_len,
                         uint8_t out_tag32[32]) {
    if (!out_tag32 || (!msg && msg_len)) return OE_CAP_E_ARG;
    int32_t rc = key_open(vault, caps, handle,
                          req_right | key_right((uint8_t)handle.key_kind), now_ns);
    if (rc != OE_CAP_OK) return rc;
    oe_blake3_keyed_hash(vault->entries[handle.slot].secret, msg, msg_len, out_tag32);
    return OE_CAP_OK;
}

int32_t oe_key_vault_derive_child(oe_key_vault_t *vault,
                                  const oe_cap_table_t *caps,
                                  oe_key_handle_t parent_handle,
                                  uint64_t child_cap_id,
                                  const uint8_t *ctx, size_t ctx_len,
                                  uint64_t now_ns,
                                  oe_key_handle_t *out_child_handle) {
    if (!out_child_handle || (!ctx && ctx_len) || ctx_len > 60u)
        return OE_CAP_E_ARG;
    int32_t rc = key_open(vault, caps, parent_handle, OE_CAP_R_KEY_DERIVE, now_ns);
    if (rc != OE_CAP_OK) return rc;
    rc = key_chk_cap(caps, child_cap_id, OE_CAP_R_KEY_SIGN, now_ns);
    if (rc != OE_CAP_OK) return rc;
    uint8_t in[64], drv[32];
    oe_store_le32(in, OE_CAP_KEY_DOM_KDF);
    if (ctx_len) oe_memcpy(in + 4, ctx, ctx_len);
    oe_blake3_keyed_hash(vault->entries[parent_handle.slot].secret, in, 4u + ctx_len, drv);
    rc = key_put(vault, caps, child_cap_id, OE_KEY_K_SIGN, drv,
                 vault->entries[parent_handle.slot].pub_id, out_child_handle);
    oe_crypto_wipe(in, 64u);
    oe_crypto_wipe(drv, 32u);
    return rc;
}

int32_t oe_key_vault_revoke(oe_key_vault_t *vault, oe_key_handle_t handle) {
    if (!cap_vault_ok(vault) || handle.slot >= OE_CAP_KEY_SLOTS)
        return OE_CAP_E_ARG;
    const oe_key_entry_t *e = &vault->entries[handle.slot];
    if (e->state != OE_KEY_ST_ACTIVE || e->gen16 != handle.gen16 ||
        e->bound_cap_id != handle.cap_id)
        return OE_CAP_E_NOT_FOUND;
    key_wipe_i(vault, handle.slot);
    return OE_CAP_OK;
}

uint32_t oe_key_vault_reap_revoked(oe_key_vault_t *vault,
                                   const oe_cap_table_t *caps) {
    if (!cap_vault_ok(vault) || !cap_tbl_ok(caps)) return 0u;
    uint32_t n = 0u;
    for (uint32_t i = 0u; i < OE_CAP_KEY_SLOTS; i++) {
        const oe_key_entry_t *e = &vault->entries[i];
        if (e->state != OE_KEY_ST_ACTIVE) continue;
        int32_t ci = cap_resolve(caps, e->bound_cap_id);
        if (ci < 0 || caps->slots[ci].epoch < caps->min_live_epoch) {
            key_wipe_i(vault, i);
            n++;
        }
    }
    return n;
}

void oe_key_vault_wipe(oe_key_vault_t *vault) {
    if (vault) oe_crypto_wipe(vault, sizeof(*vault));
}
