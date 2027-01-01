/*
 * bootstrap v0.1 — BNC-FDA Network Calculus, CGA-v6, NAT64 & BNW1 Transport
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero __int128
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#include "oe_net.h"
#include "oe_crypto.h"
#include "oe_slab.h"
#include "oe_vm.h"

#define OE_BNC_LOOP_META_BYTES  8u
#define OE_BNC_COOP_META_BYTES  12u
#define OE_BNC_LOOP_HDR_BYTES   (OE_BNC_LOOP_META_BYTES + OE_BNW1_HDR_BYTES)
#define OE_BNC_COOP_HDR_BYTES   (OE_BNC_COOP_META_BYTES + OE_BNW1_HDR_BYTES)
#define OE_BNC_REPLAY_WIN       64u

static const uint8_t k_nat64_pfx[2][12] = {
    { 0x00u, 0x64u, 0xFFu, 0x9Bu, 0x00u, 0x00u,
      0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u },
    { 0xFDu, 0x00u, 0xB0u, 0x07u, 0x00u, 0x00u,
      0xFFu, 0xFFu, 0x64u, 0x9Bu, 0x00u, 0x00u }
};

/* ── Compact Shared Helpers (Size-Optimized for wasm32 -Oz) ───────────────── */
static bool bnc_alpha_ok(const oe_bnc_alpha_t *a) {
    return a && a->rate_bps <= OE_BNC_MAX_RATE_BPS
             && a->burst_bytes <= OE_BNC_MAX_BURST_BYTES;
}

static bool bnc_beta_ok(const oe_bnc_beta_t *b) {
    return b && b->rate_bps <= OE_BNC_MAX_RATE_BPS
             && b->lat_ns <= OE_BNC_MAX_TIME_NS;
}

static bool bnc_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a > (UINT64_MAX - b)) {
        return false;
    }
    *out = a + b;
    return true;
}

static bool bnc_mul_div_u64(uint64_t x, uint64_t y, uint64_t den,
                            bool ceil_mode, uint64_t *out, uint64_t *rem_out) {
    if (den == 0u) {
        return false;
    }
    oe_u128_t num = oe_mul64(x, y);
    if (rem_out) {
        num = oe_u128_add(num, oe_u128_from_u64(*rem_out));
    }
    oe_u128_t q = { 0u, 0u };
    uint64_t r = 0u;
    bool ok = ceil_mode ? oe_u128_div_u64_ceil(num, den, &q)
                        : oe_u128_div_u64_floor(num, den, &q, &r);
    if (!ok || q.hi != 0u) {
        return false;
    }
    *out = q.lo;
    if (rem_out && !ceil_mode) {
        *rem_out = r;
    }
    return true;
}

static bool bnc_mul_le_mul(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    return oe_u128_cmp(oe_mul64(a, b), oe_mul64(c, d)) <= 0;
}

static bool bnc_slice_ok(uint32_t off, uint32_t cap, uint32_t arena_cap) {
    return cap > 0u && off <= arena_cap && cap <= (arena_cap - off);
}

static bool bnc_hdr_fields_ok(const oe_bnw1_hdr_t *h) {
    if (h->magic != OE_MAGIC_BNW1 || h->version != OE_BNW1_VERSION ||
        h->phy_id > OE_PHY_NATIVE || (h->flags & ~OE_BNW_F_VALID_MASK) != 0u) {
        return false;
    }
    if (h->frag_ctrl != 0u) {
        uint32_t idx = (uint32_t)((h->frag_ctrl >> 4) & 0x0Fu);
        uint32_t tot = (uint32_t)(h->frag_ctrl & 0x0Fu);
        uint32_t max_tot = (h->phy_id == OE_PHY_WEBRTC)
                         ? OE_BNW1_WEBRTC_MAX_FRAGS : OE_BNW1_MAX_FRAGS;
        if (tot == 0u || tot > max_tot || idx >= tot) {
            return false;
        }
    }
    return !(h->phy_id == OE_PHY_WEBRTC && h->payload_len > OE_BNW1_WEBRTC_MTU);
}

static void bnc_emit_wit(bsw1_core_t *wit, uint16_t code, uint32_t obj_id,
                         uint32_t rule_id, uint64_t actual, uint64_t limit,
                         uint64_t need) {
    if (!wit) {
        return;
    }
    oe_memset(wit, 0, sizeof(*wit));
    wit->magic = OE_MAGIC_BSW1;
    wit->code = code;
    wit->domain = (uint8_t)OE_DOM_NET;
    wit->obj_id = obj_id;
    wit->rule_id = rule_id;
    wit->actual = actual;
    wit->limit = limit;
    wit->need = need;
}

static int32_t bnc_node_find(const oe_bnc_node_t *nodes, uint32_t cnt,
                             uint16_t node_id) {
    for (uint32_t i = 0u; i < cnt; i++) {
        if (nodes[i].node_id == node_id) {
            return (int32_t)i;
        }
    }
    return -1;
}

static void bnc_ring_wr(uint32_t cap, uint32_t pos, uint8_t *ring,
                        const uint8_t *src, uint32_t len) {
    for (uint32_t i = 0u; i < len; i++) {
        ring[(pos + i) % cap] = src[i];
    }
}

static void bnc_ring_rd(uint32_t cap, uint32_t pos, const uint8_t *ring,
                        uint8_t *dst, uint32_t len) {
    for (uint32_t i = 0u; i < len; i++) {
        dst[i] = ring[(pos + i) % cap];
    }
}

static void bnw1_pack_raw(uint8_t out[OE_BNW1_HDR_BYTES], uint8_t flags,
                          uint8_t phy_id, uint8_t hop_limit, uint32_t flow_id,
                          uint64_t seq, uint16_t payload_len,
                          uint16_t frag_ctrl) {
    oe_store_le32(out + 0, OE_MAGIC_BNW1);
    out[4] = OE_BNW1_VERSION;
    out[5] = flags;
    out[6] = phy_id;
    out[7] = hop_limit;
    oe_store_le32(out + 8, flow_id);
    oe_store_le64(out + 12, seq);
    oe_store_le16(out + 20, payload_len);
    oe_store_le16(out + 22, frag_ctrl);
    oe_store_le32(out + 24, oe_crc32c(0u, out, OE_BNW1_CRC_SPAN));
}

static int32_t bnw1_unpack_hdr(const uint8_t wire[OE_BNW1_HDR_BYTES],
                               oe_bnw1_hdr_t *out) {
    oe_bnw1_hdr_t h;
    h.magic = oe_load_le32(wire + 0);
    h.version = wire[4];
    h.flags = wire[5];
    h.phy_id = wire[6];
    h.hop_limit = wire[7];
    h.flow_id = oe_load_le32(wire + 8);
    h.seq_lo = oe_load_le32(wire + 12);
    h.seq_hi = oe_load_le32(wire + 16);
    h.payload_len = oe_load_le16(wire + 20);
    h.frag_ctrl = oe_load_le16(wire + 22);
    h.hdr_crc32c = oe_load_le32(wire + 24);
    if (h.magic != OE_MAGIC_BNW1) {
        return OE_NET_E_MAGIC;
    }
    if (h.version != OE_BNW1_VERSION) {
        return OE_NET_E_VERSION;
    }
    if (oe_crc32c(0u, wire, OE_BNW1_CRC_SPAN) != h.hdr_crc32c) {
        return OE_NET_E_CRC;
    }
    if (!bnc_hdr_fields_ok(&h)) {
        return (h.phy_id > OE_PHY_NATIVE) ? OE_NET_E_PHY : OE_NET_E_BOUNDS;
    }
    *out = h;
    return OE_NET_OK;
}

static int32_t bnc_ring_push(oe_bnc_ring_t *r, uint8_t *buf, uint8_t phy_id,
                             uint32_t flow_id, uint8_t flags, uint64_t seq,
                             const uint8_t *meta, uint32_t meta_len,
                             const uint8_t *pl, uint16_t len) {
    uint32_t hdr_tot = meta_len + OE_BNW1_HDR_BYTES;
    uint32_t need = hdr_tot + (uint32_t)len;
    if (need > (r->cap - r->used)) {
        r->dropped++;
        return OE_NET_E_FULL;
    }
    uint8_t hbuf[OE_BNC_COOP_HDR_BYTES];
    oe_memcpy(hbuf, meta, meta_len);
    bnw1_pack_raw(hbuf + meta_len, flags, phy_id, OE_BNW1_DEFAULT_HOP_LIMIT,
                  flow_id, seq, len, 0u);
    bnc_ring_wr(r->cap, r->tail, buf, hbuf, hdr_tot);
    r->tail = (r->tail + hdr_tot) % r->cap;
    bnc_ring_wr(r->cap, r->tail, buf, pl, len);
    r->tail = (r->tail + len) % r->cap;
    r->used += need;
    r->count++;
    return OE_NET_OK;
}

static int32_t bnc_ring_pop(oe_bnc_ring_t *r, const uint8_t *buf,
                            uint32_t meta_len, uint8_t *meta_out,
                            oe_bnw1_hdr_t *out_hdr, uint8_t *out_pl,
                            uint16_t cap) {
    uint32_t hdr_tot = meta_len + OE_BNW1_HDR_BYTES;
    if (r->count == 0u || r->used < hdr_tot) {
        return OE_NET_E_EMPTY;
    }
    uint8_t hbuf[OE_BNC_COOP_HDR_BYTES];
    bnc_ring_rd(r->cap, r->head, buf, hbuf, hdr_tot);
    oe_bnw1_hdr_t h;
    int32_t rc = bnw1_unpack_hdr(hbuf + meta_len, &h);
    if (rc != OE_NET_OK) {
        return rc;
    }
    uint32_t need = hdr_tot + (uint32_t)h.payload_len;
    if (need > r->used || h.payload_len > cap || (h.payload_len > 0u && !out_pl)) {
        return OE_NET_E_BOUNDS;
    }
    uint32_t pos = (r->head + hdr_tot) % r->cap;
    bnc_ring_rd(r->cap, pos, buf, out_pl, h.payload_len);
    r->head = (pos + h.payload_len) % r->cap;
    r->used -= need;
    r->count--;
    oe_memcpy(meta_out, hbuf, meta_len);
    *out_hdr = h;
    return OE_NET_OK;
}

/* ── BNC-v1 Exact D0=10^9 Arithmetic & Calculus ───────────────────────────── */
static int32_t bnc_rat_to_fda(uint64_t num, uint64_t den, bool is_ceil,
                              uint64_t *out_bps) {
    uint64_t r = 0u;
    if (!out_bps || den == 0u) {
        return OE_NET_E_ARG;
    }
    if (!bnc_mul_div_u64(num, OE_BNC_D0, den, is_ceil, &r, NULL) ||
        r > OE_BNC_MAX_RATE_BPS) {
        return OE_NET_E_OVERFLOW;
    }
    *out_bps = r;
    return OE_NET_OK;
}

int32_t oe_bnc_rat_to_fda_ceil(uint64_t num, uint64_t den, uint64_t *out_bps) {
    return bnc_rat_to_fda(num, den, true, out_bps);
}

int32_t oe_bnc_rat_to_fda_floor(uint64_t num, uint64_t den, uint64_t *out_bps) {
    return bnc_rat_to_fda(num, den, false, out_bps);
}

int32_t oe_bnc_alpha_scaled(const oe_bnc_alpha_t *a, uint64_t t_ns,
                            oe_u128_t *out_d0) {
    if (!bnc_alpha_ok(a) || !out_d0) {
        return OE_NET_E_ARG;
    }
    if (t_ns > OE_BNC_MAX_TIME_NS) {
        return OE_NET_E_OVERFLOW;
    }
    if (t_ns == 0u) {
        out_d0->lo = 0u;
        out_d0->hi = 0u;
        return OE_NET_OK;
    }
    return oe_u128_add_checked(oe_mul64(a->rate_bps, t_ns),
                               oe_mul64(a->burst_bytes, OE_BNC_D0), out_d0)
         ? OE_NET_OK : OE_NET_E_OVERFLOW;
}

int32_t oe_bnc_beta_scaled(const oe_bnc_beta_t *b, uint64_t t_ns,
                           oe_u128_t *out_d0) {
    if (!bnc_beta_ok(b) || !out_d0) {
        return OE_NET_E_ARG;
    }
    if (t_ns > OE_BNC_MAX_TIME_NS) {
        return OE_NET_E_OVERFLOW;
    }
    if (t_ns <= b->lat_ns) {
        out_d0->lo = 0u;
        out_d0->hi = 0u;
    } else {
        *out_d0 = oe_mul64(b->rate_bps, t_ns - b->lat_ns);
    }
    return OE_NET_OK;
}

int32_t oe_bnc_alpha_eval(const oe_bnc_alpha_t *a, uint64_t t_ns,
                          uint64_t *out_bytes) {
    uint64_t q = 0u;
    if (!bnc_alpha_ok(a) || !out_bytes) {
        return OE_NET_E_ARG;
    }
    if (t_ns > OE_BNC_MAX_TIME_NS) {
        return OE_NET_E_OVERFLOW;
    }
    if (t_ns == 0u) {
        *out_bytes = 0u;
        return OE_NET_OK;
    }
    return (bnc_mul_div_u64(a->rate_bps, t_ns, OE_BNC_D0, true, &q, NULL) &&
            bnc_add_u64(a->burst_bytes, q, out_bytes))
         ? OE_NET_OK : OE_NET_E_OVERFLOW;
}

int32_t oe_bnc_beta_eval(const oe_bnc_beta_t *b, uint64_t t_ns,
                         uint64_t *out_bytes) {
    if (!bnc_beta_ok(b) || !out_bytes) {
        return OE_NET_E_ARG;
    }
    if (t_ns > OE_BNC_MAX_TIME_NS) {
        return OE_NET_E_OVERFLOW;
    }
    if (t_ns <= b->lat_ns) {
        *out_bytes = 0u;
        return OE_NET_OK;
    }
    return bnc_mul_div_u64(b->rate_bps, t_ns - b->lat_ns, OE_BNC_D0,
                           false, out_bytes, NULL)
         ? OE_NET_OK : OE_NET_E_OVERFLOW;
}

static int32_t bnc_bounds_raw(uint64_t r, uint64_t b_bytes, uint64_t R,
                              uint64_t T_ns, uint64_t *q_out, uint64_t *d_out) {
    if (r > OE_BNC_MAX_RATE_BPS || b_bytes > OE_BNC_MAX_BURST_BYTES ||
        R > OE_BNC_MAX_RATE_BPS || T_ns > OE_BNC_MAX_TIME_NS) {
        return OE_NET_E_ARG;
    }
    if (R == 0u || r > R) {
        return OE_NET_E_UNSTABLE;
    }
    uint64_t rt = 0u;
    uint64_t bd = 0u;
    if (!bnc_mul_div_u64(r, T_ns, OE_BNC_D0, true, &rt, NULL) ||
        !bnc_add_u64(b_bytes, rt, q_out) ||
        !bnc_mul_div_u64(b_bytes, OE_BNC_D0, R, true, &bd, NULL) ||
        !bnc_add_u64(T_ns, bd, d_out)) {
        return OE_NET_E_OVERFLOW;
    }
    return OE_NET_OK;
}

int32_t oe_bnc_bounds(const oe_bnc_alpha_t *a, const oe_bnc_beta_t *b,
                      oe_bnc_bounds_t *out) {
    if (!a || !b || !out) {
        return OE_NET_E_ARG;
    }
    return bnc_bounds_raw(a->rate_bps, a->burst_bytes, b->rate_bps, b->lat_ns,
                          &out->q_max_bytes, &out->d_max_ns);
}

int32_t oe_bnc_beta_concat(const oe_bnc_beta_t *a, const oe_bnc_beta_t *b,
                           oe_bnc_beta_t *out) {
    if (!bnc_beta_ok(a) || !bnc_beta_ok(b) || !out) {
        return OE_NET_E_ARG;
    }
    if (a->lat_ns > (OE_BNC_MAX_TIME_NS - b->lat_ns)) {
        return OE_NET_E_OVERFLOW;
    }
    uint64_t r_min = (a->rate_bps < b->rate_bps) ? a->rate_bps : b->rate_bps;
    uint64_t lat = a->lat_ns + b->lat_ns;
    uint8_t st = (uint8_t)(a->strict != 0u && b->strict != 0u);
    oe_memset(out, 0, sizeof(*out));
    out->rate_bps = r_min;
    out->lat_ns = lat;
    out->strict = st;
    return OE_NET_OK;
}

int32_t oe_bnc_beta_concat_path(const oe_bnc_beta_t *hops, uint32_t hop_count,
                                oe_bnc_beta_t *out) {
    if (!hops || hop_count == 0u || !out || !bnc_beta_ok(&hops[0])) {
        return OE_NET_E_ARG;
    }
    oe_bnc_beta_t acc = hops[0];
    for (uint32_t i = 1u; i < hop_count; i++) {
        int32_t rc = oe_bnc_beta_concat(&acc, &hops[i], &acc);
        if (rc != OE_NET_OK) {
            return rc;
        }
    }
    *out = acc;
    return OE_NET_OK;
}

int32_t oe_bnc_alpha_depart(const oe_bnc_alpha_t *a, const oe_bnc_beta_t *b,
                            oe_bnc_alpha_t *out) {
    uint64_t q = 0u;
    uint64_t d = 0u;
    if (!a || !b || !out) {
        return OE_NET_E_ARG;
    }
    int32_t rc = bnc_bounds_raw(a->rate_bps, a->burst_bytes,
                                b->rate_bps, b->lat_ns, &q, &d);
    if (rc != OE_NET_OK) {
        return rc;
    }
    if (q > OE_BNC_MAX_BURST_BYTES) {
        return OE_NET_E_OVERFLOW;
    }
    out->rate_bps = a->rate_bps;
    out->burst_bytes = q;
    return OE_NET_OK;
}

bool oe_bnc_exact_backlog_ok(uint64_t r_eff_bps, uint64_t t_res_ns,
                             uint64_t b_eff_bytes, uint64_t buf_cap_bytes) {
    return b_eff_bytes <= buf_cap_bytes
        && bnc_mul_le_mul(r_eff_bps, t_res_ns,
                          buf_cap_bytes - b_eff_bytes, OE_BNC_D0);
}

bool oe_bnc_exact_delay_ok(uint64_t b_eff_bytes, uint64_t r_res_bps,
                           uint64_t t_res_ns, uint64_t wcet_ns,
                           uint64_t d_max_ns) {
    uint64_t t_tot = 0u;
    return bnc_add_u64(t_res_ns, wcet_ns, &t_tot)
        && t_tot <= d_max_ns
        && bnc_mul_le_mul(b_eff_bytes, OE_BNC_D0, d_max_ns - t_tot, r_res_bps);
}

/* ── NAT64 Expansion (Matches Lean Bootstrap.NetCalc) ─────────────────────── */
uint32_t oe_bnc_nat64_expansion(uint16_t edge_flags) {
    if ((edge_flags & OE_NET_E_NAT64_V4) == 0u) {
        return OE_NAT64_EXP_NONE;
    }
    return ((edge_flags & OE_NET_E_NAT64_DESTOPT) != 0u)
         ? OE_NAT64_EXP_V6_DESTOPT : OE_NAT64_EXP_V4_TO_V6;
}

int32_t oe_bnc_nat64_scale_ceil(uint64_t val, uint32_t l_min,
                                uint32_t exp_bytes, uint64_t *out_scaled) {
    if (!out_scaled || l_min == 0u) {
        return OE_NET_E_ARG;
    }
    if (exp_bytes == 0u) {
        *out_scaled = val;
        return OE_NET_OK;
    }
    if (l_min > (UINT32_MAX - exp_bytes)) {
        return OE_NET_E_OVERFLOW;
    }
    return bnc_mul_div_u64(val, (uint64_t)l_min + exp_bytes, l_min,
                           true, out_scaled, NULL)
         ? OE_NET_OK : OE_NET_E_OVERFLOW;
}

/* ── Topology Admission (O(|V| + |E|), Kahn Cycle Check, PGPS, NAT64) ─────── */
int32_t oe_bnc_admit_topology(const oe_bnc_node_t *nodes, uint32_t node_cnt,
                              const oe_bnc_edge_t *edges, uint32_t edge_cnt,
                              bool replay_mode, bsw1_core_t *out_wit) {
    if (!nodes || node_cnt == 0u || node_cnt > OE_BNC_MAX_TOPO_NODES ||
        edge_cnt > OE_BNC_MAX_TOPO_EDGES || (edge_cnt > 0u && !edges)) {
        return OE_NET_E_ARG;
    }

    uint64_t pgps_sum[OE_BNC_MAX_TOPO_NODES];
    uint8_t  indeg[OE_BNC_MAX_TOPO_NODES];
    uint8_t  queue[OE_BNC_MAX_TOPO_NODES];
    uint8_t  esrc[OE_BNC_MAX_TOPO_EDGES];
    uint8_t  edst[OE_BNC_MAX_TOPO_EDGES];
    oe_memset(pgps_sum, 0, sizeof(pgps_sum));
    oe_memset(indeg, 0, sizeof(indeg));

    for (uint32_t i = 0u; i < node_cnt; i++) {
        if (nodes[i].r_cap_bps > OE_BNC_MAX_RATE_BPS ||
            nodes[i].t_lat_ns > OE_BNC_MAX_TIME_NS ||
            bnc_node_find(nodes, i, nodes[i].node_id) >= 0) {
            return OE_NET_E_ARG;
        }
        if (nodes[i].pgps_used_bps > nodes[i].r_cap_bps) {
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_PGPS_OVER,
                         nodes[i].node_id, 5u, nodes[i].pgps_used_bps,
                         nodes[i].r_cap_bps, nodes[i].r_cap_bps);
            return OE_NET_E_PGPS;
        }
    }

    for (uint32_t i = 0u; i < edge_cnt; i++) {
        const oe_bnc_edge_t *e = &edges[i];
        int32_t si = bnc_node_find(nodes, node_cnt, e->src_node);
        int32_t di = bnc_node_find(nodes, node_cnt, e->dst_node);
        if (si < 0 || di < 0 || e->phy_id > OE_PHY_NATIVE || e->amp_den == 0u) {
            return OE_NET_E_ARG;
        }
        if (replay_mode && e->phy_id >= OE_PHY_WEBRTC) {
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_CAP_MISSING,
                         e->edge_id, 6u, e->phy_id, OE_PHY_SHMEM, 0u);
            return OE_NET_E_VEIL;
        }
        if (si == di) {
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_CYCLE_UNSHAP,
                         e->edge_id, 3u, e->src_node, e->dst_node, 1u);
            return OE_NET_E_CYCLE;
        }
        if ((e->flags & OE_NET_E_CAP_AMP) == 0u && e->amp_num > e->amp_den) {
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_CAP_MISSING,
                         e->edge_id, 4u, e->amp_num, e->amp_den, e->amp_den);
            return OE_NET_E_AMP;
        }

        uint32_t exp_b = oe_bnc_nat64_expansion(e->flags);
        uint64_t r_eff = e->r0_bps;
        uint64_t b_eff = e->b0_bytes;
        if (exp_b > 0u) {
            if (e->l_min < OE_NAT64_EXP_V4_TO_V6) {
                return OE_NET_E_ARG;
            }
            if (oe_bnc_nat64_scale_ceil(r_eff, e->l_min, exp_b, &r_eff) != OE_NET_OK ||
                oe_bnc_nat64_scale_ceil(b_eff, e->l_min, exp_b, &b_eff) != OE_NET_OK) {
                return OE_NET_E_OVERFLOW;
            }
        }

        uint64_t q_max = 0u;
        uint64_t d_max = 0u;
        int32_t brc = bnc_bounds_raw(r_eff, b_eff, e->r_res_bps, e->t_res_ns,
                                     &q_max, &d_max);
        if (brc == OE_NET_E_UNSTABLE) {
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_UNSTABLE,
                         e->edge_id, 0u, r_eff, e->r_res_bps, r_eff);
            return brc;
        }
        if (brc != OE_NET_OK) {
            return brc;
        }
        if (q_max > e->buf_cap_bytes) {
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_BACKLOG_OVER,
                         e->edge_id, 1u, q_max, e->buf_cap_bytes, q_max);
            return OE_NET_E_BACKLOG;
        }
        uint64_t d_act = UINT64_MAX;
        if (!bnc_add_u64(d_max, e->clu_wcet_ns, &d_act) || d_act > e->d_max_ns) {
            uint64_t t_tot = 0u;
            uint64_t need_r = 0u;
            if (bnc_add_u64(e->t_res_ns, e->clu_wcet_ns, &t_tot) &&
                e->d_max_ns > t_tot) {
                (void)bnc_mul_div_u64(b_eff, OE_BNC_D0, e->d_max_ns - t_tot,
                                      true, &need_r, NULL);
            }
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_DELAY_OVER,
                         e->edge_id, 2u, d_act, e->d_max_ns, need_r);
            return OE_NET_E_DELAY;
        }
        if (!bnc_add_u64(pgps_sum[si], e->r_res_bps, &pgps_sum[si])) {
            return OE_NET_E_OVERFLOW;
        }
        if (pgps_sum[si] > nodes[si].r_cap_bps) {
            bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_PGPS_OVER,
                         nodes[si].node_id, 5u, pgps_sum[si],
                         nodes[si].r_cap_bps, nodes[si].r_cap_bps);
            return OE_NET_E_PGPS;
        }
        esrc[i] = (uint8_t)si;
        edst[i] = (uint8_t)di;
        indeg[di] = (uint8_t)(indeg[di] + 1u);
    }

    uint32_t qh = 0u;
    uint32_t qt = 0u;
    for (uint32_t i = 0u; i < node_cnt; i++) {
        if (indeg[i] == 0u) {
            queue[qt++] = (uint8_t)i;
        }
    }
    while (qh < qt) {
        uint8_t u = queue[qh++];
        for (uint32_t i = 0u; i < edge_cnt; i++) {
            if (esrc[i] == u && --indeg[edst[i]] == 0u) {
                queue[qt++] = edst[i];
            }
        }
    }
    if (qt != node_cnt) {
        bnc_emit_wit(out_wit, (uint16_t)BSV_E_NET_CYCLE_UNSHAP,
                     0u, 3u, qt, node_cnt, node_cnt);
        return OE_NET_E_CYCLE;
    }
    return OE_NET_OK;
}

/* ── Token-Bucket & Strict Rate-Latency Shaper ────────────────────────────── */
static void bnc_accum_credit(uint64_t rate_bps, uint64_t dt_ns, uint64_t cap,
                             uint64_t *val, uint64_t *rem) {
    uint64_t add = 0u;
    uint64_t r = *rem;
    if (!bnc_mul_div_u64(rate_bps, dt_ns, OE_BNC_D0, false, &add, &r) ||
        add >= (cap - *val)) {
        *val = cap;
        *rem = 0u;
    } else {
        *val += add;
        *rem = r;
    }
}

int32_t oe_bnc_shaper_init(oe_bnc_shaper_t *s, const oe_bnc_alpha_t *a,
                           const oe_bnc_beta_t *b, uint64_t buf_cap_bytes,
                           uint8_t flags) {
    uint64_t q_max = 0u;
    uint64_t d_max = 0u;
    if (!s || !a || !b) {
        return OE_NET_E_ARG;
    }
    int32_t rc = bnc_bounds_raw(a->rate_bps, a->burst_bytes,
                                b->rate_bps, b->lat_ns, &q_max, &d_max);
    if (rc != OE_NET_OK) {
        return rc;
    }
    if (buf_cap_bytes < q_max) {
        return OE_NET_E_BACKLOG;
    }
    oe_memset(s, 0, sizeof(*s));
    s->r_bps = a->rate_bps;
    s->b_bytes = a->burst_bytes;
    s->R_bps = b->rate_bps;
    s->T_ns = b->lat_ns;
    s->q_max_bytes = q_max;
    s->d_max_ns = d_max;
    s->buf_cap_bytes = buf_cap_bytes;
    s->tok_bytes = a->burst_bytes;
    s->flags = flags;
    return OE_NET_OK;
}

int32_t oe_bnc_shaper_advance(oe_bnc_shaper_t *s, uint64_t now_ns) {
    if (!s) {
        return OE_NET_E_ARG;
    }
    if (s->started == 0u) {
        s->last_ns = now_ns;
        s->started = 1u;
        return OE_NET_OK;
    }
    if (now_ns < s->last_ns) {
        return OE_NET_E_CLOCK;
    }
    uint64_t prev = s->last_ns;
    s->last_ns = now_ns;
    if (now_ns == prev) {
        return OE_NET_OK;
    }
    bnc_accum_credit(s->r_bps, now_ns - prev, s->b_bytes,
                     &s->tok_bytes, &s->tok_rem);
    if (s->busy != 0u) {
        uint64_t svc_start = UINT64_MAX;
        (void)bnc_add_u64(s->busy_start_ns, s->T_ns, &svc_start);
        uint64_t eff = (prev > svc_start) ? prev : svc_start;
        if (now_ns > eff) {
            bnc_accum_credit(s->R_bps, now_ns - eff, s->q_bytes,
                             &s->svc_credit, &s->svc_rem);
        }
    }
    return OE_NET_OK;
}

int32_t oe_bnc_shaper_admit(oe_bnc_shaper_t *s, uint64_t frame_bytes,
                            uint64_t now_ns) {
    int32_t rc = oe_bnc_shaper_advance(s, now_ns);
    if (rc != OE_NET_OK) {
        return rc;
    }
    bool pol = (s->flags & OE_BNC_FLOW_F_POLICED) != 0u;
    if (pol && frame_bytes > s->tok_bytes) {
        s->policed_frames++;
        return OE_NET_E_RATE;
    }
    if (frame_bytes > s->buf_cap_bytes ||
        s->q_bytes > (s->buf_cap_bytes - frame_bytes)) {
        s->dropped_frames++;
        return OE_NET_E_FULL;
    }
    if (pol) {
        s->tok_bytes -= frame_bytes;
    }
    if (s->busy == 0u) {
        s->busy = 1u;
        s->busy_start_ns = now_ns;
        s->svc_credit = 0u;
        s->svc_rem = 0u;
    }
    s->q_bytes += frame_bytes;
    if (s->q_bytes > s->q_obs_max) {
        s->q_obs_max = s->q_bytes;
    }
    if (s->q_bytes > s->q_max_bytes) {
        s->violations++;
    }
    s->tx_frames++;
    s->tx_bytes += frame_bytes;
    return OE_NET_OK;
}

int32_t oe_bnc_shaper_depart(oe_bnc_shaper_t *s, uint64_t frame_bytes,
                             uint64_t enq_ns, uint64_t now_ns) {
    if (!s || s->busy == 0u || frame_bytes > s->q_bytes ||
        frame_bytes > s->svc_credit) {
        return OE_NET_E_EMPTY;
    }
    uint64_t d = (now_ns >= enq_ns) ? (now_ns - enq_ns) : 0u;
    if (d > s->d_obs_max_ns) {
        s->d_obs_max_ns = d;
    }
    if (d > s->d_max_ns) {
        s->violations++;
    }
    s->svc_credit -= frame_bytes;
    s->q_bytes -= frame_bytes;
    if (s->q_bytes == 0u) {
        s->busy = 0u;
        s->svc_credit = 0u;
        s->svc_rem = 0u;
    }
    s->rx_frames++;
    s->rx_bytes += frame_bytes;
    return OE_NET_OK;
}

bool oe_bnc_shaper_next_tx_ns(const oe_bnc_shaper_t *s, uint64_t head_bytes,
                              uint64_t *out_ns) {
    if (!s || !out_ns || s->busy == 0u || head_bytes > s->q_bytes ||
        s->R_bps == 0u) {
        return false;
    }
    if (s->svc_credit >= head_bytes) {
        *out_ns = s->last_ns;
        return true;
    }
    uint64_t svc_start = UINT64_MAX;
    (void)bnc_add_u64(s->busy_start_ns, s->T_ns, &svc_start);
    uint64_t base = (s->last_ns > svc_start) ? s->last_ns : svc_start;
    oe_u128_t num = oe_mul64(head_bytes - s->svc_credit, OE_BNC_D0);
    oe_u128_t rem = oe_u128_from_u64(s->svc_rem);
    oe_u128_t q = { 0u, 0u };
    num = (oe_u128_cmp(num, rem) > 0) ? oe_u128_sub(num, rem)
                                      : oe_u128_from_u64(0u);
    return oe_u128_div_u64_ceil(num, s->R_bps, &q)
        && q.hi == 0u
        && bnc_add_u64(base, q.lo, out_ns);
}

int32_t oe_bnc_calc_snap(const oe_bnc_shaper_t *s, oe_bnc_metrics_t *out) {
    if (!s || !out) {
        return OE_NET_E_ARG;
    }
    out->q_obs_max = s->q_obs_max;
    out->q_max_bytes = s->q_max_bytes;
    out->d_obs_max_ns = s->d_obs_max_ns;
    out->d_max_ns = s->d_max_ns;
    out->tx_frames = s->tx_frames;
    out->rx_frames = s->rx_frames;
    out->policed_frames = s->policed_frames;
    out->dropped_frames = s->dropped_frames;
    out->violations = s->violations;
    out->q_cur_bytes = (uint32_t)((s->q_bytes <= UINT32_MAX)
                                  ? s->q_bytes : UINT32_MAX);
    return OE_NET_OK;
}

/* ── CGA-v6 Addressing & RFC 6598 NAT64 (100.64.0.0/10) ───────────────────── */
void oe_bnc_cga_v6(const uint8_t pk[32], uint16_t enclave16,
                   uint8_t out_ip6[16]) {
    oe_derive_cga_v6(pk, enclave16, out_ip6);
}

void oe_bnc_cga_mac(const uint8_t ip6[16], uint8_t out_mac[6]) {
    out_mac[0] = (uint8_t)((ip6[8] & 0xFCu) | 0x02u);
    oe_memcpy(out_mac + 1, ip6 + 9, 5u);
}

bool oe_bnc_ip6_is_ula(const uint8_t ip6[16]) {
    static const uint8_t pfx[6] = { 0xFDu, 0x00u, 0xB0u, 0x07u, 0x00u, 0x00u };
    return oe_memcmp(ip6, pfx, 6u) == 0;
}

int32_t oe_bnc_nat64_v4_from_enclave(uint16_t enclave16, uint8_t host8,
                                     uint8_t out_ip4[4]) {
    if (!out_ip4) {
        return OE_NET_E_ARG;
    }
    if (enclave16 > OE_NAT64_DIRECT_ENC_MAX) {
        return OE_NET_E_NAT64_RANGE;
    }
    out_ip4[0] = 100u;
    out_ip4[1] = (uint8_t)(64u + (enclave16 >> 8));
    out_ip4[2] = (uint8_t)(enclave16 & 0xFFu);
    out_ip4[3] = host8;
    return OE_NET_OK;
}

int32_t oe_bnc_nat64_enclave_from_v4(const uint8_t ip4[4],
                                     uint16_t *out_enclave16,
                                     uint8_t *out_host8) {
    if (!ip4 || !out_enclave16 || !out_host8) {
        return OE_NET_E_ARG;
    }
    if (ip4[0] != 100u || (ip4[1] & 0xC0u) != 0x40u) {
        return OE_NET_E_NAT64_RANGE;
    }
    *out_enclave16 = (uint16_t)(((uint16_t)(ip4[1] - 64u) << 8) | ip4[2]);
    *out_host8 = ip4[3];
    return OE_NET_OK;
}

int32_t oe_bnc_nat64_ip4_to_ip6(const uint8_t ip4[4], bool local_prefix,
                                uint8_t out_ip6[16]) {
    if (!ip4 || !out_ip6) {
        return OE_NET_E_ARG;
    }
    oe_memcpy(out_ip6, k_nat64_pfx[local_prefix ? 1 : 0], 12u);
    oe_memcpy(out_ip6 + 12, ip4, 4u);
    return OE_NET_OK;
}

int32_t oe_bnc_nat64_ip6_to_ip4(const uint8_t ip6[16], uint8_t out_ip4[4],
                                bool *out_local) {
    if (!ip6 || !out_ip4) {
        return OE_NET_E_ARG;
    }
    for (uint32_t k = 0u; k < 2u; k++) {
        if (oe_memcmp(ip6, k_nat64_pfx[k], 12u) == 0) {
            oe_memcpy(out_ip4, ip6 + 12, 4u);
            if (out_local) {
                *out_local = (k == 1u);
            }
            return OE_NET_OK;
        }
    }
    return OE_NET_E_NAT64_RANGE;
}

static int32_t nat64_find(const oe_nat64_table_t *tbl, const uint8_t *key,
                          uint32_t len, uint64_t now_ns) {
    for (uint32_t i = 0u; i < OE_NAT64_MAX_SLOTS; i++) {
        const oe_nat64_slot_t *sl = &tbl->slots[i];
        if (sl->active != 0u && now_ns < sl->expires_ns &&
            oe_memcmp((len == 16u) ? sl->ip6 : sl->ip4, key, len) == 0) {
            return (int32_t)i;
        }
    }
    return -1;
}

void oe_nat64_table_init(oe_nat64_table_t *tbl) {
    if (tbl) {
        oe_memset(tbl, 0, sizeof(*tbl));
    }
}

int32_t oe_nat64_bind(oe_nat64_table_t *tbl, const uint8_t ip6[16],
                      uint16_t enclave16, uint8_t host_hint,
                      uint64_t now_ns, uint64_t ttl_ns, uint8_t out_ip4[4]) {
    uint64_t exp_ns = 0u;
    if (!tbl || !ip6 || !out_ip4 || ttl_ns == 0u ||
        !bnc_add_u64(now_ns, ttl_ns, &exp_ns)) {
        return OE_NET_E_ARG;
    }
    int32_t hit = nat64_find(tbl, ip6, 16u, now_ns);
    if (hit >= 0) {
        tbl->slots[hit].expires_ns = exp_ns;
        oe_memcpy(out_ip4, tbl->slots[hit].ip4, 4u);
        return OE_NET_OK;
    }
    uint32_t free_idx = OE_NAT64_MAX_SLOTS;
    for (uint32_t i = 0u; i < OE_NAT64_MAX_SLOTS; i++) {
        if (tbl->slots[i].active == 0u || now_ns >= tbl->slots[i].expires_ns) {
            free_idx = i;
            break;
        }
    }
    if (free_idx == OE_NAT64_MAX_SLOTS) {
        return OE_NET_E_FULL;
    }
    uint8_t cand[4];
    if (enclave16 <= OE_NAT64_DIRECT_ENC_MAX) {
        (void)oe_bnc_nat64_v4_from_enclave(enclave16, host_hint, cand);
    } else {
        uint32_t p = tbl->next_pool_idx & 0xFFFFu;
        cand[0] = 100u;
        cand[1] = 127u;
        cand[2] = (uint8_t)(p >> 8);
        cand[3] = (uint8_t)(p & 0xFFu);
        tbl->next_pool_idx = (p + 1u) & 0xFFFFu;
    }
    if (nat64_find(tbl, cand, 4u, now_ns) >= 0) {
        return OE_NET_E_FULL;
    }
    oe_nat64_slot_t *dst = &tbl->slots[free_idx];
    dst->expires_ns = exp_ns;
    oe_memcpy(dst->ip6, ip6, 16u);
    dst->enclave16 = enclave16;
    oe_memcpy(dst->ip4, cand, 4u);
    dst->active = 1u;
    dst->reserved = 0u;
    oe_memcpy(out_ip4, cand, 4u);
    return OE_NET_OK;
}

int32_t oe_nat64_lookup_v4(const oe_nat64_table_t *tbl, const uint8_t ip4[4],
                           uint64_t now_ns, uint8_t out_ip6[16]) {
    if (!tbl || !ip4 || !out_ip6) {
        return OE_NET_E_ARG;
    }
    int32_t hit = nat64_find(tbl, ip4, 4u, now_ns);
    if (hit < 0) {
        return OE_NET_E_NOT_FOUND;
    }
    oe_memcpy(out_ip6, tbl->slots[hit].ip6, 16u);
    return OE_NET_OK;
}

int32_t oe_nat64_lookup_v6(const oe_nat64_table_t *tbl, const uint8_t ip6[16],
                           uint64_t now_ns, uint8_t out_ip4[4]) {
    if (!tbl || !ip6 || !out_ip4) {
        return OE_NET_E_ARG;
    }
    int32_t hit = nat64_find(tbl, ip6, 16u, now_ns);
    if (hit < 0) {
        return OE_NET_E_NOT_FOUND;
    }
    oe_memcpy(out_ip4, tbl->slots[hit].ip4, 4u);
    return OE_NET_OK;
}

/* ── BNW1 28 B Wire Frame Codec & Virtual PHYs ────────────────────────────── */
int32_t oe_bnw1_encode(const oe_bnw1_hdr_t *hdr, const uint8_t *payload,
                       uint8_t *out_wire, uint32_t out_cap,
                       uint32_t *out_wire_len) {
    if (!hdr || !out_wire || (hdr->payload_len > 0u && !payload)) {
        return OE_NET_E_ARG;
    }
    if (!bnc_hdr_fields_ok(hdr)) {
        return (hdr->phy_id > OE_PHY_NATIVE) ? OE_NET_E_PHY : OE_NET_E_BOUNDS;
    }
    uint32_t total = OE_BNW1_HDR_BYTES + (uint32_t)hdr->payload_len;
    if (hdr->payload_len > OE_BNW1_MAX_PAYLOAD || out_cap < total) {
        return OE_NET_E_BOUNDS;
    }
    bnw1_pack_raw(out_wire, hdr->flags, hdr->phy_id, hdr->hop_limit,
                  hdr->flow_id, oe_bnw1_get_seq(hdr),
                  hdr->payload_len, hdr->frag_ctrl);
    if (hdr->payload_len > 0u) {
        oe_memcpy(out_wire + OE_BNW1_HDR_BYTES, payload, hdr->payload_len);
    }
    if (out_wire_len) {
        *out_wire_len = total;
    }
    return OE_NET_OK;
}

int32_t oe_bnw1_decode(const uint8_t *wire, uint32_t wire_len,
                       oe_bnw1_hdr_t *out_hdr,
                       const uint8_t **out_payload) {
    if (!wire || !out_hdr || wire_len < OE_BNW1_HDR_BYTES) {
        return OE_NET_E_BOUNDS;
    }
    oe_bnw1_hdr_t h;
    int32_t rc = bnw1_unpack_hdr(wire, &h);
    if (rc != OE_NET_OK) {
        return rc;
    }
    if ((uint32_t)h.payload_len > (wire_len - OE_BNW1_HDR_BYTES)) {
        return OE_NET_E_BOUNDS;
    }
    *out_hdr = h;
    if (out_payload) {
        *out_payload = wire + OE_BNW1_HDR_BYTES;
    }
    return OE_NET_OK;
}

int32_t oe_bnc_ring_init(oe_bnc_ring_t *r, uint32_t cap) {
    if (!r || cap < OE_BNC_COOP_HDR_BYTES) {
        return OE_NET_E_ARG;
    }
    oe_memset(r, 0, sizeof(*r));
    r->cap = cap;
    return OE_NET_OK;
}

int32_t oe_bnc_loop_send(oe_bnc_ring_t *r, uint8_t *buf, uint32_t flow_id,
                         uint8_t flags, uint64_t seq, const uint8_t *payload,
                         uint16_t len, uint64_t now_ns) {
    if (!r || !buf || r->cap == 0u || (len > 0u && !payload)) {
        return OE_NET_E_ARG;
    }
    if (len > OE_BNW1_MAX_PAYLOAD || (flags & ~OE_BNW_F_VALID_MASK) != 0u) {
        return OE_NET_E_BOUNDS;
    }
    uint8_t meta[OE_BNC_LOOP_META_BYTES];
    oe_store_le64(meta, now_ns);
    return bnc_ring_push(r, buf, (uint8_t)OE_PHY_LOOP, flow_id, flags, seq,
                         meta, OE_BNC_LOOP_META_BYTES, payload, len);
}

int32_t oe_bnc_loop_recv(oe_bnc_ring_t *r, const uint8_t *buf,
                         oe_bnw1_hdr_t *out_hdr, uint8_t *out_payload,
                         uint16_t cap, uint64_t *out_enq_ns) {
    if (!r || !buf || !out_hdr || r->cap == 0u) {
        return OE_NET_E_ARG;
    }
    uint8_t meta[OE_BNC_LOOP_META_BYTES];
    int32_t rc = bnc_ring_pop(r, buf, OE_BNC_LOOP_META_BYTES, meta,
                              out_hdr, out_payload, cap);
    if (rc == OE_NET_OK && out_enq_ns) {
        *out_enq_ns = oe_load_le64(meta);
    }
    return rc;
}

void oe_bnc_coop_init(oe_bnc_coop_mesh_t *mesh) {
    if (mesh) {
        oe_memset(mesh, 0, sizeof(*mesh));
    }
}

int32_t oe_bnc_coop_add_node(oe_bnc_coop_mesh_t *mesh, uint32_t node_idx,
                             const uint8_t pk[32], uint16_t enclave16,
                             uint32_t tx_off, uint32_t tx_cap,
                             uint32_t rx_off, uint32_t rx_cap,
                             const oe_bnc_alpha_t *a, const oe_bnc_beta_t *b,
                             uint8_t shaper_flags) {
    if (!mesh || !pk || node_idx >= OE_BNC_COOP_MAX_NODES) {
        return OE_NET_E_ARG;
    }
    if (tx_cap < OE_BNC_COOP_HDR_BYTES || rx_cap < OE_BNC_COOP_HDR_BYTES ||
        tx_off > (UINT32_MAX - tx_cap) || rx_off > (UINT32_MAX - rx_cap)) {
        return OE_NET_E_BOUNDS;
    }
    oe_bnc_coop_node_t *n = &mesh->nodes[node_idx];
    oe_memset(n, 0, sizeof(*n));
    int32_t rc = oe_bnc_shaper_init(&n->shaper, a, b, tx_cap, shaper_flags);
    if (rc != OE_NET_OK) {
        return rc;
    }
    n->tx_ring.cap = tx_cap;
    n->rx_ring.cap = rx_cap;
    n->tx_off = tx_off;
    n->tx_cap = tx_cap;
    n->rx_off = rx_off;
    n->rx_cap = rx_cap;
    n->enclave16 = enclave16;
    n->active = 1u;
    oe_derive_cga_v6(pk, enclave16, n->cga_ip6);
    if (node_idx >= mesh->node_count) {
        mesh->node_count = node_idx + 1u;
    }
    return OE_NET_OK;
}

int32_t oe_bnc_coop_set_veil(oe_bnc_coop_mesh_t *mesh, uint32_t node_idx,
                             uint8_t veil_mode) {
    if (!mesh || node_idx >= OE_BNC_COOP_MAX_NODES ||
        mesh->nodes[node_idx].active == 0u || veil_mode > OE_VEIL_REPLAY_KILL) {
        return OE_NET_E_ARG;
    }
    mesh->nodes[node_idx].veil_mode = veil_mode;
    return OE_NET_OK;
}

int32_t oe_bnc_coop_send(oe_bnc_coop_mesh_t *mesh, uint8_t *arena,
                         uint32_t arena_cap, uint32_t src_idx,
                         uint32_t dst_idx, uint32_t flow_id, uint8_t flags,
                         const uint8_t *payload, uint16_t len, uint64_t now_ns) {
    if (!mesh || !arena || src_idx >= OE_BNC_COOP_MAX_NODES ||
        dst_idx >= OE_BNC_COOP_MAX_NODES || (len > 0u && !payload)) {
        return OE_NET_E_ARG;
    }
    oe_bnc_coop_node_t *src = &mesh->nodes[src_idx];
    if (src->active == 0u || mesh->nodes[dst_idx].active == 0u) {
        return OE_NET_E_NOT_FOUND;
    }
    if (!bnc_slice_ok(src->tx_off, src->tx_cap, arena_cap) ||
        len > OE_BNW1_MAX_PAYLOAD || (flags & ~OE_BNW_F_VALID_MASK) != 0u) {
        return OE_NET_E_BOUNDS;
    }
    if (OE_BNC_COOP_HDR_BYTES + (uint32_t)len >
        (src->tx_ring.cap - src->tx_ring.used)) {
        src->tx_ring.dropped++;
        src->shaper.dropped_frames++;
        return OE_NET_E_FULL;
    }
    int32_t rc = oe_bnc_shaper_admit(&src->shaper,
                                     OE_BNW1_HDR_BYTES + (uint32_t)len, now_ns);
    if (rc != OE_NET_OK) {
        return rc;
    }
    uint8_t meta[OE_BNC_COOP_META_BYTES];
    oe_store_le64(meta, now_ns);
    meta[8] = (uint8_t)src_idx;
    meta[9] = (uint8_t)dst_idx;
    meta[10] = 0u;
    meta[11] = 0u;
    rc = bnc_ring_push(&src->tx_ring, arena + src->tx_off,
                       (uint8_t)OE_PHY_COOP_RING, flow_id, flags,
                       src->tx_seq, meta, OE_BNC_COOP_META_BYTES, payload, len);
    if (rc == OE_NET_OK) {
        src->tx_seq++;
    }
    return rc;
}

int32_t oe_bnc_coop_step(oe_bnc_coop_mesh_t *mesh, uint8_t *arena,
                         uint32_t arena_cap, uint64_t now_ns) {
    if (!mesh || !arena) {
        return OE_NET_E_ARG;
    }
    int32_t moved = 0;
    for (uint32_t i = 0u; i < OE_BNC_COOP_MAX_NODES; i++) {
        oe_bnc_coop_node_t *src = &mesh->nodes[i];
        if (src->active == 0u) {
            continue;
        }
        int32_t rc = oe_bnc_shaper_advance(&src->shaper, now_ns);
        if (rc != OE_NET_OK) {
            return rc;
        }
        if (!bnc_slice_ok(src->tx_off, src->tx_cap, arena_cap)) {
            return OE_NET_E_BOUNDS;
        }
        uint8_t *tbuf = arena + src->tx_off;
        while (src->tx_ring.count > 0u) {
            uint8_t hbuf[OE_BNC_COOP_HDR_BYTES];
            bnc_ring_rd(src->tx_ring.cap, src->tx_ring.head, tbuf,
                        hbuf, OE_BNC_COOP_HDR_BYTES);
            oe_bnw1_hdr_t h;
            if (bnw1_unpack_hdr(hbuf + OE_BNC_COOP_META_BYTES, &h) != OE_NET_OK) {
                return OE_NET_E_CRC;
            }
            uint32_t wire_b = OE_BNW1_HDR_BYTES + (uint32_t)h.payload_len;
            uint32_t ring_b = OE_BNC_COOP_HDR_BYTES + (uint32_t)h.payload_len;
            if (src->shaper.svc_credit < wire_b) {
                break;
            }
            uint32_t d_idx = hbuf[9];
            if (d_idx >= OE_BNC_COOP_MAX_NODES ||
                mesh->nodes[d_idx].active == 0u) {
                return OE_NET_E_NOT_FOUND;
            }
            oe_bnc_coop_node_t *dst = &mesh->nodes[d_idx];
            if (!bnc_slice_ok(dst->rx_off, dst->rx_cap, arena_cap)) {
                return OE_NET_E_BOUNDS;
            }
            if (ring_b > (dst->rx_ring.cap - dst->rx_ring.used)) {
                break;
            }
            rc = oe_bnc_shaper_depart(&src->shaper, wire_b,
                                      oe_load_le64(hbuf), now_ns);
            if (rc != OE_NET_OK) {
                return rc;
            }
            uint8_t *rbuf = arena + dst->rx_off;
            for (uint32_t k = 0u; k < ring_b; k++) {
                rbuf[(dst->rx_ring.tail + k) % dst->rx_ring.cap] =
                    tbuf[(src->tx_ring.head + k) % src->tx_ring.cap];
            }
            src->tx_ring.head = (src->tx_ring.head + ring_b) % src->tx_ring.cap;
            src->tx_ring.used -= ring_b;
            src->tx_ring.count--;
            dst->rx_ring.tail = (dst->rx_ring.tail + ring_b) % dst->rx_ring.cap;
            dst->rx_ring.used += ring_b;
            dst->rx_ring.count++;
            moved++;
        }
    }
    return moved;
}

int32_t oe_bnc_coop_recv(oe_bnc_coop_mesh_t *mesh, const uint8_t *arena,
                         uint32_t arena_cap, uint32_t node_idx,
                         uint32_t *out_src_idx, oe_bnw1_hdr_t *out_hdr,
                         uint8_t *out_payload, uint16_t cap,
                         uint64_t *out_enq_ns) {
    if (!mesh || !arena || !out_hdr || node_idx >= OE_BNC_COOP_MAX_NODES) {
        return OE_NET_E_ARG;
    }
    oe_bnc_coop_node_t *dst = &mesh->nodes[node_idx];
    if (dst->active == 0u || !bnc_slice_ok(dst->rx_off, dst->rx_cap, arena_cap)) {
        return OE_NET_E_BOUNDS;
    }
    uint8_t meta[OE_BNC_COOP_META_BYTES];
    int32_t rc = bnc_ring_pop(&dst->rx_ring, arena + dst->rx_off,
                              OE_BNC_COOP_META_BYTES, meta, out_hdr,
                              out_payload, cap);
    if (rc == OE_NET_OK) {
        if (out_src_idx) {
            *out_src_idx = meta[8];
        }
        if (out_enq_ns) {
            *out_enq_ns = oe_load_le64(meta);
        }
    }
    return rc;
}

int32_t oe_bnc_chan_init(oe_bnc_chan_t *ch, uint8_t phy_id,
                         oe_net_chan_tx_fn tx_cb, oe_net_chan_rx_fn rx_cb,
                         void *user) {
    if (!ch || phy_id > OE_PHY_NATIVE) {
        return OE_NET_E_ARG;
    }
    oe_memset(ch, 0, sizeof(*ch));
    ch->tx_cb = tx_cb;
    ch->rx_cb = rx_cb;
    ch->user = user;
    ch->phy_id = phy_id;
    return OE_NET_OK;
}

int32_t oe_bnc_chan_set_veil(oe_bnc_chan_t *ch, uint8_t veil_mode) {
    if (!ch || veil_mode > OE_VEIL_REPLAY_KILL) {
        return OE_NET_E_ARG;
    }
    ch->veil_mode = veil_mode;
    return OE_NET_OK;
}

int32_t oe_bnc_chan_send(oe_bnc_chan_t *ch, uint32_t flow_id, uint8_t flags,
                         const uint8_t *payload, uint16_t len,
                         uint8_t *scratch, uint32_t scratch_cap) {
    if (!ch || !ch->tx_cb || !scratch || (len > 0u && !payload)) {
        return OE_NET_E_ARG;
    }
    if (ch->veil_mode != OE_VEIL_OPEN && ch->phy_id >= OE_PHY_WEBRTC) {
        return OE_NET_E_VEIL;
    }
    uint8_t f = (uint8_t)(flags | ((ch->veil_mode != OE_VEIL_OPEN) ? OE_BNW_F_VEIL : 0u));
    uint32_t total = OE_BNW1_HDR_BYTES + (uint32_t)len;
    if ((f & ~OE_BNW_F_VALID_MASK) != 0u || len > OE_BNW1_MAX_PAYLOAD ||
        (ch->phy_id == OE_PHY_WEBRTC && len > OE_BNW1_WEBRTC_MTU) ||
        scratch_cap < total) {
        return OE_NET_E_BOUNDS;
    }
    bnw1_pack_raw(scratch, f, ch->phy_id, OE_BNW1_DEFAULT_HOP_LIMIT,
                  flow_id, ch->tx_seq, len, 0u);
    if (len > 0u) {
        oe_memcpy(scratch + OE_BNW1_HDR_BYTES, payload, len);
    }
    if (ch->tx_cb(ch->user, scratch, total, flow_id) != 0) {
        return OE_NET_E_IO;
    }
    ch->tx_seq++;
    return OE_NET_OK;
}

int32_t oe_bnc_chan_recv(oe_bnc_chan_t *ch, uint8_t *scratch,
                         uint32_t scratch_cap, oe_bnw1_hdr_t *out_hdr,
                         uint8_t *out_payload, uint16_t cap) {
    uint32_t got_len = 0u;
    const uint8_t *pl = NULL;
    if (!ch || !ch->rx_cb || !scratch || !out_hdr) {
        return OE_NET_E_ARG;
    }
    if (ch->rx_cb(ch->user, scratch, scratch_cap, &got_len) != 0) {
        return OE_NET_E_EMPTY;
    }
    int32_t rc = oe_bnw1_decode(scratch, got_len, out_hdr, &pl);
    if (rc != OE_NET_OK) {
        return rc;
    }
    if (out_hdr->payload_len > cap || (out_hdr->payload_len > 0u && !out_payload)) {
        return OE_NET_E_BOUNDS;
    }
    if (out_hdr->payload_len > 0u) {
        oe_memcpy(out_payload, pl, out_hdr->payload_len);
    }
    return OE_NET_OK;
}

/* ── Optional Tier-1 E2EE Peer Session (X25519 + XChaCha20-Poly1305) ──────── */
static void bnc_nonce24(const uint8_t pfx[16], uint64_t seq, uint8_t out[24]) {
    oe_memcpy(out, pfx, 16u);
    oe_store_le64(out + 16, seq);
}

int32_t oe_bnc_peer_sess_init(oe_bnc_peer_sess_t *sess,
                              const uint8_t my_x25519_sk[32],
                              const uint8_t peer_x25519_pk[32],
                              const uint8_t contract_id[32],
                              uint64_t epoch, bool is_initiator) {
    if (!sess || !my_x25519_sk || !peer_x25519_pk || !contract_id ||
        epoch == 0u) {
        return OE_NET_E_ARG;
    }
    oe_memset(sess, 0, sizeof(*sess));
    uint8_t ikm[72];
    uint8_t okm[96];
    if (oe_x25519_scalarmult(my_x25519_sk, peer_x25519_pk, ikm) != OE_CRYPTO_OK) {
        oe_crypto_wipe(ikm, 32u);
        return OE_NET_E_AUTH;
    }
    oe_memcpy(ikm + 32, contract_id, 32u);
    oe_store_le64(ikm + 64, epoch);
    oe_blake3_derive_key(OE_BNC_SESSION_CTX, sizeof(OE_BNC_SESSION_CTX) - 1u,
                         ikm, sizeof(ikm), okm, sizeof(okm));
    oe_memcpy(sess->tx_key, okm + (is_initiator ? 0u : 32u), 32u);
    oe_memcpy(sess->rx_key, okm + (is_initiator ? 32u : 0u), 32u);
    oe_memcpy(sess->tx_nonce_pfx, okm + (is_initiator ? 64u : 80u), 16u);
    oe_memcpy(sess->rx_nonce_pfx, okm + (is_initiator ? 80u : 64u), 16u);
    sess->epoch = epoch;
    sess->established = 1u;
    oe_crypto_wipe(ikm, sizeof(ikm));
    oe_crypto_wipe(okm, sizeof(okm));
    return OE_NET_OK;
}

int32_t oe_bnc_peer_seal(oe_bnc_peer_sess_t *sess, oe_bnw1_hdr_t *hdr,
                         const uint8_t *pt, uint16_t pt_len,
                         uint8_t *out_wire, uint32_t out_cap,
                         uint32_t *out_wire_len) {
    if (!sess || sess->established == 0u || !hdr || !out_wire ||
        (pt_len > 0u && !pt)) {
        return OE_NET_E_ARG;
    }
    if (sess->tx_seq == UINT64_MAX) {
        return OE_NET_E_NONCE;
    }
    if (pt_len > (UINT16_MAX - OE_BNW1_TAG_BYTES)) {
        return OE_NET_E_BOUNDS;
    }
    uint16_t pl_len = (uint16_t)(pt_len + OE_BNW1_TAG_BYTES);
    uint32_t total = OE_BNW1_HDR_BYTES + (uint32_t)pl_len;
    if (total > out_cap || pl_len > OE_BNW1_MAX_PAYLOAD) {
        return OE_NET_E_BOUNDS;
    }
    hdr->magic = OE_MAGIC_BNW1;
    hdr->version = OE_BNW1_VERSION;
    hdr->flags = (uint8_t)(hdr->flags | OE_BNW_F_SEALED);
    hdr->payload_len = pl_len;
    oe_bnw1_set_seq(hdr, sess->tx_seq);
    if (!bnc_hdr_fields_ok(hdr)) {
        return OE_NET_E_BOUNDS;
    }
    bnw1_pack_raw(out_wire, hdr->flags, hdr->phy_id, hdr->hop_limit,
                  hdr->flow_id, sess->tx_seq, pl_len, hdr->frag_ctrl);
    hdr->hdr_crc32c = oe_load_le32(out_wire + OE_BNW1_CRC_SPAN);

    uint8_t nonce24[24];
    bnc_nonce24(sess->tx_nonce_pfx, sess->tx_seq, nonce24);
    oe_xchacha20_poly1305_seal(sess->tx_key, nonce24,
                               out_wire, OE_BNW1_HDR_BYTES, pt, pt_len,
                               out_wire + OE_BNW1_HDR_BYTES,
                               out_wire + OE_BNW1_HDR_BYTES + pt_len);
    oe_crypto_wipe(nonce24, sizeof(nonce24));
    sess->tx_seq++;
    if (out_wire_len) {
        *out_wire_len = total;
    }
    return OE_NET_OK;
}

int32_t oe_bnc_peer_open(oe_bnc_peer_sess_t *sess, const uint8_t *wire,
                         uint32_t wire_len, oe_bnw1_hdr_t *out_hdr,
                         uint8_t *out_pt, uint16_t pt_cap,
                         uint16_t *out_pt_len) {
    if (!sess || sess->established == 0u || !wire || !out_hdr) {
        return OE_NET_E_ARG;
    }
    oe_bnw1_hdr_t h;
    const uint8_t *pl = NULL;
    int32_t rc = oe_bnw1_decode(wire, wire_len, &h, &pl);
    if (rc != OE_NET_OK) {
        return rc;
    }
    if ((uint32_t)h.payload_len != (wire_len - OE_BNW1_HDR_BYTES)) {
        return OE_NET_E_BOUNDS;
    }
    if ((h.flags & OE_BNW_F_SEALED) == 0u || h.payload_len < OE_BNW1_TAG_BYTES) {
        return OE_NET_E_AUTH;
    }
    uint16_t pt_len = (uint16_t)(h.payload_len - OE_BNW1_TAG_BYTES);
    if (pt_len > pt_cap || (pt_len > 0u && !out_pt)) {
        return OE_NET_E_BOUNDS;
    }
    uint64_t seq = oe_bnw1_get_seq(&h);
    if (sess->rx_any != 0u && seq <= sess->rx_max_seq) {
        uint64_t diff = sess->rx_max_seq - seq;
        if (diff >= OE_BNC_REPLAY_WIN || ((sess->rx_seen_mask >> diff) & 1ULL) != 0u) {
            return OE_NET_E_REPLAY;
        }
    }
    uint8_t nonce24[24];
    bnc_nonce24(sess->rx_nonce_pfx, seq, nonce24);
    int arc = oe_xchacha20_poly1305_open(sess->rx_key, nonce24,
                                         wire, OE_BNW1_HDR_BYTES,
                                         pl, pt_len, pl + pt_len, out_pt);
    oe_crypto_wipe(nonce24, sizeof(nonce24));
    if (arc != OE_CRYPTO_OK) {
        return OE_NET_E_AUTH;
    }
    if (sess->rx_any == 0u) {
        sess->rx_any = 1u;
        sess->rx_max_seq = seq;
        sess->rx_seen_mask = 1ULL;
    } else if (seq > sess->rx_max_seq) {
        uint64_t diff = seq - sess->rx_max_seq;
        sess->rx_seen_mask = (diff >= OE_BNC_REPLAY_WIN)
                           ? 1ULL : ((sess->rx_seen_mask << diff) | 1ULL);
        sess->rx_max_seq = seq;
    } else {
        sess->rx_seen_mask |= (1ULL << (sess->rx_max_seq - seq));
    }
    *out_hdr = h;
    if (out_pt_len) {
        *out_pt_len = pt_len;
    }
    return OE_NET_OK;
}

void oe_bnc_peer_sess_wipe(oe_bnc_peer_sess_t *sess) {
    if (sess) {
        oe_crypto_wipe(sess, sizeof(*sess));
    }
}
