/*
 * bootstrap v0.1 — BNC-FDA Network Calculus, CGA-v6, NAT64 & BNW1 Transport
 * Fixed-denominator D0 = 10^9 arithmetic on portable oe_u128_t (zero float,
 * zero __int128, zero malloc, zero libc, zero raw host pointers in slab state).
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_NET_H
#define BOOTSTRAP_OE_NET_H

#include "oe_abi.h"

/* ── Canonical Magics, Protocol Constants & Hard Bounds ───────────────────── */
#define OE_MAGIC_BNC1               0x31434E42u   /* "BNC1" LE contract hdr  */
#define OE_MAGIC_BNW1               0x31574E42u   /* "BNW1" LE 28B wire hdr  */
#define OE_BNW1_VERSION             1u
#define OE_BNW1_HDR_BYTES           28u
#define OE_BNW1_CRC_SPAN            24u           /* CRC32C over [0..23]     */
#define OE_BNW1_WEBRTC_MTU          1104u         /* 4x1104B carries 4 KiB   */
#define OE_BNW1_WEBRTC_MAX_FRAGS    4u
#define OE_BNW1_MAX_FRAGS           16u
#define OE_BNW1_DEFAULT_HOP_LIMIT   16u
#define OE_BNW1_MAX_PAYLOAD         65507u
#define OE_BNW1_TAG_BYTES           16u           /* Poly1305 AEAD tag       */

#define OE_BNC_MAX_RATE_BPS         (1ULL << 40)  /* ~1.1 TB/s (<= 2^40)     */
#define OE_BNC_MAX_BURST_BYTES      (1ULL << 40)  /* 1 TiB     (<= 2^40)     */
#define OE_BNC_MAX_TIME_NS          (1ULL << 48)  /* ~3.25 d   (<= 2^48)     */
#define OE_BNC_T_CLK_NATIVE_NS      1000ULL       /* 1 us native clock floor */
#define OE_BNC_T_CLK_BROWSER_NS     100000ULL     /* 100 us browser floor    */
#define OE_BNC_MAX_TOPO_NODES       32u
#define OE_BNC_MAX_TOPO_EDGES       64u

#define OE_BNC_COOP_MAX_NODES       8u
#define OE_BNC_SESSION_CTX          "bootstrap/v1/bnw1-session"

/* ── 7-PHY Underlay Ladder (0..6, Zero COOP/COEP Baseline) ────────────────── */
enum oe_phy_id {
    OE_PHY_LOOP      = 0u,  /* Deterministic single-OE loopback              */
    OE_PHY_COOP_RING = 1u,  /* Same-thread cooperative multi-OE mesh ring    */
    OE_PHY_CHAN      = 2u,  /* Callback host channel (oe_host_net_io)        */
    OE_PHY_SHMEM     = 3u,  /* Optional shared-memory SPSC ring              */
    OE_PHY_WEBRTC    = 4u,  /* Unreliable DataChannel (1104B BNW1 chunks)    */
    OE_PHY_WS        = 5u,  /* WebTransport / WSS zero-knowledge relay       */
    OE_PHY_NATIVE    = 6u   /* Native UDP / TUN / TAP                        */
};

/* Egress veil modes (blocks PHY >= OE_PHY_WEBRTC on probation / replay) */
enum oe_veil_mode {
    OE_VEIL_OPEN        = 0u,
    OE_VEIL_PROBATION   = 1u,
    OE_VEIL_REPLAY_KILL = 2u
};

/* BNW1 header flags */
#define OE_BNW_F_CTRL               (1u << 0)
#define OE_BNW_F_NO_FRAG            (1u << 1)
#define OE_BNW_F_SEALED             (1u << 2)
#define OE_BNW_F_FRAG_MORE          (1u << 3)
#define OE_BNW_F_VEIL               (1u << 4)
#define OE_BNW_F_VALID_MASK         0x1Fu

/* Network edge flags (aligned 1:1 with BSC1_NET_E_* & Lean NetCalc) */
#define OE_NET_E_SHAPED             (1u << 0)
#define OE_NET_E_NAT64_V4           (1u << 1)
#define OE_NET_E_NAT64_DESTOPT      (1u << 2)
#define OE_NET_E_CTRL               (1u << 3)
#define OE_NET_E_CAP_AMP            (1u << 4)

/* NAT64 expansion constants (bytes; matches Lean NatCalc.nat64Expansion) */
#define OE_NAT64_EXP_NONE           0u
#define OE_NAT64_EXP_V4_TO_V6       20u
#define OE_NAT64_EXP_V6_DESTOPT     44u
#define OE_NAT64_DIRECT_ENC_MAX     0x3FFFu       /* 100.64..100.127 direct  */
#define OE_NAT64_MAX_SLOTS          32u

/* Flow / shaper flags */
#define OE_BNC_FLOW_F_POLICED       (1u << 0)
#define OE_BNC_FLOW_F_CTRL_PRIO     (1u << 1)

/* Return codes (0 = OK, negative = deterministic error) */
enum oe_net_rc {
    OE_NET_OK             =   0,
    OE_NET_E_ARG          =  -1,
    OE_NET_E_OVERFLOW     =  -2,
    OE_NET_E_UNSTABLE     =  -3,
    OE_NET_E_BACKLOG      =  -4,
    OE_NET_E_DELAY        =  -5,
    OE_NET_E_CYCLE        =  -6,
    OE_NET_E_PGPS         =  -7,
    OE_NET_E_AMP          =  -8,
    OE_NET_E_MAGIC        =  -9,
    OE_NET_E_VERSION      = -10,
    OE_NET_E_CRC          = -11,
    OE_NET_E_BOUNDS       = -12,
    OE_NET_E_PHY          = -13,
    OE_NET_E_VEIL         = -14,
    OE_NET_E_RATE         = -15,
    OE_NET_E_FULL         = -16,
    OE_NET_E_EMPTY        = -17,
    OE_NET_E_CLOCK        = -18,
    OE_NET_E_NAT64_RANGE  = -19,
    OE_NET_E_NOT_FOUND    = -20,
    OE_NET_E_AUTH         = -21,
    OE_NET_E_REPLAY       = -22,
    OE_NET_E_NONCE        = -23,
    OE_NET_E_IO           = -24
};

/* ── BNC-v1 Curve, Bounds & Topology Descriptors (Zero Padding) ───────────── */
typedef struct {
    uint64_t rate_bps;       /* r in B/s (scaled by D0 = 10^9 ns/s, <= 2^40) */
    uint64_t burst_bytes;    /* b in bytes (<= 2^40)                         */
} oe_bnc_alpha_t;
_Static_assert(sizeof(oe_bnc_alpha_t) == 16u, "oe_bnc_alpha_t == 16B");

typedef struct {
    uint64_t rate_bps;       /* R in B/s (scaled by D0 = 10^9 ns/s, <= 2^40) */
    uint64_t lat_ns;         /* T in ns (<= 2^48)                            */
    uint8_t  strict;         /* 1 = strict service curve                     */
    uint8_t  reserved[7];    /* MBZ                                          */
} oe_bnc_beta_t;
_Static_assert(sizeof(oe_bnc_beta_t) == 24u, "oe_bnc_beta_t == 24B");

typedef struct {
    uint64_t q_max_bytes;    /* b + ceil(r * T / D0)                         */
    uint64_t d_max_ns;       /* T + ceil(b * D0 / R)                         */
} oe_bnc_bounds_t;
_Static_assert(sizeof(oe_bnc_bounds_t) == 16u, "oe_bnc_bounds_t == 16B");

typedef struct {
    uint16_t node_id;        /* [0..1]   unique node ID                      */
    uint16_t rank;           /* [2..3]   topological rank (optional hint)    */
    uint32_t l_max;          /* [4..7]   max frame bytes                     */
    uint64_t r_cap_bps;      /* [8..15]  aggregate port capacity (B/s)       */
    uint64_t t_lat_ns;       /* [16..23] node latency (ns)                   */
    uint64_t pgps_used_bps;  /* [24..31] pre-allocated PGPS sum (B/s)        */
} oe_bnc_node_t;
_Static_assert(sizeof(oe_bnc_node_t) == 32u, "oe_bnc_node_t == 32B");

typedef struct {
    uint16_t edge_id;        /* [0..1]   unique edge ID                      */
    uint16_t src_node;       /* [2..3]   source node_id                      */
    uint16_t dst_node;       /* [4..5]   destination node_id                 */
    uint16_t flags;          /* [6..7]   OE_NET_E_*                          */
    uint8_t  phy_id;         /* [8]      enum oe_phy_id (0..6)               */
    uint8_t  reserved[3];    /* [9..11]  MBZ                                 */
    uint32_t amp_num;        /* [12..15] scaling numerator                   */
    uint32_t amp_den;        /* [16..19] scaling denominator (>= 1)          */
    uint32_t l_min;          /* [20..23] min pkt bytes (>= 20 for NAT64)     */
    uint32_t clu_wcet_ns;    /* [24..27] pipeline WCET bound (ns)            */
    uint32_t rsv0;           /* [28..31] MBZ                                 */
    uint64_t r0_bps;         /* [32..39] arrival rate r (B/s)                */
    uint64_t b0_bytes;       /* [40..47] arrival burst b (bytes)             */
    uint64_t r_res_bps;      /* [48..55] residual service rate R (B/s)       */
    uint64_t t_res_ns;       /* [56..63] residual service latency T (ns)     */
    uint64_t buf_cap_bytes;  /* [64..71] buffer ceiling (bytes)              */
    uint64_t d_max_ns;       /* [72..79] delay ceiling (ns)                  */
} oe_bnc_edge_t;
_Static_assert(sizeof(oe_bnc_edge_t) == 80u, "oe_bnc_edge_t == 80B");

/* ── Live Token-Bucket / Rate-Latency Shaper (Zero Raw Pointers) ──────────── */
typedef struct {
    uint64_t r_bps;
    uint64_t b_bytes;
    uint64_t R_bps;
    uint64_t T_ns;
    uint64_t q_max_bytes;
    uint64_t d_max_ns;
    uint64_t buf_cap_bytes;
    uint64_t last_ns;
    uint64_t tok_bytes;
    uint64_t tok_rem;
    uint64_t busy_start_ns;
    uint64_t svc_credit;
    uint64_t svc_rem;
    uint64_t q_bytes;
    uint64_t q_obs_max;
    uint64_t d_obs_max_ns;
    uint64_t tx_frames;
    uint64_t rx_frames;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint32_t policed_frames;
    uint32_t dropped_frames;
    uint32_t violations;
    uint8_t  busy;
    uint8_t  flags;
    uint8_t  started;
    uint8_t  reserved;
} oe_bnc_shaper_t;
_Static_assert(sizeof(oe_bnc_shaper_t) == 176u, "oe_bnc_shaper_t == 176B");

/* 64 B Binary Telemetry Snapshot for /net/calc (Zero Raw Pointers) */
typedef struct {
    uint64_t q_obs_max;
    uint64_t q_max_bytes;
    uint64_t d_obs_max_ns;
    uint64_t d_max_ns;
    uint64_t tx_frames;
    uint64_t rx_frames;
    uint32_t policed_frames;
    uint32_t dropped_frames;
    uint32_t violations;
    uint32_t q_cur_bytes;
} oe_bnc_metrics_t;
_Static_assert(sizeof(oe_bnc_metrics_t) == 64u, "oe_bnc_metrics_t == 64B");

/* ── Exact 28 B BNW1 Wire Frame Header (LE, Zero Padding) ─────────────────── */
typedef struct {
    uint32_t magic;          /* [0..3]   OE_MAGIC_BNW1 (0x31574E42u) LE      */
    uint8_t  version;        /* [4]      OE_BNW1_VERSION (1u)                */
    uint8_t  flags;          /* [5]      OE_BNW_F_*                          */
    uint8_t  phy_id;         /* [6]      enum oe_phy_id (0..6)               */
    uint8_t  hop_limit;      /* [7]      relay TTL                           */
    uint32_t flow_id;        /* [8..11]  flow slot / 20b flow label          */
    uint32_t seq_lo;         /* [12..15] low 32b of monotonic u64 seq        */
    uint32_t seq_hi;         /* [16..19] high 32b of monotonic u64 seq       */
    uint16_t payload_len;    /* [20..21] payload length (bytes)              */
    uint16_t frag_ctrl;      /* [22..23] frag_id:8 | idx:4 | tot:4 (0=none)  */
    uint32_t hdr_crc32c;     /* [24..27] Castagnoli CRC32C over [0..23]      */
} oe_bnw1_hdr_t;
_Static_assert(sizeof(oe_bnw1_hdr_t) == OE_BNW1_HDR_BYTES, "oe_bnw1_hdr_t == 28B");

static inline uint64_t oe_bnw1_get_seq(const oe_bnw1_hdr_t *h) {
    return (uint64_t)h->seq_lo | ((uint64_t)h->seq_hi << 32);
}

static inline void oe_bnw1_set_seq(oe_bnw1_hdr_t *h, uint64_t seq) {
    h->seq_lo = (uint32_t)(seq & 0xFFFFFFFFu);
    h->seq_hi = (uint32_t)(seq >> 32);
}

static inline uint16_t oe_bnw1_pack_frag(uint8_t id, uint8_t idx, uint8_t tot) {
    return (uint16_t)(((uint16_t)id << 8)
         | ((uint16_t)(idx & 0x0Fu) << 4)
         | (uint16_t)(tot & 0x0Fu));
}

/* ── Slab-Safe Byte Ring Descriptor (Zero Raw Host Pointers) ──────────────── */
typedef struct {
    uint32_t cap;            /* backing byte capacity                        */
    uint32_t head;           /* read cursor [0, cap)                         */
    uint32_t tail;           /* write cursor [0, cap)                        */
    uint32_t used;           /* currently occupied bytes                     */
    uint32_t count;          /* queued frame count                           */
    uint32_t dropped;        /* full-ring drops                              */
} oe_bnc_ring_t;
_Static_assert(sizeof(oe_bnc_ring_t) == 24u, "oe_bnc_ring_t == 24B");

/* ── Multi-OE Cooperative Mesh Ring (PHY_COOP_RING, Zero Raw Pointers) ────── */
typedef struct {
    uint32_t tx_off;         /* byte offset of TX ring inside arena          */
    uint32_t tx_cap;         /* TX ring capacity (bytes)                     */
    uint32_t rx_off;         /* byte offset of RX ring inside arena          */
    uint32_t rx_cap;         /* RX ring capacity (bytes)                     */
    uint64_t tx_seq;         /* monotonic per-node BNW1 sequence             */
    uint16_t enclave16;      /* IPv6 subnet enclave16                        */
    uint8_t  active;         /* 1 if initialized                             */
    uint8_t  veil_mode;      /* enum oe_veil_mode                            */
    uint8_t  reserved[4];    /* MBZ                                          */
    uint8_t  cga_ip6[16];    /* fd00:b007:0000:<enclave16>:<IID64>           */
    oe_bnc_ring_t   tx_ring;
    oe_bnc_ring_t   rx_ring;
    oe_bnc_shaper_t shaper;
} oe_bnc_coop_node_t;
_Static_assert(sizeof(oe_bnc_coop_node_t) == 272u, "oe_bnc_coop_node_t == 272B");

typedef struct {
    uint32_t node_count;
    uint32_t reserved;
    oe_bnc_coop_node_t nodes[OE_BNC_COOP_MAX_NODES];
} oe_bnc_coop_mesh_t;

/* ── Callback-Driven Host Channel (PHY_CHAN -> oe_host_net_io) ────────────── */
typedef int32_t (*oe_net_chan_tx_fn)(void *user, const uint8_t *wire,
                                     uint32_t wire_len, uint32_t flow_id);
typedef int32_t (*oe_net_chan_rx_fn)(void *user, uint8_t *out, uint32_t cap,
                                     uint32_t *out_len);

typedef struct {
    oe_net_chan_tx_fn tx_cb;
    oe_net_chan_rx_fn rx_cb;
    void             *user;
#if UINTPTR_MAX == 0xFFFFFFFFu
    uint32_t          pad_w32;
#endif
    uint64_t          tx_seq;
    uint8_t           phy_id;
    uint8_t           veil_mode;
    uint8_t           reserved[6];
} oe_bnc_chan_t;

/* ── Stateful RFC 6146 NAT64 Pool Table (100.64.0.0/10, Zero Malloc) ──────── */
typedef struct {
    uint64_t expires_ns;
    uint8_t  ip6[16];
    uint16_t enclave16;
    uint8_t  ip4[4];
    uint8_t  active;
    uint8_t  reserved;
} oe_nat64_slot_t;
_Static_assert(sizeof(oe_nat64_slot_t) == 32u, "oe_nat64_slot_t == 32B");

typedef struct {
    uint32_t next_pool_idx;
    uint32_t reserved;
    oe_nat64_slot_t slots[OE_NAT64_MAX_SLOTS];
} oe_nat64_table_t;

/* ── Optional E2EE Peer Session (X25519 + XChaCha20-Poly1305) ─────────────── */
typedef struct {
    uint8_t  tx_key[32];
    uint8_t  rx_key[32];
    uint8_t  tx_nonce_pfx[16];
    uint8_t  rx_nonce_pfx[16];
    uint64_t tx_seq;
    uint64_t rx_max_seq;
    uint64_t rx_seen_mask;
    uint64_t epoch;
    uint8_t  established;
    uint8_t  rx_any;
    uint8_t  reserved[6];
} oe_bnc_peer_sess_t;
_Static_assert(sizeof(oe_bnc_peer_sess_t) == 136u, "oe_bnc_peer_sess_t == 136B");

/* ── BNC-v1 Exact D0=10^9 Calculus & Topology Admission API ───────────────── */
int32_t oe_bnc_rat_to_fda_ceil(uint64_t num, uint64_t den, uint64_t *out_bps);
int32_t oe_bnc_rat_to_fda_floor(uint64_t num, uint64_t den, uint64_t *out_bps);

int32_t oe_bnc_alpha_scaled(const oe_bnc_alpha_t *a, uint64_t t_ns,
                            oe_u128_t *out_d0);
int32_t oe_bnc_beta_scaled(const oe_bnc_beta_t *b, uint64_t t_ns,
                           oe_u128_t *out_d0);
int32_t oe_bnc_alpha_eval(const oe_bnc_alpha_t *a, uint64_t t_ns,
                          uint64_t *out_bytes);
int32_t oe_bnc_beta_eval(const oe_bnc_beta_t *b, uint64_t t_ns,
                         uint64_t *out_bytes);

int32_t oe_bnc_bounds(const oe_bnc_alpha_t *a, const oe_bnc_beta_t *b,
                      oe_bnc_bounds_t *out);
int32_t oe_bnc_beta_concat(const oe_bnc_beta_t *a, const oe_bnc_beta_t *b,
                           oe_bnc_beta_t *out);
int32_t oe_bnc_beta_concat_path(const oe_bnc_beta_t *hops, uint32_t hop_count,
                                oe_bnc_beta_t *out);
int32_t oe_bnc_alpha_depart(const oe_bnc_alpha_t *a, const oe_bnc_beta_t *b,
                            oe_bnc_alpha_t *out);

bool    oe_bnc_exact_backlog_ok(uint64_t r_eff_bps, uint64_t t_res_ns,
                                uint64_t b_eff_bytes, uint64_t buf_cap_bytes);
bool    oe_bnc_exact_delay_ok(uint64_t b_eff_bytes, uint64_t r_res_bps,
                              uint64_t t_res_ns, uint64_t wcet_ns,
                              uint64_t d_max_ns);

int32_t oe_bnc_admit_topology(const oe_bnc_node_t *nodes, uint32_t node_cnt,
                              const oe_bnc_edge_t *edges, uint32_t edge_cnt,
                              bool replay_mode, bsw1_core_t *out_wit);

/* ── Shaper & Live /net/calc Metrics API ──────────────────────────────────── */
int32_t oe_bnc_shaper_init(oe_bnc_shaper_t *s, const oe_bnc_alpha_t *a,
                           const oe_bnc_beta_t *b, uint64_t buf_cap_bytes,
                           uint8_t flags);
int32_t oe_bnc_shaper_advance(oe_bnc_shaper_t *s, uint64_t now_ns);
int32_t oe_bnc_shaper_admit(oe_bnc_shaper_t *s, uint64_t frame_bytes,
                            uint64_t now_ns);
int32_t oe_bnc_shaper_depart(oe_bnc_shaper_t *s, uint64_t frame_bytes,
                             uint64_t enq_ns, uint64_t now_ns);
bool    oe_bnc_shaper_next_tx_ns(const oe_bnc_shaper_t *s, uint64_t head_bytes,
                                 uint64_t *out_ns);
int32_t oe_bnc_calc_snap(const oe_bnc_shaper_t *s, oe_bnc_metrics_t *out);

/* ── CGA-v6 Addressing & RFC 6598 NAT64 (100.64.0.0/10) API ───────────────── */
void     oe_bnc_cga_v6(const uint8_t pk[32], uint16_t enclave16,
                       uint8_t out_ip6[16]);
void     oe_bnc_cga_mac(const uint8_t ip6[16], uint8_t out_mac[6]);
bool     oe_bnc_ip6_is_ula(const uint8_t ip6[16]);

uint32_t oe_bnc_nat64_expansion(uint16_t edge_flags);
int32_t  oe_bnc_nat64_scale_ceil(uint64_t val, uint32_t l_min,
                                 uint32_t exp_bytes, uint64_t *out_scaled);

int32_t  oe_bnc_nat64_v4_from_enclave(uint16_t enclave16, uint8_t host8,
                                      uint8_t out_ip4[4]);
int32_t  oe_bnc_nat64_enclave_from_v4(const uint8_t ip4[4],
                                      uint16_t *out_enclave16,
                                      uint8_t *out_host8);
int32_t  oe_bnc_nat64_ip4_to_ip6(const uint8_t ip4[4], bool local_prefix,
                                 uint8_t out_ip6[16]);
int32_t  oe_bnc_nat64_ip6_to_ip4(const uint8_t ip6[16], uint8_t out_ip4[4],
                                 bool *out_local);

void     oe_nat64_table_init(oe_nat64_table_t *tbl);
int32_t  oe_nat64_bind(oe_nat64_table_t *tbl, const uint8_t ip6[16],
                       uint16_t enclave16, uint8_t host_hint,
                       uint64_t now_ns, uint64_t ttl_ns, uint8_t out_ip4[4]);
int32_t  oe_nat64_lookup_v4(const oe_nat64_table_t *tbl, const uint8_t ip4[4],
                            uint64_t now_ns, uint8_t out_ip6[16]);
int32_t  oe_nat64_lookup_v6(const oe_nat64_table_t *tbl, const uint8_t ip6[16],
                            uint64_t now_ns, uint8_t out_ip4[4]);

/* ── BNW1 28 B Wire Frame Codec & Virtual PHYs ────────────────────────────── */
int32_t oe_bnw1_encode(const oe_bnw1_hdr_t *hdr, const uint8_t *payload,
                       uint8_t *out_wire, uint32_t out_cap,
                       uint32_t *out_wire_len);
int32_t oe_bnw1_decode(const uint8_t *wire, uint32_t wire_len,
                       oe_bnw1_hdr_t *out_hdr,
                       const uint8_t **out_payload);

/* PHY_LOOP (0): deterministic loopback ring over caller buffer */
int32_t oe_bnc_ring_init(oe_bnc_ring_t *r, uint32_t cap);
int32_t oe_bnc_loop_send(oe_bnc_ring_t *r, uint8_t *buf, uint32_t flow_id,
                         uint8_t flags, uint64_t seq, const uint8_t *payload,
                         uint16_t len, uint64_t now_ns);
int32_t oe_bnc_loop_recv(oe_bnc_ring_t *r, const uint8_t *buf,
                         oe_bnw1_hdr_t *out_hdr, uint8_t *out_payload,
                         uint16_t cap, uint64_t *out_enq_ns);

/* PHY_COOP_RING (1): multi-OE cooperative mesh ring (zero raw pointers) */
void    oe_bnc_coop_init(oe_bnc_coop_mesh_t *mesh);
int32_t oe_bnc_coop_add_node(oe_bnc_coop_mesh_t *mesh, uint32_t node_idx,
                             const uint8_t pk[32], uint16_t enclave16,
                             uint32_t tx_off, uint32_t tx_cap,
                             uint32_t rx_off, uint32_t rx_cap,
                             const oe_bnc_alpha_t *a, const oe_bnc_beta_t *b,
                             uint8_t shaper_flags);
int32_t oe_bnc_coop_set_veil(oe_bnc_coop_mesh_t *mesh, uint32_t node_idx,
                             uint8_t veil_mode);
int32_t oe_bnc_coop_send(oe_bnc_coop_mesh_t *mesh, uint8_t *arena,
                         uint32_t arena_cap, uint32_t src_idx,
                         uint32_t dst_idx, uint32_t flow_id, uint8_t flags,
                         const uint8_t *payload, uint16_t len, uint64_t now_ns);
int32_t oe_bnc_coop_step(oe_bnc_coop_mesh_t *mesh, uint8_t *arena,
                         uint32_t arena_cap, uint64_t now_ns);
int32_t oe_bnc_coop_recv(oe_bnc_coop_mesh_t *mesh, const uint8_t *arena,
                         uint32_t arena_cap, uint32_t node_idx,
                         uint32_t *out_src_idx, oe_bnw1_hdr_t *out_hdr,
                         uint8_t *out_payload, uint16_t cap,
                         uint64_t *out_enq_ns);

/* PHY_CHAN (2) & host-channel PHYs (veil-enforced bridge to oe_host_net_io) */
int32_t oe_bnc_chan_init(oe_bnc_chan_t *ch, uint8_t phy_id,
                         oe_net_chan_tx_fn tx_cb, oe_net_chan_rx_fn rx_cb,
                         void *user);
int32_t oe_bnc_chan_set_veil(oe_bnc_chan_t *ch, uint8_t veil_mode);
int32_t oe_bnc_chan_send(oe_bnc_chan_t *ch, uint32_t flow_id, uint8_t flags,
                         const uint8_t *payload, uint16_t len,
                         uint8_t *scratch, uint32_t scratch_cap);
int32_t oe_bnc_chan_recv(oe_bnc_chan_t *ch, uint8_t *scratch,
                         uint32_t scratch_cap, oe_bnw1_hdr_t *out_hdr,
                         uint8_t *out_payload, uint16_t cap);

/* ── Optional E2EE Peer Sealing (Tier-1 core only; NOT Stage-0 sigma0) ────── */
int32_t oe_bnc_peer_sess_init(oe_bnc_peer_sess_t *sess,
                              const uint8_t my_x25519_sk[32],
                              const uint8_t peer_x25519_pk[32],
                              const uint8_t contract_id[32],
                              uint64_t epoch, bool is_initiator);
int32_t oe_bnc_peer_seal(oe_bnc_peer_sess_t *sess, oe_bnw1_hdr_t *hdr,
                         const uint8_t *pt, uint16_t pt_len,
                         uint8_t *out_wire, uint32_t out_cap,
                         uint32_t *out_wire_len);
int32_t oe_bnc_peer_open(oe_bnc_peer_sess_t *sess, const uint8_t *wire,
                         uint32_t wire_len, oe_bnw1_hdr_t *out_hdr,
                         uint8_t *out_pt, uint16_t pt_cap,
                         uint16_t *out_pt_len);
void    oe_bnc_peer_sess_wipe(oe_bnc_peer_sess_t *sess);

#endif /* BOOTSTRAP_OE_NET_H */
