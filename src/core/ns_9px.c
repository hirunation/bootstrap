/*
 * bootstrap v0.1 — Plan 9 9PX 10+1 Root Namespace Implementation
 * Zero malloc · zero libc · zero float · zero __int128 · zero raw pointers in wire
 * Dual-compiled: x86_64 & wasm32 (-std=c17 -ffreestanding -Wpadded -Werror)
 */
#include "oe_ns.h"

#define NS_NONE 0xFFFFFFFFu

typedef struct {
    uint64_t          eff;
    oe_ns_mount_t    *m;
    oe_ns_prov_ent_t *p;
    uint32_t          rl;
    uint32_t          rsv;
    char              real[OE_NS_MAX_PATH];
} ns_res_t;

/* ── Freestanding Primitives (Immune to Libc Libcall Folding) ─────────────── */
static void ns_zero(void *dst, uint32_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    while (n--) {
        *d++ = 0u;
    }
}

static void ns_copy(void *dst, const void *src, uint32_t n) {
    volatile uint8_t *d = (volatile uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) {
        *d++ = *s++;
    }
}

static bool ns_eq(const char *a, const char *b, uint32_t n) {
    while (n--) {
        if (*a++ != *b++) {
            return false;
        }
    }
    return true;
}

static uint32_t ns_slen(const char *s, uint32_t mx) {
    uint32_t n = 0u;
    while (n < mx && s[n]) {
        n++;
    }
    return n;
}

static uint32_t ns_ld32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t ns_ld64(const uint8_t *p) {
    return (uint64_t)ns_ld32(p) | ((uint64_t)ns_ld32(p + 4) << 32);
}

static void ns_st16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void ns_st32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void ns_st64(uint8_t *p, uint64_t v) {
    ns_st32(p, (uint32_t)v);
    ns_st32(p + 4, (uint32_t)(v >> 32));
}

/* ── Castagnoli CRC32C (Bitwise Loop — Zero Table) ────────────────────────── */
uint32_t oe_ns_crc32c(uint32_t init, const uint8_t *buf, uint32_t len) {
    uint32_t c = ~init;
    while (buf && len--) {
        c ^= (uint32_t)*buf++;
        for (uint32_t b = 0u; b < 8u; b++) {
            c = (c >> 1) ^ (OE_CRC32C_POLY & (0u - (c & 1u)));
        }
    }
    return ~c;
}

/* ── Exact 64B NinePxFrame64 & 72B Stream Prefix Codecs ───────────────────── */
void oe_ns_frame_encode(const ninepx_frame64_t *f, uint8_t out64[64]) {
    ns_copy(out64, f, OE_NS_FRAME_BYTES);
}

int32_t oe_ns_frame_decode(const uint8_t in64[64], ninepx_frame64_t *out) {
    if (!in64 || !out) {
        return -OE_NS_E_BAD_ARG;
    }
    if ((in64[0] >> 4) != OE_NS_VER_1 || (in64[0] & 0x0Fu) > OE_9PX_CODEC_RAW) {
        return -OE_NS_E_BADFRAME;
    }
    ns_copy(out, in64, OE_NS_FRAME_BYTES);
    return OE_NS_OK;
}

void oe_ns_stream_encode(const ninepx_frame64_t *f, uint8_t out72[72]) {
    ns_st32(out72, OE_MAGIC_9PX1);
    ns_copy(out72 + 8, f, OE_NS_FRAME_BYTES);
    ns_st32(out72 + 4, oe_ns_crc32c(0u, out72 + 8, OE_NS_FRAME_BYTES));
}

int32_t oe_ns_stream_decode(const uint8_t in72[72], ninepx_frame64_t *out) {
    if (!in72 || !out) {
        return -OE_NS_E_BAD_ARG;
    }
    if (ns_ld32(in72) != OE_MAGIC_9PX1) {
        return -OE_NS_E_BADFRAME;
    }
    if (oe_ns_crc32c(0u, in72 + 8, OE_NS_FRAME_BYTES) != ns_ld32(in72 + 4)) {
        return -OE_NS_E_BAD_CRC;
    }
    return oe_ns_frame_decode(in72 + 8, out);
}

/* ── Canonical ASCII Path Validation & Segment Algebra ────────────────────── */
bool oe_ns_path_valid(const char *p, uint32_t len) {
    if (!p || !len || len > OE_NS_MAX_PATH || p[0] != '/') {
        return false;
    }
    uint32_t sl = 0u, dots = 0u, depth = 0u;
    for (uint32_t i = 1u; i < len; i++) {
        uint8_t c = (uint8_t)p[i];
        if (c == (uint8_t)'/') {
            if (!sl || (sl == dots && dots <= 2u) || ++depth >= OE_NS_MAX_DEPTH) {
                return false;
            }
            sl = 0u;
            dots = 0u;
        } else if (c < 0x20u || c > 0x7Eu || c == (uint8_t)'\\') {
            return false;
        } else {
            sl++;
            dots += (uint32_t)(c == (uint8_t)'.');
        }
    }
    return len == 1u || (sl && !(sl == dots && dots <= 2u));
}

static bool ns_pfx(const char *p, uint32_t pl, const char *s, uint32_t sl) {
    return (pl == 1u && p[0] == '/')
         ? (sl && s[0] == '/')
         : (sl >= pl && ns_eq(p, s, pl) && (sl == pl || s[pl] == '/'));
}

static bool ns_ovl(const char *a, uint32_t al, const char *b, uint32_t bl) {
    return ns_pfx(a, al, b, bl) || ns_pfx(b, bl, a, al);
}

static bool ns_xlate(const oe_ns_mount_t *m, const char *p, uint32_t pl,
                     char out[OE_NS_MAX_PATH], uint32_t *ol) {
    uint32_t off = (m->path_len == 1u) ? (pl == 1u) : m->path_len;
    uint32_t tl = pl - off;
    uint32_t sl = (m->src_len == 1u && m->src_path[0] == '/') ? 0u : m->src_len;
    if (sl + tl > OE_NS_MAX_PATH) {
        return false;
    }
    if (!sl && !tl) {
        out[0] = '/';
        *ol = 1u;
        return true;
    }
    ns_copy(out, m->src_path, sl);
    ns_copy(out + sl, p + off, tl);
    *ol = sl + tl;
    return true;
}

static bool ns_is_tp(const char *p, uint32_t l) {
    return l == 14u && ns_eq(p, OE_NS_PATH_TELEPORT, 14u);
}

/* ── Packed 10+1 Plan 9 Root Names (62 B .rodata) ─────────────────────────── */
static const char k_roots[] =
    "/ctl\0/ns\0/clu\0/net\0/key\0/proof\0/proc\0/mem\0/snap\0/synth\0/bios\0";

/* ── Lookups, Sweeper & 3-Way Cap Meet ────────────────────────────────────── */
static oe_ns_mount_t *ns_find_mnt(oe_ns_t *ns, uint8_t vid,
                                  const char *p, uint32_t pl) {
    oe_ns_mount_t *best = NULL;
    for (oe_ns_mount_t *m = ns->mounts; m < &ns->mounts[OE_NS_MAX_MOUNTS]; m++) {
        if (m->active && m->view_id == vid && ns_pfx(m->path, m->path_len, p, pl)
            && (!best || m->path_len > best->path_len
                || (m->path_len == best->path_len && m->prio > best->prio))) {
            best = m;
        }
    }
    return best;
}

static oe_ns_fid_t *ns_find_fid(oe_ns_t *ns, uint32_t fid) {
    for (oe_ns_fid_t *f = ns->fids; f < &ns->fids[OE_NS_MAX_FIDS]; f++) {
        if (f->active && f->fid == fid) {
            return f;
        }
    }
    return NULL;
}

static oe_ns_fid_t *ns_alloc_fid(oe_ns_t *ns, uint32_t fid) {
    if (fid == OE_NS_NOFID || ns_find_fid(ns, fid)) {
        return NULL;
    }
    for (oe_ns_fid_t *f = ns->fids; f < &ns->fids[OE_NS_MAX_FIDS]; f++) {
        if (!f->active) {
            ns_zero(f, (uint32_t)sizeof(*f));
            f->active = 1u;
            f->fid = fid;
            f->watcher_idx = NS_NONE;
            return f;
        }
    }
    return NULL;
}

static bool ns_chk_cap(const oe_ns_t *ns, uint64_t cid, uint64_t req,
                       const char *p, uint32_t pl, uint64_t *out) {
    uint64_t r = 0u;
    bool ok = ns->cap_check
            ? ns->cap_check(ns->cap_ctx, cid, ns->epoch, req, p, pl, &r)
            : (cid && cid == ns->root_cap_id && ((r = ns->root_rights), true));
    *out = ok ? r : 0u;
    return ok && (r & req) == req;
}

static int32_t ns_res(oe_ns_t *ns, uint8_t vid, uint64_t cid, uint64_t base_r,
                      const char *p, uint32_t pl, uint64_t req, ns_res_t *out) {
    oe_ns_mount_t *m = ns_find_mnt(ns, vid, p, pl);
    out->m = m;
    out->p = NULL;
    out->eff = 0u;
    if (m) {
        if (!ns_xlate(m, p, pl, out->real, &out->rl)) {
            return -OE_NS_E_PATH_INVALID;
        }
    } else if (pl == 1u && p[0] == '/') {
        out->real[0] = '/';
        out->rl = 1u;
    } else {
        return -OE_NS_E_NOTFOUND;
    }
    uint64_t proc = 0u;
    if (!ns_chk_cap(ns, cid, req, out->real, out->rl, &proc)) {
        return -OE_NS_E_DENIED;
    }
    oe_ns_prov_ent_t *best = NULL;
    if (m) {
        for (oe_ns_prov_ent_t *r = ns->provs; r < &ns->provs[OE_NS_MAX_PROVIDERS]; r++) {
            if (r->active && ns_pfx(r->path, r->path_len, out->real, out->rl)
                && (!best || r->path_len > best->path_len)) {
                best = r;
            }
        }
    }
    out->p = best;
    out->eff = base_r & proc & (m ? m->mount_cap : ns->root_rights)
             & (best ? best->node_cap : ~0ULL);
    return ((out->eff & req) == req) ? OE_NS_OK : -OE_NS_E_DENIED;
}

static void ns_set_mnt(oe_ns_t *ns, oe_ns_mount_t *m, uint8_t vid,
                       uint16_t flags, uint16_t prio, uint64_t cap,
                       const char *p, uint32_t pl, const char *s, uint32_t sl) {
    m->active = 1u;
    m->view_id = vid;
    m->mount_id = ns->next_mount_id++;
    m->qid_path = (uint32_t)(ns->next_qid++);
    m->flags = flags;
    m->prio = prio;
    m->mount_cap = cap;
    m->path_len = (uint8_t)pl;
    m->src_len = (uint8_t)sl;
    ns_copy(m->path, p, pl);
    ns_copy(m->src_path, s, sl);
}

/* Shared sweep: bios_mode=true permanently clears /bios across all views;
 * bios_mode=false clears dead view vid */
static void ns_sweep(oe_ns_t *ns, uint8_t vid, bool bios_mode) {
    for (oe_ns_mount_t *m = ns->mounts; m < &ns->mounts[OE_NS_MAX_MOUNTS]; m++) {
        if (!m->active) {
            continue;
        }
        bool hit = bios_mode
                 ? ((m->flags & OE_NS_M_BOOT_ONLY)
                    || ns_ovl(m->path, m->path_len, OE_NS_PATH_BIOS, 5u)
                    || ns_ovl(m->src_path, m->src_len, OE_NS_PATH_BIOS, 5u))
                 : (m->view_id == vid);
        if (hit) {
            ns->mount_count -= (uint32_t)(bios_mode && !m->view_id && ns->mount_count);
            m->active = 0u;
        }
    }
    for (oe_ns_fid_t *f = ns->fids; f < &ns->fids[OE_NS_MAX_FIDS]; f++) {
        if (f->active && bios_mode && ns_pfx(OE_NS_PATH_BIOS, 5u, f->path, f->path_len)) {
            if (f->watcher_idx < OE_NS_MAX_WATCHERS) {
                ns->watchers[f->watcher_idx].active = 0u;
            }
            f->active = 0u;
        }
    }
    for (oe_ns_watcher_t *w = ns->watchers; w < &ns->watchers[OE_NS_MAX_WATCHERS]; w++) {
        if (w->active && (bios_mode ? ns_pfx(OE_NS_PATH_BIOS, 5u, w->path, w->path_len)
                                    : (w->view_id == vid))) {
            w->active = 0u;
        }
    }
}

static uint32_t ns_get_watch(oe_ns_t *ns, oe_ns_fid_t *f) {
    if (f->watcher_idx < OE_NS_MAX_WATCHERS) {
        return f->watcher_idx;
    }
    for (uint32_t i = 0u; i < OE_NS_MAX_WATCHERS; i++) {
        oe_ns_watcher_t *w = &ns->watchers[i];
        if (!w->active) {
            ns_zero(w, (uint32_t)sizeof(*w));
            w->active = 1u;
            w->fid = f->fid;
            w->view_id = f->view_id;
            w->path_len = f->path_len;
            ns_copy(w->path, f->path, f->path_len);
            return (f->watcher_idx = i);
        }
    }
    return NS_NONE;
}

static int32_t ns_clone_mnts(oe_ns_t *dst, uint8_t dvid,
                             const oe_ns_t *src, uint8_t svid,
                             const char *sp, uint32_t sl,
                             uint64_t caps, uint32_t *out_n) {
    uint32_t mark = dst->next_mount_id, added = 0u;
    oe_ns_mount_t *nm = dst->mounts;
    int32_t err = OE_NS_OK;

    for (const oe_ns_mount_t *pm = src->mounts; pm < &src->mounts[OE_NS_MAX_MOUNTS]; pm++) {
        if (!pm->active || pm->view_id != svid || !ns_ovl(pm->path, pm->path_len, sp, sl)) {
            continue;
        }
        while (nm < &dst->mounts[OE_NS_MAX_MOUNTS] && nm->active) {
            nm++;
        }
        if (nm >= &dst->mounts[OE_NS_MAX_MOUNTS]) {
            err = -OE_NS_E_NOMEM;
            break;
        }
        char real[OE_NS_MAX_PATH];
        const char *np = "/", *nsrc = pm->src_path;
        uint32_t npl = 1u, nsl = pm->src_len;
        if (ns_pfx(sp, sl, pm->path, pm->path_len)) {
            if (sl == 1u) {
                np = pm->path;
                npl = pm->path_len;
            } else if (pm->path_len > sl) {
                np = pm->path + sl;
                npl = pm->path_len - sl;
            }
        } else if (!ns_xlate(pm, sp, sl, real, &nsl)) {
            err = -OE_NS_E_PATH_INVALID;
            break;
        } else {
            nsrc = real;
        }
        ns_set_mnt(dst, nm++, dvid, pm->flags, pm->prio, pm->mount_cap & caps,
                   np, npl, nsrc, nsl);
        added++;
    }
    if (!err && sl > 1u && !added) {
        err = -OE_NS_E_NOTFOUND;
    }
    if (err) {
        for (oe_ns_mount_t *m = dst->mounts; m < &dst->mounts[OE_NS_MAX_MOUNTS]; m++) {
            if (m->active && m->view_id == dvid && m->mount_id >= mark) {
                m->active = 0u;
            }
        }
        return err;
    }
    if (out_n) {
        *out_n = added;
    }
    return OE_NS_OK;
}

/* ── Public Lifecycle, Hooks, Cloning & Notification API ──────────────────── */
int32_t oe_ns_init(oe_ns_t *ns, uint64_t root_cap_id, uint64_t root_rights) {
    if (!ns) {
        return -OE_NS_E_BAD_ARG;
    }
    ns_zero(ns, (uint32_t)sizeof(*ns));
    ns->epoch = 1u;
    ns->next_qid = 1u;
    ns->root_cap_id = root_cap_id;
    ns->root_rights = root_rights;
    ns->teleport_buf = ns->teleport_inline;
    ns->teleport_cap = OE_NS_TELEPORT_DEFAULT_BYTES;
    ns->next_mount_id = 1u;
    ns->next_node_id = 1u;
    ns->view_used_mask = 1u;
    const char *rp = k_roots;
    for (uint32_t i = 0u; i < OE_NS_BOOT_ROOT_COUNT; i++) {
        uint32_t rl = ns_slen(rp, 8u);
        uint16_t fl = (uint16_t)((((0x0433u >> i) & 1u) ? OE_NS_M_LOCKED_SYSTEM : 0u)
                               | ((i == OE_NS_ROOT_BIOS) ? OE_NS_M_BOOT_ONLY : 0u));
        ns_set_mnt(ns, &ns->mounts[i], 0u, fl, 100u, root_rights, rp, rl, rp, rl);
        ns->mount_count++;
        rp += rl + 1u;
    }
    return OE_NS_OK;
}

void oe_ns_bind_cap_hook(oe_ns_t *ns, oe_ns_cap_check_fn fn, void *cap_ctx) {
    if (ns) {
        ns->cap_check = fn;
        ns->cap_ctx = cap_ctx;
    }
}

int32_t oe_ns_bind_teleport(oe_ns_t *ns, uint8_t *buf, uint32_t cap) {
    if (!ns || !buf || !cap) {
        return -OE_NS_E_BAD_ARG;
    }
    ns->teleport_buf = buf;
    ns->teleport_cap = cap;
    ns->teleport_len = 0u;
    ns->teleport_cursor = 0u;
    return OE_NS_OK;
}

int32_t oe_ns_unmount_bios(oe_ns_t *ns) {
    if (!ns) {
        return -OE_NS_E_BAD_ARG;
    }
    if (!ns->bios_unmounted) {
        ns->bios_unmounted = 1u;
        ns->view_bios_dead_mask = NS_NONE;
        ns_sweep(ns, 0u, true);
        ns->epoch++;
        oe_ns_notify(ns, 0u, OE_NS_PATH_BIOS, 5u, OE_9PX_TUNMOUNT, 0u, NS_NONE);
    }
    return OE_NS_OK;
}

int32_t oe_ns_register_provider(oe_ns_t *ns, const char *path,
                                uint64_t node_cap, uint16_t node_flags,
                                const oe_ns_provider_t *prov) {
    if (!ns || !path || !prov) {
        return -OE_NS_E_BAD_ARG;
    }
    uint32_t pl = ns_slen(path, OE_NS_MAX_PATH + 1u);
    if (!oe_ns_path_valid(path, pl)) {
        return -OE_NS_E_PATH_INVALID;
    }
    oe_ns_prov_ent_t *s = NULL;
    for (oe_ns_prov_ent_t *r = ns->provs; r < &ns->provs[OE_NS_MAX_PROVIDERS]; r++) {
        if (r->active && r->path_len == pl && ns_eq(r->path, path, pl)) {
            s = r;
            break;
        }
        if (!r->active && !s) {
            s = r;
        }
    }
    if (!s) {
        return -OE_NS_E_NOMEM;
    }
    if (!s->active) {
        s->active = 1u;
        s->node_id = ns->next_node_id++;
    }
    s->node_cap = node_cap;
    s->node_flags = node_flags;
    ns_copy(&s->read, prov, (uint32_t)sizeof(*prov));
    s->path_len = (uint8_t)pl;
    ns_copy(s->path, path, pl);
    return OE_NS_OK;
}

int32_t oe_ns_clone(const oe_ns_t *parent, oe_ns_t *child,
                    uint64_t atten_caps, const char *seal_prefix) {
    if (!parent || !child || parent == child) {
        return -OE_NS_E_BAD_ARG;
    }
    const char *seal = seal_prefix ? seal_prefix : "/";
    uint32_t sl = ns_slen(seal, OE_NS_MAX_PATH + 1u);
    if (!oe_ns_path_valid(seal, sl)) {
        return -OE_NS_E_PATH_INVALID;
    }
    uint64_t eff = parent->root_rights & atten_caps
                 & ~(OE_NS_R_OVERRIDE | OE_NS_R_UNIQUE_LEASE);
    ns_zero(child, (uint32_t)sizeof(*child));
    ns_copy(child, parent, 40u);
    child->epoch++;
    child->root_rights = eff;
    child->cap_check = parent->cap_check;
    child->cap_ctx = parent->cap_ctx;
    child->teleport_buf = child->teleport_inline;
    child->teleport_cap = OE_NS_TELEPORT_DEFAULT_BYTES;
    child->next_mount_id = parent->next_mount_id;
    child->next_node_id = parent->next_node_id;
    child->bios_unmounted = parent->bios_unmounted;
    child->view_used_mask = 1u;
    child->view_bios_dead_mask = parent->view_bios_dead_mask;
    ns_copy(child->provs, parent->provs, (uint32_t)sizeof(child->provs));
    return ns_clone_mnts(child, 0u, parent, 0u, seal, sl, eff, &child->mount_count);
}

void oe_ns_notify(oe_ns_t *ns, uint8_t vid, const char *p, uint32_t pl,
                  uint8_t op, uint32_t bytes, uint32_t mid) {
    if (!ns || !p || !pl) {
        return;
    }
    uint32_t pcrc = oe_ns_crc32c(0u, (const uint8_t *)p, pl);
    for (oe_ns_watcher_t *w = ns->watchers; w < &ns->watchers[OE_NS_MAX_WATCHERS]; w++) {
        if (!w->active || w->view_id != vid || !ns_ovl(w->path, w->path_len, p, pl)) {
            continue;
        }
        bool full = (w->count >= OE_NS_WATCH_Q_CAP);
        oe_ns_watch_ev_t *ev = &w->q[full ? ((w->tail - 1u) & 7u) : w->tail];
        ev->epoch = ns->epoch;
        ev->seq = ++w->next_seq;
        ev->path_crc32c = pcrc;
        ev->mount_id = mid;
        ev->op = op;
        ev->view_id = vid;
        ev->reserved = 0u;
        ev->bytes = full ? (ev->bytes + bytes) : bytes;
        ev->flags = full ? (uint8_t)(ev->flags | OE_NS_WEV_F_COALESCED) : 0u;
        if (!full) {
            w->tail = (w->tail + 1u) & 7u;
            w->count++;
        }
    }
}

/* ── Compact 9PX RPC Dispatcher ───────────────────────────────────────────── */
static int32_t ns_err(ninepx_frame64_t *resp, uint16_t code) {
    resp->hdr.op = OE_9PX_RERROR;
    resp->hdr.payload_len = 16u;
    resp->hdr.flags = 0u;
    ns_st16(resp->fast_slot, code);
    resp->fast_slot[2] = (uint8_t)OE_DOM_NS;
    return -(int32_t)code;
}

static bool ns_pick(const ninepx_frame64_t *req, const uint8_t *body,
                    uint32_t blen, uint32_t off, const char **op, uint32_t *ol) {
    uint32_t l = req->hdr.payload_len;
    if (!l || (body ? (l > blen) : (l > 32u - off))) {
        return false;
    }
    *op = body ? (const char *)body : (const char *)(req->fast_slot + off);
    *ol = l;
    return true;
}

int32_t oe_ns_dispatch(oe_ns_t *ns, const ninepx_frame64_t *req,
                       const uint8_t *in_body, uint32_t in_body_len,
                       ninepx_frame64_t *resp, uint8_t *out_body,
                       uint32_t out_body_cap) {
    if (!ns || !req || !resp) {
        return -OE_NS_E_BAD_ARG;
    }
    uint8_t vm = req->hdr.ver_mode, op = req->hdr.op;
    ns_zero(resp, (uint32_t)sizeof(*resp));
    resp->hdr.ver_mode = OE_9PX_VER_MODE(OE_NS_VER_1, ((vm & 0x0Fu) <= 3u) ? (vm & 0x0Fu) : 0u);
    resp->hdr.tag = req->hdr.tag;
    resp->hdr.fid = req->hdr.fid;
    resp->hdr.cap_id = req->hdr.cap_id;
    resp->hdr.epoch = ns->epoch;
    if ((vm >> 4) != OE_NS_VER_1 || (vm & 0x0Fu) > OE_9PX_CODEC_RAW) {
        return ns_err(resp, OE_NS_E_BADFRAME);
    }

    uint32_t u0 = ns_ld32(req->fast_slot);
    uint32_t u8 = ns_ld32(req->fast_slot + 8);
    uint64_t q0 = ns_ld64(req->fast_slot);
    uint64_t q4 = ns_ld64(req->fast_slot + 4);
    uint16_t ofl = req->hdr.flags;

    if (op == OE_9PX_TVERSION) {
        ns_st32(resp->fast_slot, (u0 && u0 < ns->teleport_cap) ? u0 : ns->teleport_cap);
        resp->fast_slot[4] = OE_HASH_BLAKE3_256;
        resp->fast_slot[5] = OE_NS_VER_1;
        ns_st16(resp->fast_slot + 6, (uint16_t)ns->mount_count);
        resp->hdr.op = OE_9PX_RVERSION;
        return OE_NS_OK;
    }

    if (op == OE_9PX_TAUTH || op == OE_9PX_TATTACH) {
        bool att = (op == OE_9PX_TATTACH);
        if (req->hdr.epoch && req->hdr.epoch != ns->epoch) {
            return ns_err(resp, OE_NS_E_STALE_EPOCH);
        }
        uint64_t cid = req->hdr.cap_id, mask = ~0ULL, proc = 0u;
        if (att && u8 && u8 != OE_NS_NOFID) {
            oe_ns_fid_t *af = ns_find_fid(ns, u8);
            if (!af || !af->is_auth) {
                return ns_err(resp, OE_NS_E_DENIED);
            }
            cid = af->cap_id;
            mask = af->eff_rights;
        }
        if (!ns_chk_cap(ns, cid, 0u, "/", 1u, &proc)) {
            return ns_err(resp, OE_NS_E_DENIED);
        }
        uint64_t eff = (proc & mask) & (q0 ? q0 : ~0ULL);
        if (!att && !eff) {
            return ns_err(resp, OE_NS_E_DENIED);
        }
        const char *ap = "/";
        uint32_t al = 1u;
        oe_ns_mount_t *m = NULL;
        if (att && req->hdr.payload_len) {
            if (!ns_pick(req, in_body, in_body_len, 12u, &ap, &al)) {
                return ns_err(resp, OE_NS_E_BADFRAME);
            }
            if (!(eff & OE_NS_R_WALK)) {
                return ns_err(resp, OE_NS_E_DENIED);
            }
            if (!oe_ns_path_valid(ap, al)) {
                return ns_err(resp, OE_NS_E_PATH_INVALID);
            }
            if (al > 1u && !(m = ns_find_mnt(ns, 0u, ap, al))) {
                return ns_err(resp, OE_NS_E_NOTFOUND);
            }
            if (m) {
                eff &= m->mount_cap;
            }
        }
        oe_ns_fid_t *rf = ns_alloc_fid(ns, req->hdr.fid);
        if (!rf) {
            return ns_err(resp, OE_NS_E_BADFID);
        }
        rf->cap_id = cid;
        rf->eff_rights = eff;
        rf->is_auth = (uint8_t)(!att);
        rf->mount_id = m ? m->mount_id : OE_NS_NOFID;
        rf->qid_path = m ? m->qid_path : 0u;
        rf->path_len = (uint8_t)al;
        ns_copy(rf->path, ap, al);
        ns_st64(resp->fast_slot, eff);
        ns_st64(resp->fast_slot + 8, ns->epoch);
        resp->hdr.op = (uint8_t)(op + 1u);
        return OE_NS_OK;
    }

    oe_ns_fid_t *f = ns_find_fid(ns, req->hdr.fid);
    if (!f || (op != OE_9PX_TCLUNK && f->is_auth)) {
        return ns_err(resp, OE_NS_E_BADFID);
    }
    if (op == OE_9PX_TCLUNK) {
        uint8_t vid = f->view_id;
        if (f->watcher_idx < OE_NS_MAX_WATCHERS) {
            ns->watchers[f->watcher_idx].active = 0u;
        }
        f->active = 0u;
        if (vid && vid < OE_NS_MAX_VIEWS) {
            bool busy = false;
            for (oe_ns_fid_t *x = ns->fids; x < &ns->fids[OE_NS_MAX_FIDS]; x++) {
                busy |= (x->active && x->view_id == vid);
            }
            if (!busy) {
                ns_sweep(ns, vid, false);
                ns->view_used_mask &= ~(1u << vid);
            }
        }
        resp->hdr.op = OE_9PX_RCLUNK;
        return OE_NS_OK;
    }

    const char *path = NULL;
    uint32_t plen = 0u;
    if (op == OE_9PX_TWALK || op == OE_9PX_TMOUNT
        || ((op == OE_9PX_TCLONE || op == OE_9PX_TUNMOUNT) && req->hdr.payload_len)) {
        if (!ns_pick(req, in_body, in_body_len, (op == OE_9PX_TUNMOUNT) ? 4u : 12u, &path, &plen)) {
            return ns_err(resp, OE_NS_E_BADFRAME);
        }
        if ((op != OE_9PX_TWALK || (f->eff_rights & OE_NS_R_WALK)) && !oe_ns_path_valid(path, plen)) {
            return ns_err(resp, OE_NS_E_PATH_INVALID);
        }
    }

    ns_res_t r;
    if (op == OE_9PX_TWALK) {
        if (!(f->eff_rights & OE_NS_R_WALK)) {
            return ns_err(resp, OE_NS_E_DENIED);
        }
        uint64_t cid = req->hdr.cap_id ? req->hdr.cap_id : f->cap_id;
        int32_t rc = ns_res(ns, f->view_id, cid, f->eff_rights, path, plen, OE_NS_R_WALK, &r);
        if (rc) {
            return ns_err(resp, (uint16_t)(-rc));
        }
        if (q4) {
            r.eff &= q4;
        }
        oe_ns_fid_t *nf = ns_alloc_fid(ns, u0);
        if (!nf) {
            return ns_err(resp, OE_NS_E_BADFID);
        }
        nf->cap_id = cid;
        nf->eff_rights = r.eff;
        nf->view_id = f->view_id;
        nf->mount_id = r.m ? r.m->mount_id : OE_NS_NOFID;
        nf->qid_path = (r.m ? (uint64_t)r.m->qid_path : 0u)
                     | (r.p ? ((uint64_t)r.p->node_id << 32) : 0u);
        nf->path_len = (uint8_t)plen;
        ns_copy(nf->path, path, plen);
        ns_st32(resp->fast_slot, u0);
        ns_st64(resp->fast_slot + 4, r.eff);
        ns_st64(resp->fast_slot + 12, nf->qid_path);
        ns_st32(resp->fast_slot + 20, nf->mount_id);
        resp->hdr.op = OE_9PX_RWALK;
        return OE_NS_OK;
    }

    bool wr = (op == OE_9PX_TWRITE);
    bool wt = (op == OE_9PX_TREAD) && (((f->open_flags | ofl) & OE_NS_O_WATCH) != 0u);
    uint32_t need = 0u;
    if (op == OE_9PX_TOPEN) {
        need = (uint32_t)(((ofl & OE_NS_O_READ) ? OE_NS_R_READ : 0u)
                        | ((ofl & OE_NS_O_WRITE) ? OE_NS_R_WRITE : 0u)
                        | ((ofl & OE_NS_O_WATCH) ? OE_NS_R_WATCH : 0u));
        if (!need) {
            return ns_err(resp, OE_NS_E_BAD_ARG);
        }
    } else if (op == OE_9PX_TREAD || wr) {
        if (!f->is_open) {
            return ns_err(resp, OE_NS_E_BADFID);
        }
        if (!(f->open_flags & (wr ? OE_NS_O_WRITE : (uint16_t)(OE_NS_O_READ | OE_NS_O_WATCH)))) {
            return ns_err(resp, OE_NS_E_DENIED);
        }
        need = (uint32_t)(wr ? OE_NS_R_WRITE : (wt ? OE_NS_R_WATCH : OE_NS_R_READ));
    } else if (op == OE_9PX_TSTAT) {
        need = (uint32_t)OE_NS_R_STAT;
    } else if (op == OE_9PX_TCLONE) {
        need = (uint32_t)OE_NS_R_CLONE;
    } else if (op == OE_9PX_TMOUNT || op == OE_9PX_TUNMOUNT) {
        need = (uint32_t)OE_NS_R_MOUNT;
    } else {
        return ns_err(resp, OE_NS_E_BADOP);
    }

    if (ns_res(ns, f->view_id, f->cap_id, f->eff_rights, f->path, f->path_len, need, &r)) {
        return ns_err(resp, OE_NS_E_DENIED);
    }
    if ((wr || (op == OE_9PX_TOPEN && (ofl & OE_NS_O_WRITE)))
        && r.p && (r.p->node_flags & OE_NS_NODE_F_READONLY)) {
        return ns_err(resp, OE_NS_E_DENIED);
    }

    if (op == OE_9PX_TOPEN) {
        uint32_t wid = (ofl & OE_NS_O_WATCH) ? ns_get_watch(ns, f) : NS_NONE;
        if ((ofl & OE_NS_O_WATCH) && wid == NS_NONE) {
            return ns_err(resp, OE_NS_E_NOMEM);
        }
        f->is_open = 1u;
        f->open_flags = ofl;
        f->eff_rights = r.eff;
        ns_st64(resp->fast_slot, r.eff);
        ns_st32(resp->fast_slot + 8, wid);
        ns_st32(resp->fast_slot + 12, ofl);
        resp->hdr.op = OE_9PX_ROPEN;
        return OE_NS_OK;
    }

    if (op == OE_9PX_TREAD || wr) {
        uint32_t n = 0u, coal = 0u;
        int32_t rc = OE_NS_OK;
        if (wt) {
            uint32_t wid = ns_get_watch(ns, f);
            if (wid == NS_NONE) {
                return ns_err(resp, OE_NS_E_NOMEM);
            }
            oe_ns_watcher_t *w = &ns->watchers[wid];
            uint32_t mx = out_body ? (out_body_cap / 32u) : 1u;
            if (u8 / 32u < mx) {
                mx = u8 / 32u;
            }
            while (n < mx * 32u && w->count) {
                oe_ns_watch_ev_t *ev = &w->q[w->head];
                coal |= (ev->flags & OE_NS_WEV_F_COALESCED);
                ns_copy(out_body ? (out_body + n) : resp->fast_slot, ev, 32u);
                w->head = (w->head + 1u) & 7u;
                w->count--;
                n += 32u;
            }
        } else if (!wr) {
            uint32_t cap = out_body ? out_body_cap : 32u;
            uint32_t cnt = (u8 < cap) ? u8 : cap;
            uint8_t *dst = out_body ? out_body : resp->fast_slot;
            if (r.p && r.p->read) {
                rc = r.p->read(r.p->user, r.real, r.rl, q0, dst, cnt, &n);
                if (n > cnt) {
                    n = cnt;
                }
            } else if (ns_is_tp(r.real, r.rl)) {
                if (q0 < ns->teleport_len) {
                    uint32_t av = ns->teleport_len - (uint32_t)q0;
                    n = (cnt < av) ? cnt : av;
                    ns_copy(dst, ns->teleport_buf + (uint32_t)q0, n);
                    ns->teleport_cursor = q0 + n;
                }
            } else {
                return ns_err(resp, OE_NS_E_NOTFOUND);
            }
            if (rc) {
                return ns_err(resp, (uint16_t)((rc < 0) ? -rc : rc));
            }
        } else {
            uint32_t wl = req->hdr.payload_len;
            const char *src = NULL;
            if (wl && !ns_pick(req, in_body, in_body_len, 8u, &src, &wl)) {
                return ns_err(resp, OE_NS_E_BOUNDS);
            }
            if (r.p && r.p->write) {
                rc = r.p->write(r.p->user, r.real, r.rl, q0, (const uint8_t *)src, wl, &n);
            } else if (ns_is_tp(r.real, r.rl)) {
                if (q0 > ns->teleport_cap || wl > ns->teleport_cap - (uint32_t)q0) {
                    return ns_err(resp, OE_NS_E_BOUNDS);
                }
                if (!q0 && !wl) {
                    ns->teleport_len = 0u;
                    ns->teleport_cursor = 0u;
                } else {
                    ns_copy(ns->teleport_buf + (uint32_t)q0, src, wl);
                    uint32_t end = (uint32_t)q0 + wl;
                    ns->teleport_cursor = end;
                    if (end > ns->teleport_len) {
                        ns->teleport_len = end;
                    }
                }
                n = wl;
            } else {
                return ns_err(resp, OE_NS_E_NOTFOUND);
            }
            if (rc) {
                return ns_err(resp, (uint16_t)((rc < 0) ? -rc : rc));
            }
            ns->epoch++;
            oe_ns_notify(ns, f->view_id, f->path, f->path_len,
                         OE_9PX_TWRITE, n, r.m ? r.m->mount_id : NS_NONE);
            ns_st32(resp->fast_slot, n);
            ns_st64(resp->fast_slot + 4, ns->epoch);
            resp->hdr.op = OE_9PX_RWRITE;
            resp->hdr.epoch = ns->epoch;
            return OE_NS_OK;
        }
        resp->hdr.op = OE_9PX_RREAD;
        resp->hdr.payload_len = n;
        if (out_body) {
            ns_st32(resp->fast_slot, n);
            ns_st64(resp->fast_slot + 4, q0);
            ns_st32(resp->fast_slot + 12, coal);
        }
        return OE_NS_OK;
    }

    if (op == OE_9PX_TSTAT) {
        oe_ns_stat_t st = { f->qid_path, 0u, r.eff, r.m ? r.m->mount_id : OE_NS_NOFID,
                            r.m ? r.m->flags : OE_NS_M_LOCKED_SYSTEM, OE_NS_NODE_F_DIR };
        if (r.p && r.p->stat) {
            int32_t rc = r.p->stat(r.p->user, r.real, r.rl, &st.size, &st.node_flags);
            if (rc) {
                return ns_err(resp, (uint16_t)((rc < 0) ? -rc : rc));
            }
        } else if (ns_is_tp(r.real, r.rl)) {
            st.size = ns->teleport_len;
            st.node_flags = 0u;
        } else if (r.p) {
            st.node_flags = r.p->node_flags;
        }
        ns_copy(resp->fast_slot, &st, 32u);
        if (out_body && out_body_cap >= 32u) {
            ns_copy(out_body, &st, 32u);
        }
        resp->hdr.op = OE_9PX_RSTAT;
        resp->hdr.payload_len = 32u;
        return OE_NS_OK;
    }

    if (op == OE_9PX_TCLONE) {
        uint64_t cc = r.eff & (q4 ? q4 : r.eff) & ~(OE_NS_R_OVERRIDE | OE_NS_R_UNIQUE_LEASE);
        uint8_t nvid = 1u;
        while (nvid < OE_NS_MAX_VIEWS && (ns->view_used_mask & (1u << nvid))) {
            nvid++;
        }
        if (nvid >= OE_NS_MAX_VIEWS) {
            return ns_err(resp, OE_NS_E_NOMEM);
        }
        oe_ns_fid_t *nf = ns_alloc_fid(ns, u0);
        if (!nf) {
            return ns_err(resp, OE_NS_E_BADFID);
        }
        int32_t rc = ns_clone_mnts(ns, nvid, ns, f->view_id,
                                   path ? path : f->path, path ? plen : f->path_len, cc, NULL);
        if (rc) {
            nf->active = 0u;
            return ns_err(resp, (uint16_t)(-rc));
        }
        ns->view_used_mask |= (1u << nvid);
        nf->cap_id = f->cap_id;
        nf->eff_rights = cc;
        nf->view_id = nvid;
        nf->mount_id = OE_NS_NOFID;
        nf->path[0] = '/';
        nf->path_len = 1u;
        ns->epoch++;
        ns_st32(resp->fast_slot, u0);
        ns_st32(resp->fast_slot + 4, nvid);
        ns_st64(resp->fast_slot + 8, cc);
        ns_st64(resp->fast_slot + 16, ns->epoch);
        resp->hdr.op = OE_9PX_RCLONE;
        resp->hdr.epoch = ns->epoch;
        return OE_NS_OK;
    }

    if (op == OE_9PX_TMOUNT) {
        if (ns->bios_unmounted && ns_ovl(path, plen, OE_NS_PATH_BIOS, 5u)) {
            return ns_err(resp, OE_NS_E_SHADOW);
        }
        uint16_t mf = (uint16_t)(ofl & 0x00CFu);
        uint16_t prio = 100u;
        oe_ns_mount_t *slot = NULL;
        for (oe_ns_mount_t *cm = ns->mounts; cm < &ns->mounts[OE_NS_MAX_MOUNTS]; cm++) {
            if (!cm->active) {
                if (!slot) {
                    slot = cm;
                }
                continue;
            }
            if (cm->view_id != f->view_id) {
                continue;
            }
            if ((cm->flags & OE_NS_M_LOCKED_SYSTEM) && !(r.eff & OE_NS_R_OVERRIDE)
                && ns_ovl(path, plen, cm->path, cm->path_len)) {
                return ns_err(resp, OE_NS_E_SHADOW);
            }
            if (cm->path_len == plen && ns_eq(cm->path, path, plen)) {
                if (mf & OE_NS_M_REPL) {
                    slot = cm;
                } else if ((mf & OE_NS_M_BEFORE) && cm->prio >= prio) {
                    prio = (uint16_t)(cm->prio + 1u);
                } else if ((mf & OE_NS_M_AFTER) && cm->prio <= prio) {
                    prio = cm->prio ? (uint16_t)(cm->prio - 1u) : 0u;
                }
            }
        }
        if (!slot) {
            return ns_err(resp, OE_NS_E_NOMEM);
        }
        uint64_t mc = r.eff & (q4 ? q4 : r.eff) & ~OE_NS_R_OVERRIDE;
        const char *sp = path;
        uint32_t sl = plen;
        ns_res_t sr;
        if ((mf & OE_NS_M_BIND) && u0 != OE_NS_NOFID) {
            oe_ns_fid_t *sf = ns_find_fid(ns, u0);
            if (!sf || sf->is_auth || sf->view_id != f->view_id) {
                return ns_err(resp, OE_NS_E_BADFID);
            }
            if (ns_res(ns, f->view_id, sf->cap_id, sf->eff_rights,
                       sf->path, sf->path_len, OE_NS_R_WALK, &sr)) {
                return ns_err(resp, OE_NS_E_DENIED);
            }
            sp = sr.real;
            sl = sr.rl;
            mc &= sr.eff;
        }
        if (!(r.eff & OE_NS_R_OVERRIDE)) {
            mf &= (uint16_t)~OE_NS_M_LOCKED_SYSTEM;
        }
        ns->mount_count += (uint32_t)(!slot->active && !f->view_id);
        ns_set_mnt(ns, slot, f->view_id, mf, prio, mc, path, plen, sp, sl);
        ns->epoch++;
        oe_ns_notify(ns, f->view_id, path, plen, OE_9PX_TMOUNT, 0u, slot->mount_id);
        ns_st32(resp->fast_slot, slot->mount_id);
        ns_st64(resp->fast_slot + 4, mc);
        resp->hdr.op = OE_9PX_RMOUNT;
        resp->hdr.epoch = ns->epoch;
        return OE_NS_OK;
    }

    /* OE_9PX_TUNMOUNT */
    oe_ns_mount_t *tm = NULL;
    for (oe_ns_mount_t *cm = ns->mounts; cm < &ns->mounts[OE_NS_MAX_MOUNTS]; cm++) {
        if (!cm->active || cm->view_id != f->view_id) {
            continue;
        }
        if (!path && cm->mount_id == u0) {
            tm = cm;
            break;
        }
        if (path && cm->path_len == plen && ns_eq(cm->path, path, plen)
            && (!tm || cm->prio >= tm->prio)) {
            tm = cm;
        }
    }
    if (!tm) {
        return ns_err(resp, OE_NS_E_NOTFOUND);
    }
    if ((tm->flags & OE_NS_M_LOCKED_SYSTEM) && !(r.eff & OE_NS_R_OVERRIDE)) {
        return ns_err(resp, OE_NS_E_SHADOW);
    }
    uint32_t ulen = tm->path_len, umid = tm->mount_id;
    ns_copy(r.real, tm->path, ulen);
    ns->mount_count -= (uint32_t)(!tm->view_id && ns->mount_count);
    tm->active = 0u;
    ns->epoch++;
    oe_ns_notify(ns, f->view_id, r.real, ulen, OE_9PX_TUNMOUNT, 0u, umid);
    resp->hdr.op = OE_9PX_RUNMOUNT;
    resp->hdr.epoch = ns->epoch;
    return OE_NS_OK;
}
