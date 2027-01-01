/*
 * bootstrap v0.1 — GDG-1 Decision Graph, Two-Stroke /synth/oracle Seam,
 * Proof-Carrying Metamorphic Emergence & Append-Only 256B BLN1 Lineage Log
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero __int128
 */
#include "oe_crypto.h"
#include "oe_gdg.h"

/* ── Internal Helpers ─────────────────────────────────────────────────────── */
static bool gdg_ctx_ok(const oe_gdg_ctx_t *g) {
    return (g != NULL) && (g->magic == OE_MAGIC_GDG1) &&
           (g->abi_ver == OE_GDG_ABI_VER);
}

static bool gdg_is_zero32(const uint8_t b[32]) {
    uint8_t acc = 0u;
    for (uint32_t i = 0u; i < 32u; i++) {
        acc |= b[i];
    }
    return acc == 0u;
}

static void gdg_hash_opt(const uint8_t *buf, uint32_t len, uint8_t out[32]) {
    if (buf != NULL && len > 0u) {
        oe_blake3_hash(buf, (size_t)len, out);
    } else {
        oe_memset(out, 0, 32u);
    }
}

static void gdg_trace(oe_gdg_ctx_t *g, uint16_t round,
                      uint8_t from_st, uint8_t to_st,
                      uint16_t bsv_code, uint8_t prov, uint8_t act,
                      uint32_t choice, uint32_t detail, uint32_t tick_lo,
                      uint64_t digest_lo) {
    oe_gdg_trace_rec_t *r = &g->trace[g->trace_head];
    r->seq = g->trace_seq++;
    r->round = round;
    r->from_state = from_st;
    r->to_state = to_st;
    r->bsv_code = bsv_code;
    r->provenance = prov;
    r->action = act;
    r->choice_idx = choice;
    r->detail = detail;
    r->tick_lo = tick_lo;
    r->digest_lo = digest_lo;
    g->trace_head = (uint8_t)((g->trace_head + 1u) % OE_GDG_MAX_TRACE);
    if (g->trace_count < OE_GDG_MAX_TRACE) {
        g->trace_count++;
    }
}

static void gdg_emit_ev_summary(uint8_t *slab, uint8_t domain, uint16_t kind,
                                uint8_t flags, uint32_t tick_lo,
                                uint64_t a, uint64_t b, uint32_t c,
                                const uint8_t dig[32]) {
    if (slab == NULL) {
        return;
    }
    oe_ev64_t ev;
    oe_memset(&ev, 0, sizeof(ev));
    ev.magic = OE_MAGIC_OEEV;
    ev.domain = domain;
    ev.flags = flags;
    ev.kind = kind;
    ev.tick_lo = tick_lo;
    oe_store_le64(ev.payload, a);
    oe_store_le64(ev.payload + 8u, b);
    oe_store_le32(ev.payload + 16u, c);
    if (dig != NULL) {
        oe_memcpy(ev.payload + 20u, dig, 28u);
    }
    (void)oe_ev64_push(slab, &ev);
}

static void gdg_build_ctx_digest(const uint8_t *old_root32,
                                 const bsw1_core_t *wit,
                                 uint64_t epoch, uint32_t round,
                                 uint32_t escrow_rem, uint16_t ctx_flags,
                                 uint16_t depth_rem,
                                 oe_ctx_digest_t *out) {
    uint8_t buf[92];
    if (old_root32 != NULL) {
        oe_memcpy(buf, old_root32, 32u);
    } else {
        oe_memset(buf, 0, 32u);
    }
    oe_memcpy(buf + 32u, wit, 48u);
    oe_store_le64(buf + 80u, epoch);
    oe_store_le32(buf + 88u, round);
    oe_blake3_hash(buf, sizeof(buf), out->ctx_hash);
    out->epoch = epoch;
    out->escrow_rem = escrow_rem;
    out->flags = ctx_flags;
    out->depth_rem = depth_rem;
}

static void bln1_seal(oe_bln1_rec_t *r) {
    r->crc32c = 0u;
    oe_memset(r->rec_digest, 0, 32u);
    oe_blake3_hash((const uint8_t *)r, 224u, r->rec_digest);
    r->crc32c = oe_crc32c(0u, (const uint8_t *)r, 256u);
}

static void bln1_append_opt(oe_bln1_log_t *log, uint64_t epoch,
                            uint32_t gas_before, uint32_t gas_after,
                            uint8_t prov, uint8_t action,
                            uint16_t bsv_code, uint16_t flags,
                            uint32_t tick_lo,
                            const uint8_t old_root[32],
                            const uint8_t new_root[32],
                            const uint8_t cert_dig[32],
                            const uint8_t wit_dig[32]) {
    if (log == NULL) {
        return;
    }
    (void)oe_bln1_append(log, epoch, gas_before, gas_after, prov, action,
                         bsv_code, flags, tick_lo, old_root, new_root,
                         cert_dig, wit_dig, NULL);
}

/* ── Lifecycle & Two-Stroke /synth/oracle Dispatch ────────────────────────── */
int32_t oe_gdg_init(oe_gdg_ctx_t *gdg, const uint8_t init_root[32],
                    uint64_t init_epoch) {
    if (gdg == NULL) {
        return OE_GDG_E_ARG;
    }
    oe_memset(gdg, 0, sizeof(*gdg));
    gdg->magic = OE_MAGIC_GDG1;
    gdg->abi_ver = OE_GDG_ABI_VER;
    gdg->state = OE_GDG_ST_BOOT_SEED;
    gdg->veil_mode = OE_VEIL_OPEN;
    gdg->last_provenance = OE_PROV_LOCAL_OFFLINE;
    gdg->cur_epoch = init_epoch;
    if (init_root != NULL) {
        oe_memcpy(gdg->cur_root, init_root, 32u);
    }
    return OE_GDG_OK;
}

int32_t oe_gdg_bind_oracle(oe_gdg_ctx_t *gdg, const oe_oracle_vtable_t *vt) {
    if (!gdg_ctx_ok(gdg) || vt == NULL ||
        vt->decide == NULL || vt->emit_ir == NULL ||
        vt->provenance > OE_PROV_LIVE_GEMINI) {
        return OE_GDG_E_ARG;
    }
    gdg->oracle = *vt;
    gdg->last_provenance = (uint8_t)vt->provenance;
    return OE_GDG_OK;
}

int32_t oe_gdg_oracle_decide(oe_gdg_ctx_t *gdg, const oe_ctx_digest_t *digest,
                             uint8_t kind, const char *options_tlv,
                             uint32_t opt_len, oe_decision_out_t *out) {
    if (!gdg_ctx_ok(gdg) || digest == NULL || out == NULL) {
        return OE_GDG_E_ARG;
    }
    if (gdg->oracle.decide == NULL) {
        return OE_GDG_E_NO_ORACLE;
    }
    if ((digest->flags & OE_ORACLE_CTX_REPLAY_OFF) != 0u &&
        gdg->oracle.provenance == OE_PROV_LIVE_GEMINI) {
        return OE_GDG_E_REPLAY;
    }
    int32_t rc = gdg->oracle.decide(gdg->oracle.user, digest, kind,
                                    options_tlv, opt_len, out);
    if (rc != OE_ORACLE_OK) {
        return OE_GDG_E_ORACLE;
    }
    gdg->decide_calls++;
    gdg->last_decision = *out;
    gdg->last_provenance = (uint8_t)gdg->oracle.provenance;
    return OE_GDG_OK;
}

int32_t oe_gdg_oracle_emit_ir(oe_gdg_ctx_t *gdg, const oe_ctx_digest_t *digest,
                              uint8_t mode, const bsw1_core_t *witness_opt,
                              uint8_t *out_bkir, uint32_t *out_len) {
    if (!gdg_ctx_ok(gdg) || digest == NULL ||
        out_bkir == NULL || out_len == NULL || *out_len == 0u) {
        return OE_GDG_E_ARG;
    }
    if (gdg->oracle.emit_ir == NULL) {
        return OE_GDG_E_NO_ORACLE;
    }
    if ((digest->flags & OE_ORACLE_CTX_REPLAY_OFF) != 0u &&
        gdg->oracle.provenance == OE_PROV_LIVE_GEMINI) {
        return OE_GDG_E_REPLAY;
    }
    if (digest->escrow_rem == 0u) {
        return OE_GDG_E_ESCROW;
    }
    uint32_t cap = *out_len;
    int32_t rc = gdg->oracle.emit_ir(gdg->oracle.user, digest, mode,
                                     witness_opt, out_bkir, out_len);
    if (rc == OE_ORACLE_E_ESCROW) {
        return OE_GDG_E_ESCROW;
    }
    if (rc == OE_ORACLE_E_REPLAY) {
        return OE_GDG_E_REPLAY;
    }
    if (rc != OE_ORACLE_OK || *out_len == 0u || *out_len > cap) {
        return OE_GDG_E_ORACLE;
    }
    gdg->emit_calls++;
    gdg->last_provenance = (uint8_t)gdg->oracle.provenance;
    return OE_GDG_OK;
}

/* ── GDG-1 Bounded CEGAR Self-Repair Loop ─────────────────────────────────── */
static int32_t gdg_quarantine_ret(oe_gdg_ctx_t *gdg,
                                  const oe_gdg_cegar_req_t *req,
                                  oe_gdg_cegar_out_t *out,
                                  uint8_t from_st, uint32_t round,
                                  uint16_t bsv_code, const uint8_t cert_dig[32],
                                  const uint8_t wit_dig[32], int32_t rc) {
    gdg->state = OE_GDG_ST_QUARANTINE;
    gdg->quarantine_count++;
    out->final_state = OE_GDG_ST_QUARANTINE;
    out->rounds_used = round;
    out->last_bsv_code = bsv_code;
    out->provenance = gdg->last_provenance;
    out->boot_count_on_fail = 0u;
    gdg_trace(gdg, (uint16_t)round, from_st, OE_GDG_ST_QUARANTINE,
              bsv_code, gdg->last_provenance, OE_BLN_ACT_QUARANTINE,
              out->last_decision.choice_idx, out->last_ir_len,
              req->tick_lo, oe_load_le64(wit_dig));
    bln1_append_opt(req->log, req->epoch, 0u, 0u, gdg->last_provenance,
                    OE_BLN_ACT_QUARANTINE, bsv_code, OE_BLN_F_QUARANTINED,
                    req->tick_lo, req->old_root32, req->old_root32,
                    cert_dig, wit_dig);
    gdg_emit_ev_summary(req->slab, OE_DOM_GDG, OE_GDG_EV_QUARANTINE,
                        (uint8_t)(OE_EV_F_ERR | OE_EV_F_DET | OE_EV_F_CRIT),
                        req->tick_lo, req->epoch, bsv_code, round, wit_dig);
    return rc;
}

int32_t oe_gdg_cegar_run(oe_gdg_ctx_t *gdg, const oe_gdg_cegar_req_t *req,
                         oe_gdg_cegar_out_t *out) {
    if (!gdg_ctx_ok(gdg) || req == NULL || out == NULL ||
        req->img_buf == NULL || req->cert_buf == NULL) {
        return OE_GDG_E_ARG;
    }
    oe_memset(out, 0, sizeof(*out));
    uint8_t ir_local[OE_GDG_MAX_IR_BYTES];
    uint8_t *ir_buf = (req->ir_scratch != NULL) ? req->ir_scratch : ir_local;

    uint32_t max_rounds = (req->max_rounds == 0u) ? OE_GDG_MAX_ROUNDS
                                                  : req->max_rounds;
    if (max_rounds > OE_GDG_MAX_ROUNDS) {
        max_rounds = OE_GDG_MAX_ROUNDS;
    }
    uint32_t img_len = req->img_len;
    uint32_t cert_len = req->cert_len;
    uint8_t cert_dig[32];
    uint8_t wit_dig[32];
    uint8_t new_root[32];
    oe_memset(wit_dig, 0, 32u);

    gdg->state = OE_GDG_ST_BOOT_SEED;
    gdg_trace(gdg, 0u, OE_GDG_ST_BOOT_SEED, OE_GDG_ST_VERIFY_BSV, 0u,
              gdg->last_provenance, OE_BLN_ACT_NONE, 0u, cert_len,
              req->tick_lo, 0u);
    gdg->state = OE_GDG_ST_VERIFY_BSV;

    for (uint32_t round = 0u; ; round++) {
        bsw1_core_t wits[BSC1_WIT_BATCH_MAX];
        uint32_t wit_cnt = 0u;
        oe_memset(wits, 0, sizeof(wits));

        int32_t bsv_rc = bsv_cert_check(req->img_buf, img_len,
                                        req->cert_buf, cert_len,
                                        req->old_root32, req->host_caps,
                                        wits, &wit_cnt);
        gdg_hash_opt(req->cert_buf, cert_len, cert_dig);

        if (bsv_rc == BSV_OK) {
            if (cert_len >= 64u) {
                oe_memcpy(new_root, req->cert_buf + 32u, 32u);
            } else {
                gdg_hash_opt(req->img_buf, img_len, new_root);
            }
            uint8_t act = (round == 0u) ? OE_BLN_ACT_BOOT_OK
                                        : OE_BLN_ACT_CEGAR_REPAIR;
            gdg->state = OE_GDG_ST_PROVE_OK;
            gdg->cur_epoch = req->epoch;
            oe_memcpy(gdg->cur_root, new_root, 32u);
            out->final_img_len = img_len;
            out->final_cert_len = cert_len;
            out->rounds_used = round;
            out->last_bsv_code = 0u;
            out->final_state = OE_GDG_ST_PROVE_OK;
            out->provenance = gdg->last_provenance;
            out->boot_count_on_fail = 0u;
            gdg_trace(gdg, (uint16_t)round, OE_GDG_ST_VERIFY_BSV,
                      OE_GDG_ST_PROVE_OK, 0u, gdg->last_provenance, act,
                      out->last_decision.choice_idx, out->last_ir_len,
                      req->tick_lo, oe_load_le64(new_root));
            bln1_append_opt(req->log, req->epoch, 0u, 0u,
                            gdg->last_provenance, act, 0u, 0u, req->tick_lo,
                            req->old_root32, new_root, cert_dig, wit_dig);
            gdg_emit_ev_summary(req->slab, OE_DOM_GDG, OE_GDG_EV_PROVE_OK,
                                (uint8_t)OE_EV_F_DET, req->tick_lo,
                                req->epoch, round, out->last_ir_len, new_root);
            return OE_GDG_OK;
        }

        bsw1_core_t w;
        if (wit_cnt > 0u) {
            w = wits[0];
        } else {
            oe_memset(&w, 0, sizeof(w));
            w.magic = OE_MAGIC_BSW1;
            w.code = (uint16_t)bsv_rc;
            w.domain = OE_DOM_VERIFY;
            w.rule_id = (uint32_t)bsv_rc;
        }
        gdg->last_wit = w;
        out->last_wit = w;
        out->last_bsv_code = w.code;
        out->final_img_len = img_len;
        out->final_cert_len = cert_len;

        uint32_t dsl_len = bsw1_format_dsl(&w, gdg->last_wit_dsl,
                                           OE_GDG_WIT_BUF_CAP);
        if (req->slab != NULL) {
            (void)oe_ev64_push_bsw1(req->slab, OE_DOM_GDG, OE_GDG_EV_WITNESS,
                                    (uint8_t)(OE_EV_F_ERR | OE_EV_F_DET),
                                    req->tick_lo, &w);
        }
        oe_blake3_hash((const uint8_t *)&w, sizeof(w), wit_dig);

        if (req->replay_mode != 0u) {
            return gdg_quarantine_ret(gdg, req, out, OE_GDG_ST_VERIFY_BSV,
                                      round, w.code, cert_dig, wit_dig,
                                      OE_GDG_E_REPLAY);
        }
        if (round >= max_rounds) {
            return gdg_quarantine_ret(gdg, req, out, OE_GDG_ST_VERIFY_BSV,
                                      round, w.code, cert_dig, wit_dig,
                                      OE_GDG_E_MAX_ROUNDS);
        }

        oe_ctx_digest_t ctx_dig;
        gdg_build_ctx_digest(req->old_root32, &w, req->epoch, round,
                             req->escrow_rem, req->ctx_flags, req->depth_rem,
                             &ctx_dig);

        /* Stroke 1: zero-output-token decision triage */
        gdg->state = OE_GDG_ST_DECIDE_REPAIR;
        oe_decision_out_t dec;
        oe_memset(&dec, 0, sizeof(dec));
        int32_t rc = oe_gdg_oracle_decide(gdg, &ctx_dig, OE_DEC_CHOICE,
                                          gdg->last_wit_dsl, dsl_len, &dec);
        if (rc != OE_GDG_OK) {
            return gdg_quarantine_ret(gdg, req, out, OE_GDG_ST_DECIDE_REPAIR,
                                      round, w.code, cert_dig, wit_dig, rc);
        }
        out->decide_calls++;
        out->last_decision = dec;
        gdg_trace(gdg, (uint16_t)round, OE_GDG_ST_VERIFY_BSV,
                  OE_GDG_ST_DECIDE_REPAIR, w.code, gdg->last_provenance,
                  OE_BLN_ACT_NONE, dec.choice_idx, dsl_len, req->tick_lo,
                  w.digest_lo);

        /* Stroke 2: emit BK-IR/D repair delta */
        gdg->state = OE_GDG_ST_EMIT_IR;
        if (req->compile_fn == NULL) {
            return gdg_quarantine_ret(gdg, req, out, OE_GDG_ST_EMIT_IR,
                                      round, w.code, cert_dig, wit_dig,
                                      OE_GDG_E_NO_COMPILER);
        }
        uint32_t ir_len = OE_GDG_MAX_IR_BYTES;
        rc = oe_gdg_oracle_emit_ir(gdg, &ctx_dig, OE_EMIT_PATCH_D, &w,
                                   ir_buf, &ir_len);
        if (rc != OE_GDG_OK) {
            return gdg_quarantine_ret(gdg, req, out, OE_GDG_ST_EMIT_IR,
                                      round, w.code, cert_dig, wit_dig, rc);
        }
        out->emit_calls++;
        out->last_ir_len = ir_len;
        gdg_trace(gdg, (uint16_t)round, OE_GDG_ST_DECIDE_REPAIR,
                  OE_GDG_ST_EMIT_IR, w.code, gdg->last_provenance,
                  OE_BLN_ACT_CEGAR_REPAIR, dec.choice_idx, ir_len,
                  req->tick_lo, w.digest_lo);

        uint32_t next_img = img_len;
        uint32_t next_cert = cert_len;
        rc = req->compile_fn(req->compile_user, ir_buf, ir_len,
                             req->img_buf, req->img_cap, &next_img,
                             req->cert_buf, req->cert_cap, &next_cert);
        if (rc != 0 || next_img > req->img_cap || next_cert > req->cert_cap) {
            return gdg_quarantine_ret(gdg, req, out, OE_GDG_ST_EMIT_IR,
                                      round, w.code, cert_dig, wit_dig,
                                      OE_GDG_E_COMPILE);
        }
        img_len = next_img;
        cert_len = next_cert;
        gdg->state = OE_GDG_ST_VERIFY_BSV;
    }
}

/* ── Proof-Carrying Metamorphic Emergence, Veils & Exact Rollback ─────────── */
int32_t oe_gdg_emerge_swap(oe_gdg_ctx_t *gdg, const oe_gdg_emerge_req_t *req,
                           oe_gdg_emerge_out_t *out) {
    if (!gdg_ctx_ok(gdg) || req == NULL || out == NULL ||
        req->pool == NULL || req->caps == NULL ||
        req->fused_slots == NULL || req->fused_bin == NULL ||
        req->refine_prog == NULL || req->old_root == NULL ||
        req->new_root == NULL) {
        return OE_GDG_E_ARG;
    }
    if (gdg->rollback.active != 0u) {
        return OE_GDG_E_STATE;
    }
    if (req->fused_slot_idx >= req->fused_count ||
        req->fused_count > OE_CLU_FUSED_SLOTS ||
        req->proof_ref_id == 0u || req->new_epoch == 0u) {
        return OE_GDG_E_ARG;
    }
    if ((req->caller_rights & BSC1_R_HOT_SWAP) == 0u) {
        return OE_GDG_E_CAP_DENIED;
    }
    if (req->enable_flow_bypass != 0u && req->taint != 0u) {
        return OE_GDG_E_TAINT;
    }

    /* 1. Verify TBVM-1 DOM_REFINE (loop-free, hot-swap bit required) */
    bsw1_core_t wit;
    oe_memset(&wit, 0, sizeof(wit));
    int32_t rc = tbvm1_verify_ex(req->refine_prog, req->refine_cnt,
                                 TBVM1_DOM_REFINE, req->refine_gas_limit,
                                 req->refine_clu_mask, req->refine_prog_flags,
                                 0u, NULL, 0u, &wit);
    if (rc != 0) {
        gdg->last_wit = wit;
        gdg_trace(gdg, 0u, gdg->state, OE_GDG_ST_QUARANTINE, wit.code,
                  gdg->last_provenance, OE_BLN_ACT_NONE, req->fused_slot_idx,
                  req->refine_cnt, req->tick_lo, wit.digest_lo);
        return OE_GDG_E_REFINE;
    }

    /* 2. 50/50 floor /synth escrow fork (D_max <= 3 enforced by oe_cap) */
    uint64_t esc_req = (req->escrow_req == 0u) ? OE_CAP_ESCROW_SPLIT_HALF
                                               : req->escrow_req;
    uint64_t child_cap_id = 0u;
    rc = oe_cap_escrow_fork(req->caps, req->parent_cap_id, esc_req,
                            req->now_ns, &child_cap_id);
    if (rc != OE_CAP_OK) {
        return OE_GDG_E_ESCROW;
    }

    /* 3. P-Radix CoW fork under PROBATION_EGRESS_VEIL (+ optional bypass) */
    uint32_t uflags = OE_UNI_F_PROBATION_VEIL |
                      ((req->enable_flow_bypass != 0u) ? OE_UNI_F_FLOW_BYPASS
                                                       : 0u);
    uint32_t child_uid = 0u;
    rc = oe_universe_fork(req->pool, req->parent_uid, uflags, 0u, &child_uid);
    if (rc != OE_SLAB_OK) {
        (void)oe_cap_revoke(req->caps, child_cap_id);
        return OE_GDG_E_FORK;
    }

    /* 4. Save exact pre-swap identity before QSP double-bank flip */
    const oe_clu_fused_slot_t *fs = &req->fused_slots[req->fused_slot_idx];
    uint8_t old_bank = (uint8_t)(fs->active & 1u);
    const oe_clu_slot_view_t *cur_view = &fs->bank[old_bank];
    uint8_t had_prev_live = (cur_view->state == OE_CLU_US_ACTIVE &&
                             cur_view->proof_ref_id != 0u) ? 1u : 0u;

    /* 5. Atomic double-banked QSP epoch flip (0 dropped in-flight frames) */
    rc = oe_clu_install_fused(req->fused_slots, req->fused_count,
                              req->fused_slot_idx, req->fused_bin,
                              req->fused_len, req->proof_ref_id,
                              req->new_epoch, req->new_rights_bound,
                              req->grant_rights, req->caller_rights);
    if (rc != OE_CLU_OK) {
        (void)oe_universe_free(req->pool, child_uid);
        (void)oe_cap_revoke(req->caps, child_cap_id);
        return OE_GDG_E_CLU_INSTALL;
    }

    oe_gdg_rollback_t *rb = &gdg->rollback;
    oe_memset(rb, 0, sizeof(*rb));
    rb->old_epoch = req->prev_epoch;
    rb->new_epoch = req->new_epoch;
    rb->child_cap_id = child_cap_id;
    rb->parent_uid = req->parent_uid;
    rb->child_uid = child_uid;
    rb->fused_slot_idx = req->fused_slot_idx;
    rb->gas_before = req->gas_before;
    rb->gas_after = req->gas_after;
    rb->inflight_frames = req->inflight_frames;
    rb->active = 1u;
    rb->old_active_bank = old_bank;
    rb->had_prev_live = had_prev_live;
    rb->old_fused_state = cur_view->state;
    rb->old_veil_mode = gdg->veil_mode;
    rb->old_flow_bypass = gdg->flow_bypass;
    oe_memcpy(rb->old_root, req->old_root, 32u);
    oe_memcpy(rb->new_root, req->new_root, 32u);
    if (req->old_pcr != NULL) {
        oe_memcpy(rb->old_pcr, req->old_pcr, 224u);
    }

    /* 6. Engage PROBATION_EGRESS_VEIL until probation ticks pass cleanly */
    uint32_t pticks = (req->probation_ticks == 0u)
                          ? OE_GDG_DEFAULT_PROBATION_TICKS
                          : req->probation_ticks;
    gdg->veil_mode = OE_VEIL_PROBATION;
    gdg->flow_bypass = (req->enable_flow_bypass != 0u) ? 1u : 0u;
    gdg->probation_rem = pticks;
    gdg->cur_epoch = req->new_epoch;
    oe_memcpy(gdg->cur_root, req->new_root, 32u);
    gdg->dropped_frames = 0u;
    gdg->state = OE_GDG_ST_PROVE_OK;

    /* 7. Append chained 256B BLN1 /proof/lineage record */
    uint8_t cert_dig[32];
    uint8_t zero32[32];
    gdg_hash_opt(req->cert_bytes, req->cert_len, cert_dig);
    oe_memset(zero32, 0, 32u);
    uint16_t bflags = (uint16_t)(OE_BLN_F_PROBATION | OE_BLN_F_ZERO_DROP |
                                 ((gdg->flow_bypass != 0u)
                                      ? OE_BLN_F_FLOW_BYPASS : 0u));
    bln1_append_opt(req->log, req->new_epoch, req->gas_before, req->gas_after,
                    gdg->last_provenance, OE_BLN_ACT_QSP_SWAP, 0u, bflags,
                    req->tick_lo, req->old_root, req->new_root,
                    cert_dig, zero32);
    gdg_trace(gdg, 0u, OE_GDG_ST_VERIFY_BSV, OE_GDG_ST_PROVE_OK, 0u,
              gdg->last_provenance, OE_BLN_ACT_QSP_SWAP, req->fused_slot_idx,
              req->inflight_frames, req->tick_lo, oe_load_le64(req->new_root));

    oe_memset(out, 0, sizeof(*out));
    out->child_cap_id = child_cap_id;
    out->child_uid = child_uid;
    out->dropped_frames = 0u;
    out->probation_ticks = pticks;
    out->veil_mode = gdg->veil_mode;
    out->flow_bypass = gdg->flow_bypass;
    return OE_GDG_OK;
}

int32_t oe_gdg_set_flow_bypass(oe_gdg_ctx_t *gdg, oe_bln1_log_t *log,
                               bool enable, uint8_t taint, uint32_t tick_lo) {
    if (!gdg_ctx_ok(gdg)) {
        return OE_GDG_E_ARG;
    }
    if (enable && taint != 0u) {
        return OE_GDG_E_TAINT;
    }
    gdg->flow_bypass = enable ? 1u : 0u;
    uint8_t act = enable ? OE_BLN_ACT_BYPASS_ON : OE_BLN_ACT_BYPASS_OFF;
    uint16_t bflags = enable ? OE_BLN_F_FLOW_BYPASS : 0u;
    uint8_t z[32];
    oe_memset(z, 0, 32u);
    bln1_append_opt(log, gdg->cur_epoch, 0u, 0u, gdg->last_provenance,
                    act, 0u, bflags, tick_lo, gdg->cur_root, gdg->cur_root,
                    z, z);
    gdg_trace(gdg, 0u, gdg->state, gdg->state, 0u, gdg->last_provenance,
              act, (uint32_t)gdg->flow_bypass, taint, tick_lo,
              oe_load_le64(gdg->cur_root));
    return OE_GDG_OK;
}

bool oe_gdg_egress_allowed(const oe_gdg_ctx_t *gdg, uint8_t phy_id,
                           bool is_local_verified_flow, uint8_t taint) {
    if (!gdg_ctx_ok(gdg)) {
        return false;
    }
    if (gdg->veil_mode == OE_VEIL_OPEN) {
        return true;
    }
    if (phy_id >= OE_PHY_WEBRTC) {
        return false;
    }
    if (gdg->flow_bypass != 0u && is_local_verified_flow && taint == 0u) {
        return phy_id <= OE_PHY_SHMEM;
    }
    if (gdg->veil_mode == OE_VEIL_REPLAY_KILL) {
        return (phy_id <= OE_PHY_COOP_RING) && (taint == 0u);
    }
    return phy_id <= OE_PHY_COOP_RING;
}

int32_t oe_gdg_rollback_exact(oe_gdg_ctx_t *gdg, oe_bln1_log_t *log,
                              oe_universe_pool_t *pool, oe_cap_table_t *caps,
                              oe_clu_fused_slot_t *fused_slots,
                              uint32_t fused_count,
                              bool quarantine, uint32_t tick_lo,
                              uint8_t out_root[32], uint64_t *out_epoch,
                              uint8_t out_pcr[224]) {
    if (!gdg_ctx_ok(gdg)) {
        return OE_GDG_E_ARG;
    }
    oe_gdg_rollback_t *rb = &gdg->rollback;
    if (rb->active == 0u) {
        return OE_GDG_E_ROLLBACK;
    }

    if (fused_slots != NULL && rb->fused_slot_idx < fused_count) {
        if (rb->had_prev_live != 0u) {
            (void)oe_clu_rollback_fused(fused_slots, fused_count,
                                        rb->fused_slot_idx);
        } else {
            oe_clu_fused_slot_t *fs = &fused_slots[rb->fused_slot_idx];
            uint8_t cur = (uint8_t)(fs->active & 1u);
            fs->bank[cur].state = OE_CLU_US_ROLLBACK;
            fs->bank[cur].proof_ref_id = 0u;
            fs->active = rb->old_active_bank;
        }
    }
    if (pool != NULL && rb->child_uid < OE_PRADIX_MAX_UNIVERSES &&
        pool->uni[rb->child_uid].active != 0u) {
        if (quarantine) {
            pool->uni[rb->child_uid].flags |= OE_UNI_F_QUARANTINED;
        } else {
            (void)oe_universe_free(pool, rb->child_uid);
        }
    }
    if (caps != NULL && rb->child_cap_id != 0u) {
        (void)oe_cap_revoke(caps, rb->child_cap_id);
    }

    gdg->cur_epoch = rb->old_epoch;
    oe_memcpy(gdg->cur_root, rb->old_root, 32u);
    gdg->veil_mode = rb->old_veil_mode;
    gdg->flow_bypass = rb->old_flow_bypass;
    gdg->probation_rem = 0u;
    if (quarantine) {
        gdg->quarantine_count++;
        gdg->state = OE_GDG_ST_QUARANTINE;
    } else {
        gdg->state = OE_GDG_ST_PROVE_OK;
    }

    if (out_root != NULL) {
        oe_memcpy(out_root, rb->old_root, 32u);
    }
    if (out_epoch != NULL) {
        *out_epoch = rb->old_epoch;
    }
    if (out_pcr != NULL) {
        oe_memcpy(out_pcr, rb->old_pcr, 224u);
    }

    uint8_t z[32];
    oe_memset(z, 0, 32u);
    uint16_t bflags = (uint16_t)(OE_BLN_F_ROLLBACK |
                                 (quarantine ? OE_BLN_F_QUARANTINED : 0u));
    bln1_append_opt(log, rb->old_epoch, rb->gas_after, rb->gas_before,
                    gdg->last_provenance, OE_BLN_ACT_ROLLBACK, 0u, bflags,
                    tick_lo, rb->new_root, rb->old_root, z, z);
    gdg_trace(gdg, 0u, OE_GDG_ST_PROVE_OK, gdg->state, 0u,
              gdg->last_provenance, OE_BLN_ACT_ROLLBACK, rb->fused_slot_idx,
              rb->child_uid, tick_lo, oe_load_le64(rb->old_root));
    rb->active = 0u;
    return OE_GDG_OK;
}

int32_t oe_gdg_probation_tick(oe_gdg_ctx_t *gdg, oe_bln1_log_t *log,
                              bool invariant_ok, uint32_t tick_lo,
                              oe_universe_pool_t *pool, oe_cap_table_t *caps,
                              oe_clu_fused_slot_t *fused_slots,
                              uint32_t fused_count,
                              uint8_t out_root[32], uint64_t *out_epoch,
                              uint8_t out_pcr[224]) {
    if (!gdg_ctx_ok(gdg) || gdg->veil_mode != OE_VEIL_PROBATION ||
        gdg->rollback.active == 0u) {
        return OE_GDG_E_STATE;
    }
    if (!invariant_ok) {
        (void)oe_gdg_rollback_exact(gdg, log, pool, caps, fused_slots,
                                    fused_count, true, tick_lo,
                                    out_root, out_epoch, out_pcr);
        return OE_GDG_E_PROBATION;
    }
    if (gdg->probation_rem > 0u) {
        gdg->probation_rem--;
    }
    if (gdg->probation_rem == 0u) {
        uint8_t z[32];
        oe_memset(z, 0, 32u);
        if (pool != NULL && gdg->rollback.child_uid < OE_PRADIX_MAX_UNIVERSES &&
            pool->uni[gdg->rollback.child_uid].active != 0u) {
            pool->uni[gdg->rollback.child_uid].flags &=
                (uint8_t)(~OE_UNI_F_PROBATION_VEIL);
        }
        gdg->veil_mode = OE_VEIL_OPEN;
        gdg->state = OE_GDG_ST_PROVE_OK;
        bln1_append_opt(log, gdg->cur_epoch, gdg->rollback.gas_before,
                        gdg->rollback.gas_after, gdg->last_provenance,
                        OE_BLN_ACT_PROMOTE, 0u, OE_BLN_F_ZERO_DROP, tick_lo,
                        gdg->rollback.old_root, gdg->cur_root, z, z);
        gdg_trace(gdg, 0u, OE_GDG_ST_PROVE_OK, OE_GDG_ST_PROVE_OK, 0u,
                  gdg->last_provenance, OE_BLN_ACT_PROMOTE,
                  gdg->rollback.fused_slot_idx, 0u, tick_lo,
                  oe_load_le64(gdg->cur_root));
        gdg->rollback.active = 0u;
    }
    if (out_root != NULL) {
        oe_memcpy(out_root, gdg->cur_root, 32u);
    }
    if (out_epoch != NULL) {
        *out_epoch = gdg->cur_epoch;
    }
    return OE_GDG_OK;
}

/* ── Append-Only 256B BLN1 /proof/lineage Log ─────────────────────────────── */
int32_t oe_bln1_log_init(oe_bln1_log_t *log) {
    if (log == NULL) {
        return OE_GDG_E_ARG;
    }
    oe_memset(log, 0, sizeof(*log));
    log->magic = OE_MAGIC_BLN1;
    log->version = OE_BLN1_VERSION;
    return OE_GDG_OK;
}

int32_t oe_bln1_append(oe_bln1_log_t *log, uint64_t epoch,
                       uint32_t gas_before, uint32_t gas_after,
                       uint8_t provenance, uint8_t action,
                       uint16_t bsv_code, uint16_t flags, uint32_t tick_lo,
                       const uint8_t old_root[32], const uint8_t new_root[32],
                       const uint8_t cert_digest[32],
                       const uint8_t witness_digest[32],
                       oe_bln1_rec_t *out_rec) {
    if (log == NULL || log->magic != OE_MAGIC_BLN1 ||
        log->version != OE_BLN1_VERSION ||
        log->head_idx >= OE_GDG_BLN_RING_CAP) {
        return OE_GDG_E_MAGIC;
    }
    oe_bln1_rec_t rec;
    oe_memset(&rec, 0, sizeof(rec));
    rec.magic = OE_MAGIC_BLN1;
    rec.version = OE_BLN1_VERSION;
    rec.flags = flags;
    rec.seq = log->head_seq;
    rec.epoch = epoch;
    rec.gas_before = gas_before;
    rec.gas_after = gas_after;
    rec.provenance = provenance;
    rec.action = action;
    rec.bsv_code = bsv_code;
    rec.tick_lo = tick_lo;
    oe_memcpy(rec.parent_digest, log->tip_digest, 32u);
    if (old_root != NULL) {
        oe_memcpy(rec.old_root, old_root, 32u);
    }
    if (new_root != NULL) {
        oe_memcpy(rec.new_root, new_root, 32u);
    }
    if (cert_digest != NULL) {
        oe_memcpy(rec.cert_digest, cert_digest, 32u);
    }
    if (witness_digest != NULL) {
        oe_memcpy(rec.witness_digest, witness_digest, 32u);
    }
    bln1_seal(&rec);

    log->recs[log->head_idx] = rec;
    log->head_idx = (log->head_idx + 1u) % OE_GDG_BLN_RING_CAP;
    log->head_seq++;
    oe_memcpy(log->tip_digest, rec.rec_digest, 32u);
    if (log->count < OE_GDG_BLN_RING_CAP) {
        log->count++;
    } else {
        log->oldest_seq++;
    }
    if (out_rec != NULL) {
        *out_rec = rec;
    }
    return OE_GDG_OK;
}

int32_t oe_bln1_verify_rec(const oe_bln1_rec_t *rec, uint64_t expected_seq,
                           const uint8_t prev_digest_opt[32]) {
    if (rec == NULL) {
        return OE_GDG_E_ARG;
    }
    if (rec->magic != OE_MAGIC_BLN1 || rec->version != OE_BLN1_VERSION ||
        rec->seq != expected_seq) {
        return OE_GDG_E_BLN_TAMPER;
    }
    if (prev_digest_opt != NULL) {
        if (oe_memcmp(rec->parent_digest, prev_digest_opt, 32u) != 0) {
            return OE_GDG_E_BLN_TAMPER;
        }
    } else if (expected_seq == 0u && !gdg_is_zero32(rec->parent_digest)) {
        return OE_GDG_E_BLN_TAMPER;
    }
    oe_bln1_rec_t tmp = *rec;
    uint32_t saved_crc = tmp.crc32c;
    tmp.crc32c = 0u;
    if (oe_crc32c(0u, (const uint8_t *)&tmp, 256u) != saved_crc) {
        return OE_GDG_E_BLN_TAMPER;
    }
    uint8_t dig[32];
    oe_blake3_hash((const uint8_t *)&tmp, 224u, dig);
    if (oe_memcmp(dig, rec->rec_digest, 32u) != 0) {
        return OE_GDG_E_BLN_TAMPER;
    }
    return OE_GDG_OK;
}

int32_t oe_bln1_log_verify(const oe_bln1_log_t *log) {
    if (log == NULL || log->magic != OE_MAGIC_BLN1 ||
        log->version != OE_BLN1_VERSION ||
        log->count > OE_GDG_BLN_RING_CAP ||
        log->head_idx >= OE_GDG_BLN_RING_CAP) {
        return OE_GDG_E_MAGIC;
    }
    if (log->count == 0u) {
        return gdg_is_zero32(log->tip_digest) ? OE_GDG_OK : OE_GDG_E_BLN_TAMPER;
    }
    uint32_t start = (log->head_idx + OE_GDG_BLN_RING_CAP - log->count) %
                     OE_GDG_BLN_RING_CAP;
    const uint8_t *prev = NULL;
    uint64_t seq = log->oldest_seq;
    for (uint32_t i = 0u; i < log->count; i++) {
        uint32_t idx = (start + i) % OE_GDG_BLN_RING_CAP;
        const oe_bln1_rec_t *r = &log->recs[idx];
        int32_t rc = oe_bln1_verify_rec(r, seq, prev);
        if (rc != OE_GDG_OK) {
            return rc;
        }
        prev = r->rec_digest;
        seq++;
    }
    if (seq != log->head_seq || oe_memcmp(prev, log->tip_digest, 32u) != 0) {
        return OE_GDG_E_BLN_TAMPER;
    }
    return OE_GDG_OK;
}

int32_t oe_bln1_export(const oe_bln1_log_t *log, uint8_t *out_buf,
                       uint32_t out_cap, uint32_t *out_bytes) {
    if (log == NULL || log->magic != OE_MAGIC_BLN1 || out_bytes == NULL ||
        log->count > OE_GDG_BLN_RING_CAP ||
        log->head_idx >= OE_GDG_BLN_RING_CAP) {
        return OE_GDG_E_ARG;
    }
    uint32_t need = (uint32_t)log->count * (uint32_t)sizeof(oe_bln1_rec_t);
    *out_bytes = need;
    if (need == 0u) {
        return OE_GDG_OK;
    }
    if (out_buf == NULL || out_cap < need) {
        return OE_GDG_E_OUT_SMALL;
    }
    uint32_t start = (log->head_idx + OE_GDG_BLN_RING_CAP - log->count) %
                     OE_GDG_BLN_RING_CAP;
    for (uint32_t i = 0u; i < log->count; i++) {
        uint32_t idx = (start + i) % OE_GDG_BLN_RING_CAP;
        oe_memcpy(out_buf + (i * 256u), &log->recs[idx], 256u);
    }
    return OE_GDG_OK;
}

int32_t oe_bln1_verify_chain(const uint8_t *buf, uint32_t len,
                             uint32_t *out_count) {
    if (buf == NULL || len == 0u || (len % 256u) != 0u) {
        return OE_GDG_E_BLN_EMPTY;
    }
    uint32_t n = len / 256u;
    uint8_t prev_dig[32];
    const uint8_t *prev = NULL;
    uint64_t expected_seq = 0u;
    oe_bln1_rec_t rec;

    for (uint32_t i = 0u; i < n; i++) {
        oe_memcpy(&rec, buf + (i * 256u), 256u);
        if (i == 0u) {
            expected_seq = rec.seq;
        }
        int32_t rc = oe_bln1_verify_rec(&rec, expected_seq, prev);
        if (rc != OE_GDG_OK) {
            return rc;
        }
        oe_memcpy(prev_dig, rec.rec_digest, 32u);
        prev = prev_dig;
        expected_seq++;
    }
    if (out_count != NULL) {
        *out_count = n;
    }
    return OE_GDG_OK;
}
