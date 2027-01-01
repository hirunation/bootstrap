/*
 * bootstrap v0.1 — Unified Total Virtual Machine (TBVM-1)
 * One 8-byte instruction decoder, verifier, and gas-metered executor shared
 * across DOM_BOOT (0), DOM_REFINE (1), and DOM_USER (2).
 * Zero libc · zero malloc · zero float · zero __int128 · zero raw pointers
 */
#include "oe_vm.h"

/* Packed per-op descriptor for 0x00..0x16 (0xFF = 0x7C):
 * b0..b2 = allowed doms (BOOT/REFINE/USER), b3=NO_DET, b4=NO_REPLAY,
 * b5..b6 = gas log2 (0->1, 1->2, 2->4, 3->8). */
static const uint8_t k_tv_op[23] = {
    0x07u, 0x07u, 0x07u, 0x07u, 0x07u, 0x27u, 0x07u, 0x07u,
    0x07u, 0x07u, 0x07u, 0x07u, 0x27u, 0x27u, 0x07u, 0x07u,
    0x44u, 0x21u, 0x22u, 0x27u, 0x20u, 0x2Fu, 0x07u
};

static inline uint8_t tv_d(uint8_t op) {
    return (op <= 0x16u) ? k_tv_op[op] : (op == 0xFFu) ? 0x7Cu : 0u;
}

static __attribute__((noinline)) int32_t tv_fail(bsw1_core_t *w, uint16_t c,
                                                 uint64_t a, uint64_t l, uint64_t n) {
    if (w) { *w = (bsw1_core_t){ OE_MAGIC_BSW1, c, 3u, 0u, 0u, c, a, l, n, 0u }; }
    return c;
}

static __attribute__((noinline)) bool tv_dom(uint8_t d, uint64_t m, uint16_t pf) {
    return d <= 2u && ((m >> (56u + d)) & 1u) && (d || !(pf & 8u)) && (d != 1u || (pf & 4u));
}

static __attribute__((noinline)) bool tv_ok(uint8_t d, uint8_t op, bool det, bool rep) {
    uint8_t m = tv_d(op);
    return ((m >> d) & 1u) && (!det || !(m & 8u)) && (!rep || !(m & 16u));
}

uint64_t tbvm1_op_gas(uint8_t op) {
    return (op <= 0x16u || op == 0xFFu) ? (1ULL << ((tv_d(op) >> 5) & 3u)) : 1u;
}

int32_t tbvm1_verify_ex(const tbvm1_insn_t *prog, uint32_t cnt, uint8_t dom,
                        uint32_t gas_lim, uint64_t mask, uint16_t pf, uint32_t cf,
                        const bsc1_loop_rank_t *lp, uint32_t lc, bsw1_core_t *wit) {
    if (!prog || !cnt || cnt > 512u || dom > 2u || (lc && !lp)) {
        return tv_fail(wit, 0x10u, cnt, 512u, 1u);
    }
    if (!tv_dom(dom, mask, pf)) {
        uint64_t b = 1ULL << (56u + dom);
        return tv_fail(wit, 0x43u, mask, b, b);
    }
    uint64_t wcg = 0u;
    for (uint32_t j = 0u; j < lc; j++) {
        uint32_t h = lp[j].header_pc, bk = lp[j].back_pc, st = lp[j].min_step;
        if (dom == 1u) { return tv_fail(wit, 0x42u, lc, 0u, 0u); }
        if (!st || lp[j].rank_reg >= 24u || h >= bk || bk >= cnt) {
            return tv_fail(wit, 0x42u, st, 1u, 1u);
        }
        for (uint32_t j2 = 0u; j2 < j; j2++) {
            if (!(bk < lp[j2].header_pc || lp[j2].back_pc < h)) {
                return tv_fail(wit, 0x42u, h, lp[j2].back_pc, 0u);
            }
        }
        uint64_t bg = 0u, tr = ((uint64_t)lp[j].init_max + st - 1u) / st;
        for (uint32_t k = h; k <= bk; k++) { bg += tbvm1_op_gas(prog[k].op); }
        if (tr > (UINT64_MAX >> 12) || wcg > UINT64_MAX - tr * bg) {
            return tv_fail(wit, 0x40u, UINT64_MAX, gas_lim, UINT64_MAX);
        }
        wcg += tr * bg;
    }
    for (uint32_t pc = 0u; pc < cnt; pc++) {
        uint8_t op = prog[pc].op, dst = prog[pc].dst;
        int32_t im = prog[pc].imm;
        if (op == 0x14u) { return tv_fail(wit, 0x44u, op, 0u, 0u); }
        if (op >= 3u && op <= 11u && dst >= 24u) { return tv_fail(wit, 0x44u, dst, 23u, 23u); }
        if (op == 0x13u && !(pf & 2u)) { return tv_fail(wit, 0x45u, pf, 2u, 2u); }
        if (!tv_ok(dom, op, (cf & 2u) != 0u, (cf & 4u) != 0u)) {
            return tv_fail(wit, 0x43u, op, 0u, 0u);
        }
        if (op == 14u || op == 15u) {
            if (im < 0 || (uint32_t)im >= cnt) {
                return tv_fail(wit, 0x41u, im >= 0 ? (uint32_t)im : 0u, cnt, cnt);
            }
            if ((uint32_t)im <= pc) {
                uint32_t ok = 0u;
                for (uint32_t j = 0u; dom != 1u && j < lc; j++) {
                    ok |= (lp[j].header_pc == (uint32_t)im && lp[j].back_pc == pc);
                }
                if (!ok) { return tv_fail(wit, 0x42u, pc, (uint32_t)im, dom != 1u); }
            }
        }
        wcg += tbvm1_op_gas(op);
    }
    return (wcg > gas_lim) ? tv_fail(wit, 0x40u, wcg, gas_lim, wcg) : 0;
}

int32_t tbvm1_verify(const tbvm1_insn_t *p, uint32_t n, uint8_t d,
                     uint32_t g, bsw1_core_t *w) {
    return tbvm1_verify_ex(p, n, d, g, 7ULL << 56, 6u, 0u, NULL, 0u, w);
}

int32_t tbvm1_exec(tbvm1_ctx_t *ctx, const tbvm1_insn_t *prog, uint32_t cnt) {
    if (!ctx || !prog || !cnt || cnt > 512u || ctx->domain_mode > 2u) { return -1; }
    uint8_t dm = ctx->domain_mode;
    if (!dm && (ctx->boot_latched_dead || (ctx->prog_flags & 8u))) {
        ctx->fault_code = 0x43u; return -2;
    }
    if (!tv_dom(dm, ctx->clu_mask, ctx->prog_flags)) { ctx->fault_code = 0x43u; return -4; }
    while (!ctx->halted) {
        if (ctx->pc >= cnt) { ctx->fault_code = 0x41u; return -6; }
        const tbvm1_insn_t *in = &prog[ctx->pc];
        uint8_t op = in->op;
        if (!tv_ok(dm, op, ctx->det_strict != 0u, ctx->replay_mode != 0u) ||
            (op == 0x13u && !(ctx->prog_flags & 2u))) {
            uint8_t bad = (op > 0x16u && op != 0xFFu);
            ctx->fault_code = (bad || op == 0x14u) ? 0x44u : op == 0x13u ? 0x45u : 0x43u;
            return bad ? -8 : -4;
        }
        uint32_t g = (uint32_t)tbvm1_op_gas(op);
        if (g > ctx->gas_rem) { ctx->fault_code = 0x40u; return -3; }
        ctx->gas_rem -= g; ctx->gas_spent += g; ctx->steps++;
        uint64_t r1 = in->src1 < 24u ? ctx->regs[in->src1] : 0u;
        uint64_t r2 = in->src2 < 24u ? ctx->regs[in->src2] : 0u;
        uint32_t npc = ctx->pc + 1u;
        if (op == 0x16u) {
            ctx->halted = 1u;
            if (!dm) {
                ctx->boot_latched_dead = 1u;
                ctx->prog_flags |= 8u;
                ctx->clu_mask &= ~OE_CLU_DOM_BOOT_BIT;
            }
            return 0;
        }
        if (op == 12u || op == 13u) {
            if (!ctx->mem || in->imm < 0 || (uint32_t)in->imm > ctx->mem_len ||
                8u > ctx->mem_len - (uint32_t)in->imm) {
                ctx->fault_code = 0x41u; return -5;
            }
            uint8_t *mp = ctx->mem + (uint32_t)in->imm;
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
            if (op == 12u) { uint64_t v; __builtin_memcpy(&v, mp, 8u); if (in->dst < 24u) { ctx->regs[in->dst] = v; } }
            else           { __builtin_memcpy(mp, &r1, 8u); }
#else
            if (op == 12u) { uint64_t v = 0u; for (uint32_t i = 0u; i < 8u; i++) { v |= (uint64_t)mp[i] << (i * 8u); } if (in->dst < 24u) { ctx->regs[in->dst] = v; } }
            else           { for (uint32_t i = 0u; i < 8u; i++) { mp[i] = (uint8_t)(r1 >> (i * 8u)); } }
#endif
        } else if (op >= 1u && op <= 11u) {
            static const uint8_t noop = 0u; (void)noop;
            uint64_t o = op == 1u ? r1 : op == 2u ? (in->imm >= 0 ? (uint32_t)in->imm : 0u) :
                         op == 3u ? r1 + r2 : op == 4u ? r1 - r2 : op == 5u ? r1 * r2 :
                         op == 6u ? r1 & r2 : op == 7u ? r1 | r2 : op == 8u ? r1 ^ r2 :
                         op == 9u ? r1 << (r2 & 63u) : op == 10u ? r1 >> (r2 & 63u) : (r1 < r2);
            if (in->dst < 24u) { ctx->regs[in->dst] = o; }
        } else if (op == 14u || op == 15u) {
            if ((op == 14u || !r1) && in->imm >= 0) { npc = (uint32_t)in->imm; }
        } else if (op) {
            uint32_t lb = 0u;
            if (ctx->hook) {
                if (ctx->hook(ctx, in, &lb) < 0) { ctx->fault_code = 0x70u; return -7; }
                if (op == 0x11u) { ctx->latch_mask |= lb; }
            } else if (op == 0xFFu) { ctx->fault_code = 0x43u; return -7; }
        }
        ctx->pc = npc;
    }
    return 0;
}
