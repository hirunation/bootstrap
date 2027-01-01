/*
 * bootstrap v0.1 — BCL-1 Command Language Parser & BAST-1 Canonical AST
 * Freestanding ISO C17 · zero malloc · zero libc · zero float · zero __int128
 * Zero recursion · zero external imports · pure 7-bit ASCII wire grammar
 */
#include "oe_bcl.h"

/* ── Packed .rodata Tables (Zero Relocations in wasm32 -Oz) ──────────────── */
static const char k_verbs[] =
    "synth\0boot\0emerge\0prove\0audit\0witness\0clu\0ns\0net\0key\0"
    "snap\0fork\0commit\0abort\0diff\0replay\0teleport\0export\0run\0sh\0\0";

static const char k_aliases[] =
    "share\0help\0status\0ls\0cat\0write\0mount\0"
    "verify\0decide\0mesh\0field\0demo\0\0";

static const uint8_t k_alias_verb[OE_BCL_ALIAS_COUNT] = {
    OE_BCL_V_EXPORT, OE_BCL_V_NS, OE_BCL_V_NS, OE_BCL_V_NS,
    OE_BCL_V_NS, OE_BCL_V_NS, OE_BCL_V_NS, OE_BCL_V_PROVE,
    OE_BCL_V_SYNTH, OE_BCL_V_NET, OE_BCL_V_RUN, OE_BCL_V_RUN
};

static const char k_errs[] =
    "OK\0E_ARG\0E_BOM\0E_NON_ASCII\0E_CTRL\0E_OVERSIZED\0E_QUOTE\0"
    "E_BRACE\0E_SYNTAX\0E_UNKNOWN_VERB\0E_BAD_CURVE\0E_FLOAT\0"
    "E_OVERFLOW\0E_DEPTH\0E_LIMIT_NODES\0E_LIMIT_ARGS\0E_LIMIT_CURVES\0\0";

static const char k_stmt_kw[]  = "bootstrap\0with\0let\0\0";
static const char k_flags_kw[] = "--plan\0--9px\0--ast\0--ir\0--dry\0--quiet\0--airgap\0"
                                 "--proof\0--fmt\0--seed\0\0";
static const char k_proofs[]   = "strict\0dev\0off\0\0";
static const char k_fmts[]     = "text\0bin\0ir\0html\0url\0boe\0qr\0qr-print-a4\0witness\0json\0\0";
static const char k_units[]    = "B\0ns\0bps\0b\0Ki\0Mi\0Gi\0K\0Kbps\0us\0M\0Mbps\0ms\0G\0Gbps\0s\0\0";
static const uint8_t k_upow[16u] = { 0u,0u,0u,0u, 1u,2u,3u, 4u,4u,4u, 5u,5u,5u, 6u,6u,6u };
static const uint32_t k_sc[7u] = { 1u,1024u,1048576u,1073741824u,1000u,1000000u,1000000000u };
static const char k_pi_kw[]    = "Stream\0Raw\0ReqRep\0Alert\0Prio\0Ctrl\0\0";
static const uint8_t k_pi_v[6u]= { 0u,0u,1u,2u,2u,3u };
static const char k_ckeys[]    = "b\0r\0R\0T\0pi\0mtu\0phy\0nat64\0bypass_veil\0\0";
static const char k_bvals[]    = "0\0false\0" "1\0true\0\0";
static const char k_ops2[]     = "<+<=>===!=+>:-";

static const char k_help[] =
    "BCL-1 bootstrap v0.1\n"
    "Verbs: synth boot emerge prove audit witness clu ns net key snap fork commit abort diff replay teleport export run sh\n"
    "Alias: share->export help status ls cat write mount verify decide mesh field demo\n"
    "Sigil: @cell #digest ^cap /path $var [T]\n"
    "Ops: | |~[b,r,R,T,pi]~> || $err && ||| |=\n"
    "oe[fd00:b007::1]:/ $\n";
_Static_assert(sizeof(k_help) <= OE_BCL_HELP_MAX_BYTES, "help <= 1.5 KiB");

/* Character classes for 7-bit ASCII 0x00..0x7F (proven <0x80 in oe_bcl_parse) */
#define CC_A 0x01u /* alpha or '_'             */
#define CC_D 0x02u /* decimal digit            */
#define CC_H 0x04u /* hex digit                */
#define CC_W 0x08u /* word: alnum _ - .        */
#define CC_P 0x10u /* path extra: : / ~ + %    */
#define CC_C 0x20u /* cap extra: : /           */
#define CC_G 0x40u /* digest extra: :          */
#define CC_I 0x80u /* cell id: alnum _ -       */

/* Direct 128-byte ASCII class table (zero bounds/offset math per char) */
static const uint8_t k_cc[128u] = {
    /* 00..1F */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    /* 20..2F: sp ! " # $ % & ' ( ) * + , - . / */
    0,0,0,0,0,0x10u,0,0, 0,0,0,0x10u,0,0x88u,0x08u,0x30u,
    /* 30..39: 0..9 */
    0x8Eu,0x8Eu,0x8Eu,0x8Eu,0x8Eu,0x8Eu,0x8Eu,0x8Eu,0x8Eu,0x8Eu,
    /* 3A..40: : ; < = > ? @ */
    0x70u,0,0,0,0,0,0,
    /* 41..46: A..F */
    0x8Du,0x8Du,0x8Du,0x8Du,0x8Du,0x8Du,
    /* 47..5A: G..Z */
    0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,
    0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,
    /* 5B..60: [ \ ] ^ _ ` */
    0,0,0,0,0x89u,0,
    /* 61..66: a..f */
    0x8Du,0x8Du,0x8Du,0x8Du,0x8Du,0x8Du,
    /* 67..7A: g..z */
    0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,
    0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,0x89u,
    /* 7B..7F: { | } ~ DEL */
    0,0,0,0x10u,0
};

/* ── Freestanding Micro-Helpers (Zero libc Imports) ───────────────────────── */
static void bcl_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n-- > 0u) *p++ = 0u;
}

static uint32_t bcl_crc32c(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        for (uint32_t b = 0u; b < 8u; b++) {
            crc = (crc >> 1) ^ (OE_CRC32C_POLY & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

static uint8_t bcl_cc(uint8_t c) {
    return k_cc[c];
}

static int32_t bcl_kw(const char *s, size_t len, const char *list) {
    for (int32_t idx = 0; *list != '\0'; idx++) {
        size_t k = 0u;
        bool eq = true;
        for (; list[k] != '\0'; k++) {
            if (k >= len || list[k] != s[k]) eq = false;
        }
        if (eq && k == len) return idx;
        list += k + 1u;
    }
    return -1;
}

static const char *bcl_nth(const char *list, uint32_t n) {
    while (*list != '\0') {
        if (n-- == 0u) return list;
        while (*list++ != '\0') {}
    }
    return NULL;
}

static uint32_t bcl_scan(const char *s, uint32_t i, uint32_t n, uint8_t mask) {
    while (i < n && (bcl_cc((uint8_t)s[i]) & mask) != 0u) i++;
    return i;
}

/* ── Integer, Unit & Exact-Rational Parsing (Zero Float, Zero __multi3) ──── */
static int32_t bcl_u64(const char *s, size_t len, uint64_t *out) {
    if (len == 0u) return (int32_t)OE_BCL_E_SYNTAX;
    size_t i = 0u;
    uint64_t base = 10u, v = 0u;
    if (len > 2u && s[0] == '0' && (s[1] | 0x20) == 'x') { base = 16u; i = 2u; }
    for (; i < len; i++) {
        uint8_t c = (uint8_t)s[i], lc = (uint8_t)(c | 0x20u), d;
        if ((uint8_t)(c - '0') < 10u) d = (uint8_t)(c - '0');
        else if (base == 16u && (uint8_t)(lc - 'a') < 6u) d = (uint8_t)(lc - 'a' + 10u);
        else return (int32_t)OE_BCL_E_SYNTAX;
        if (v > (UINT64_MAX - d) / base) return (int32_t)OE_BCL_E_OVERFLOW;
        v = v * base + d;
    }
    *out = v;
    return 0;
}

static int32_t bcl_rat(const char *s, size_t len, bool ceil_div, uint64_t *out) {
    if (len == 0u) return (int32_t)OE_BCL_E_BAD_CURVE;
    size_t slash = len;
    for (size_t k = 0u; k < len; k++) {
        if (s[k] == '.') return (int32_t)OE_BCL_E_FLOAT;
        if (s[k] == '/') slash = k;
    }
    if (slash == len && len > 2u && s[0] == '0' && (s[1] | 0x20) == 'x') {
        return bcl_u64(s, len, out);
    }
    uint64_t num = 0u, den = 1u;
    size_t up = bcl_scan(s, (uint32_t)(slash < len ? slash + 1u : 0u), (uint32_t)len, CC_D);
    int32_t rc = bcl_u64(s, slash < len ? slash : up, &num);
    if (rc != 0) return rc;
    if (slash < len) {
        if ((rc = bcl_u64(s + slash + 1u, up - slash - 1u, &den)) != 0) return rc;
        if (den == 0u) return (int32_t)OE_BCL_E_BAD_CURVE;
    }
    if (up < len) {
        int32_t ui = bcl_kw(s + up, len - up, k_units);
        if (ui < 0) return (int32_t)OE_BCL_E_BAD_CURVE;
        oe_u128_t p = oe_mul64(num, k_sc[k_upow[(uint32_t)ui]]);
        if (p.hi != 0u) return (int32_t)OE_BCL_E_OVERFLOW;
        num = p.lo;
    }
    uint64_t q = num / den;
    if (ceil_div && q * den != num) {
        if (q == UINT64_MAX) return (int32_t)OE_BCL_E_OVERFLOW;
        q++;
    }
    *out = q;
    return 0;
}

#if defined(__clang__) || defined(__GNUC__)
__attribute__((noinline))
#endif
static int32_t bcl_parse_curve(const char *s, size_t base, size_t len,
                               oe_bcl_curve_t *cv, uint16_t *err_off) {
    bcl_zero(cv, sizeof(*cv));
    size_t i = 0u;
    int32_t pos = 0;
    bool kv = false;
    while (i < len) {
        size_t st = i, eq = len;
        while (i < len && s[i] != ',') { if (eq == len && s[i] == '=') eq = i; i++; }
        size_t end = i, vst = st;
        while (vst < end && (s[vst] == ' ' || s[vst] == '\t')) vst++;
        while (end > vst && (s[end - 1u] == ' ' || s[end - 1u] == '\t')) end--;
        int32_t kid = -1, rc = (int32_t)OE_BCL_E_BAD_CURVE;
        if (vst == end) goto err;
        if (eq < end) {
            if (pos > 0) goto err;
            kv = true; cv->flags |= OE_BCL_CF_KV;
            size_t kend = eq;
            while (kend > vst && (s[kend - 1u] == ' ' || s[kend - 1u] == '\t')) kend--;
            if ((kid = bcl_kw(s + vst, kend - vst, k_ckeys)) < 0) goto err;
            vst = eq + 1u;
            while (vst < end && (s[vst] == ' ' || s[vst] == '\t')) vst++;
        } else {
            if (kv || pos >= 5) goto err;
            kid = pos++;
        }
        uint64_t val = 0u;
        size_t vlen = end - vst;
        if (kid <= 3) {
            rc = bcl_rat(s + vst, vlen, kid != 2, &val);
            if (rc == 0) { (&cv->burst_b)[kid] = val; cv->flags |= (uint8_t)(1u << (uint32_t)kid); }
        } else if (kid <= 6) {
            int32_t pi = (kid == 4) ? bcl_kw(s + vst, vlen, k_pi_kw) : -1;
            if (pi >= 0) { cv->pi_id = k_pi_v[(uint32_t)pi]; cv->flags |= OE_BCL_CF_HAS_PI; rc = 0; }
            else if ((rc = bcl_u64(s + vst, vlen, &val)) == 0) {
                uint64_t lim = (kid == 4) ? 65535u : (kid == 5) ? UINT32_MAX : 6u;
                if (val > lim) rc = (int32_t)(kid == 6 ? OE_BCL_E_BAD_CURVE : OE_BCL_E_OVERFLOW);
                else if (kid == 4) { cv->pi_id = (uint16_t)val; cv->flags |= OE_BCL_CF_HAS_PI; }
                else if (kid == 5) cv->mtu_bytes = (uint32_t)val;
                else cv->phy_min = (uint8_t)val;
            }
        } else {
            int32_t bv = bcl_kw(s + vst, vlen, k_bvals);
            if (bv >= 0) {
                if (bv >= 2) cv->flags |= (uint8_t)(kid == 7 ? OE_BCL_CF_NAT64 : OE_BCL_CF_BYPASS_VEIL);
                rc = 0;
            }
        }
        if (rc != 0) {
            if (rc == (int32_t)OE_BCL_E_FLOAT) { while (vst < end && s[vst] != '.') vst++; }
            goto err;
        }
        if (i < len && ++i == len) { vst = i - 1u; goto err; }
        continue;
    err:
        *err_off = (uint16_t)(base + vst);
        return rc;
    }
    if (!kv && pos < 2) { *err_off = (uint16_t)base; return (int32_t)OE_BCL_E_BAD_CURVE; }
    return 0;
}

/* ── Lexer ────────────────────────────────────────────────────────────────── */
enum bcl_tk {
    TK_EOF = 0u, TK_SEP, TK_PAR, TK_OR, TK_AND, TK_ASSERT,
    TK_BNC_OPEN, TK_BNC_CLOSE, TK_PIPE,
    TK_LBRACE, TK_RBRACE, TK_LPAREN, TK_RPAREN, TK_ARG
};

typedef struct {
    const char *src;
    uint32_t    len, pos;
    uint16_t    off, tlen;
    uint8_t     tk, ak, af, err;
    uint16_t    eoff, pad0;
    uint32_t    pad1;
} bcl_lex_t;

static int32_t bcl_lfail(bcl_lex_t *lx, uint8_t code, uint32_t off) {
    lx->err = code; lx->eoff = (uint16_t)off; return (int32_t)code;
}

static uint32_t bcl_cell(bcl_lex_t *lx, uint32_t i, uint8_t *af) {
    const char *s = lx->src;
    uint32_t n = lx->len, st = i++;
    uint8_t err = OE_BCL_E_SYNTAX;
    uint32_t eoff = st;
    if (i >= n) goto fail;
    if (s[i] == '[') {
        eoff = i++;
        uint32_t inner = i;
        while (i < n && s[i] != ']') {
            uint8_t ch = (uint8_t)s[i];
            if (ch == '[' || ((bcl_cc(ch) & CC_H) == 0u && ch != ':')) {
                err = (uint8_t)(ch == '[' ? OE_BCL_E_BRACE : OE_BCL_E_SYNTAX);
                eoff = i; goto fail;
            }
            i++;
        }
        if (i >= n) { err = OE_BCL_E_BRACE; goto fail; }
        if (i == inner) goto fail;
        *af |= OE_BCL_AF_IPV6; i++;
    } else {
        uint32_t j = bcl_scan(s, i, n, CC_I);
        if (j == i) goto fail;
        i = j;
    }
    if (i + 1u < n && s[i] == '~' && (bcl_cc((uint8_t)s[i + 1u]) & CC_D) != 0u) {
        i = bcl_scan(s, i + 1u, n, CC_D);
    }
    return i;
fail:
    (void)bcl_lfail(lx, err, eoff);
    return eoff;
}

static int32_t bcl_lex_next(bcl_lex_t *lx) {
    const char *s = lx->src;
    uint32_t n = lx->len, i = lx->pos;
    while (i < n && (s[i] == ' ' || s[i] == '\t')) i++;
    lx->off = (uint16_t)i; lx->tlen = 0u; lx->tk = TK_EOF; lx->ak = 0u; lx->af = 0u;
    if (i >= n) { lx->pos = i; return 0; }

    uint8_t c = (uint8_t)s[i], tk = TK_ARG, ak = OE_BCL_AK_OP, af = 0u, err = OE_BCL_E_SYNTAX;
    uint32_t j = i + 1u, eoff = i;
    uint8_t nx = (j < n) ? (uint8_t)s[j] : 0u;

    if (c == '\n' || c == ';') tk = TK_SEP;
    else if (c == '{') tk = TK_LBRACE;
    else if (c == '}') tk = TK_RBRACE;
    else if (c == '(') tk = TK_LPAREN;
    else if (c == ')') tk = TK_RPAREN;
    else if (c == ']') { err = OE_BCL_E_BRACE; goto fail; }
    else if (c == '|') {
        if (nx == '|' && j + 1u < n && s[j + 1u] == '|') { tk = TK_PAR; j += 2u; }
        else if (nx == '|') { tk = TK_OR; j++; }
        else if (nx == '~') { tk = TK_BNC_OPEN; j++; }
        else if (nx == '=') { tk = TK_ASSERT; j++; }
        else tk = TK_PIPE;
    } else if (c == '~' && nx == '>') { tk = TK_BNC_CLOSE; j++; }
    else if (c == '&') { if (nx == '&') { tk = TK_AND; j++; } }
    else if (c == '"' || c == '\'' || c == '[') {
        uint8_t endc = (c == '[') ? ']' : c;
        uint32_t st = (c == '[') ? i : j;
        while (j < n && (uint8_t)s[j] != endc) {
            uint8_t ch = (uint8_t)s[j];
            if (ch < 0x20u || ch == 0x7Fu) { err = OE_BCL_E_CTRL; eoff = j; goto fail; }
            if (c == '[' && ch == '[') { err = OE_BCL_E_BRACE; eoff = j; goto fail; }
            if (c == '"' && ch == '\\' && ++j >= n) { err = OE_BCL_E_QUOTE; goto fail; }
            j++;
        }
        if (j >= n) { err = (uint8_t)(c == '[' ? OE_BCL_E_BRACE : OE_BCL_E_QUOTE); goto fail; }
        if (c == '[') {
            if (j == i + 1u) goto fail;
            j++; ak = OE_BCL_AK_TYPE;
        } else {
            lx->off = (uint16_t)st; lx->tlen = (uint16_t)(j - st);
            lx->tk = tk; lx->ak = OE_BCL_AK_STR;
            lx->af = (uint8_t)(c == '"' ? OE_BCL_AF_DQUOTE : OE_BCL_AF_SQUOTE);
            lx->pos = j + 1u;
            return 0;
        }
    } else if (c == '@') {
        j = bcl_cell(lx, i, &af);
        if (lx->err != 0u) return (int32_t)lx->err;
        if (j + 1u < n && s[j] == ':' && s[j + 1u] == '/') {
            j = bcl_scan(s, j + 2u, n, CC_W | CC_P); ak = OE_BCL_AK_PATH; af |= OE_BCL_AF_QUAL_PATH;
        } else if (j + 2u < n && s[j] == '.' && s[j + 1u] == '.' && s[j + 2u] == '@') {
            j = bcl_cell(lx, j + 2u, &af);
            if (lx->err != 0u) return (int32_t)lx->err;
            ak = OE_BCL_AK_CELL; af |= OE_BCL_AF_RANGE;
        } else ak = OE_BCL_AK_CELL;
    } else if (c == '#' || c == '^' || c == '/') {
        uint8_t m = (uint8_t)(CC_W | (c == '#' ? CC_G : c == '^' ? CC_C : CC_P));
        j = bcl_scan(s, j, n, m);
        if (c != '/' && j == i + 1u) goto fail;
        ak = (uint8_t)(c == '#' ? OE_BCL_AK_DIGEST : c == '^' ? OE_BCL_AK_CAP : OE_BCL_AK_PATH);
    } else if (c == '$') {
        if ((bcl_cc(nx) & CC_A) == 0u) goto fail;
        j = bcl_scan(s, j + 1u, n, CC_A | CC_D); ak = OE_BCL_AK_VAR;
    } else if (c == '<' || c == '>' || c == '=' || c == '!' || c == '+' || c == ':' || c == '\\') {
        bool two = false;
        for (size_t k = 0u; k < 14u; k += 2u) {
            if (c == (uint8_t)k_ops2[k] && nx == (uint8_t)k_ops2[k + 1u]) two = true;
        }
        if (two) j++;
        else if (c == '!' || c == '+') goto fail;
    } else if (c == '-') {
        if (nx == '>') j++;
        else if (nx == '-' && j + 1u < n && (bcl_cc((uint8_t)s[j + 1u]) & (CC_A | CC_D)) != 0u) {
            j = bcl_scan(s, j + 1u, n, CC_W);
            if (j < n && s[j] == '=') {
                af |= OE_BCL_AF_FLAG_EQ; j++;
                while (j < n && (uint8_t)s[j] > 0x20u &&
                       s[j] != ';' && s[j] != '|' && s[j] != '&' &&
                       s[j] != '{' && s[j] != '}' && s[j] != '(' && s[j] != ')' && s[j] != ',') j++;
            }
            ak = OE_BCL_AK_FLAG;
        } else if ((bcl_cc(nx) & CC_A) != 0u) {
            j = bcl_scan(s, j + 1u, n, CC_A | CC_D); ak = OE_BCL_AK_FLAG;
        } else if ((bcl_cc(nx) & CC_D) != 0u) {
            j++;
            goto scan_num;
        } else ak = OE_BCL_AK_IDENT;
    } else if ((bcl_cc(c) & CC_D) != 0u) {
    scan_num:
        while (j < n && ((bcl_cc((uint8_t)s[j]) & CC_W) != 0u || s[j] == '/')) {
            if (s[j] == '-' || (s[j] == '.' && j + 1u < n && s[j + 1u] == '.')) break;
            if (s[j] == '/') af |= OE_BCL_AF_RATIONAL;
            j++;
        }
        ak = OE_BCL_AK_NUM;
    } else if ((bcl_cc(c) & CC_A) != 0u) {
        j = bcl_scan(s, j, n, CC_W);
        ak = OE_BCL_AK_IDENT;
    } else goto fail;

    lx->tk = tk; lx->ak = ak; lx->af = af; lx->tlen = (uint16_t)(j - i); lx->pos = j;
    return 0;
fail:
    return bcl_lfail(lx, err, eoff);
}

/* ── Non-Recursive Precedence Parser ──────────────────────────────────────── */
enum bcl_op {
    BOP_ROOT = 0u, BOP_LBRACE, BOP_LPAREN, BOP_FORK, BOP_WITH,
    BOP_LET, BOP_SEQ, BOP_PAR, BOP_AND, BOP_OR, BOP_PIPE, BOP_BNC
};

typedef struct {
    uint8_t  op, prec, flags, val_base;
    uint16_t aux, extra;
    uint8_t  arg_lhs, arg_rhs;
    uint16_t span_off;
} bcl_op_t;

typedef struct {
    bcl_lex_t   lx;
    oe_bast1_t *ast;
    uint8_t     vals[OE_BCL_MAX_NODES];
    bcl_op_t    ops[OE_BCL_MAX_NODES];
    uint8_t     val_top, op_top, depth, pad0;
    uint32_t    pad1;
} bcl_ps_t;

static int32_t bcl_fail(bcl_ps_t *ps, uint8_t code, size_t off) {
    ps->ast->hdr.err_code = code; ps->ast->hdr.err_off = (uint16_t)off;
    ps->ast->hdr.root_idx = OE_BCL_NONE;
    return (int32_t)code;
}

static int32_t bcl_next(bcl_ps_t *ps) {
    return bcl_lex_next(&ps->lx) != 0 ? bcl_fail(ps, ps->lx.err, ps->lx.eoff) : 0;
}

static int32_t bcl_take(bcl_ps_t *ps, uint16_t aux, uint16_t *out) {
    oe_bast1_t *a = ps->ast;
    if (a->hdr.arg_count >= OE_BCL_MAX_ARGS) return bcl_fail(ps, OE_BCL_E_LIMIT_ARGS, ps->lx.off);
    uint16_t idx = a->hdr.arg_count++;
    oe_bcl_arg_t *ag = &a->args[idx];
    ag->off = ps->lx.off; ag->len = ps->lx.tlen; ag->kind = ps->lx.ak; ag->flags = ps->lx.af; ag->aux = aux;
    *out = idx;
    return bcl_next(ps);
}

static oe_bcl_node_t *bcl_new(bcl_ps_t *ps, uint8_t kind, uint16_t off, uint16_t end) {
    oe_bast1_t *a = ps->ast;
    if (a->hdr.node_count >= OE_BCL_MAX_NODES) {
        (void)bcl_fail(ps, OE_BCL_E_LIMIT_NODES, off);
        return NULL;
    }
    uint16_t idx = a->hdr.node_count++;
    oe_bcl_node_t *nd = &a->nodes[idx];
    bcl_zero(nd, sizeof(*nd));
    nd->kind = kind;
    nd->lhs = OE_BCL_NONE;
    nd->rhs = OE_BCL_NONE;
    nd->aux = OE_BCL_NONE;
    nd->extra = OE_BCL_NONE;
    nd->span_off = off;
    nd->span_len = (uint16_t)(end - off);
    ps->vals[ps->val_top++] = (uint8_t)idx;
    return nd;
}

static int32_t bcl_op_push(bcl_ps_t *ps, uint8_t op, uint8_t prec, uint8_t fl,
                           uint16_t aux, uint16_t off) {
    if (ps->op_top >= OE_BCL_MAX_NODES) return bcl_fail(ps, OE_BCL_E_LIMIT_NODES, off);
    bcl_op_t *e = &ps->ops[ps->op_top++];
    e->op = op; e->prec = prec; e->flags = fl; e->val_base = ps->val_top;
    e->aux = aux; e->extra = OE_BCL_NONE; e->arg_lhs = 0u; e->arg_rhs = 0u; e->span_off = off;
    return 0;
}

static int32_t bcl_reduce(bcl_ps_t *ps, uint8_t min_p) {
    static const uint8_t k_nk[6u] = {
        OE_BCL_N_SEQ, OE_BCL_N_PAR, OE_BCL_N_AND, OE_BCL_N_OR, OE_BCL_N_PIPE, OE_BCL_N_BNC_PIPE
    };
    oe_bast1_t *a = ps->ast;
    while (ps->op_top > 0u && ps->ops[ps->op_top - 1u].op > BOP_WITH &&
           ps->ops[ps->op_top - 1u].prec >= min_p) {
        bcl_op_t e = ps->ops[--ps->op_top];
        uint8_t rhs = ps->vals[--ps->val_top];
        oe_bcl_node_t *rn = &a->nodes[rhs];
        uint16_t end = (uint16_t)(rn->span_off + rn->span_len);
        oe_bcl_node_t *nd;
        if (e.op == BOP_LET) {
            nd = bcl_new(ps, OE_BCL_N_LET, e.span_off, end);
            if (!nd) return (int32_t)a->hdr.err_code;
            nd->lhs = rhs; nd->aux = e.aux; nd->extra = e.extra;
        } else {
            uint8_t lhs = ps->vals[--ps->val_top];
            nd = bcl_new(ps, k_nk[e.op - BOP_SEQ], a->nodes[lhs].span_off, end);
            if (!nd) return (int32_t)a->hdr.err_code;
            nd->lhs = lhs; nd->rhs = rhs; nd->aux = e.aux; nd->flags = e.flags;
            if (e.op == BOP_OR && rn->kind == OE_BCL_N_VERB && rn->rhs >= 2u) {
                for (uint16_t k = 0u; k + 1u < rn->rhs; k++) {
                    const oe_bcl_arg_t *fa = &a->args[rn->lhs + k];
                    if (fa->kind == OE_BCL_AK_FLAG && a->args[rn->lhs + k + 1u].kind == OE_BCL_AK_VAR &&
                        bcl_kw(a->src + fa->off, fa->len, "--from\0\0") == 0) {
                        nd->aux = (uint16_t)(rn->lhs + k + 1u); nd->flags |= OE_BCL_NF_HAS_VAR; break;
                    }
                }
            }
        }
    }
    return 0;
}

#if defined(__clang__) || defined(__GNUC__)
__attribute__((noinline))
#endif
static int32_t bcl_hoist(bcl_ps_t *ps, uint16_t foff, uint16_t flen, uint8_t faf, bool *used) {
    oe_bast1_t *a = ps->ast;
    const char *s = a->src + foff, *vp = NULL;
    size_t nlen = flen, vlen = 0u;
    *used = false;
    if ((faf & OE_BCL_AF_FLAG_EQ) != 0u) {
        for (size_t k = 0u; k < flen; k++) {
            if (s[k] == '=') { nlen = k; vp = s + k + 1u; vlen = flen - k - 1u; break; }
        }
    }
    int32_t fi = bcl_kw(s, nlen, k_flags_kw);
    if (fi < 0) return 0;
    if (fi < 7) { a->hdr.flags |= (uint16_t)(1u << (uint32_t)(fi + 1)); return 0; }
    bool next = (vp == NULL && ps->lx.tk == TK_ARG);
    if (next) { vp = a->src + ps->lx.off; vlen = ps->lx.tlen; }
    if (vp == NULL) return 0;
    if (fi == 7) {
        int32_t pi = bcl_kw(vp, vlen, k_proofs);
        if (pi >= 0) { a->hdr.proof_mode = (uint8_t)(pi + 1); if (pi == 0) a->hdr.flags |= OE_BCL_HF_STRICT; }
    } else if (fi == 8) {
        int32_t mi = bcl_kw(vp, vlen, k_fmts);
        if (mi >= 0) a->hdr.fmt_mode = (uint8_t)(mi + 1);
    } else {
        uint64_t seed = 0u;
        int32_t rc = bcl_u64(vp, vlen, &seed);
        if (rc != 0) return bcl_fail(ps, (uint8_t)rc, next ? ps->lx.off : (size_t)(foff + nlen + 1u));
        a->seed_u64 = seed; a->hdr.flags |= OE_BCL_HF_HAS_SEED;
    }
    *used = next;
    return 0;
}

static int32_t bcl_close(bcl_ps_t *ps, uint16_t end_off, bool empty_ok) {
    bcl_op_t fr = ps->ops[--ps->op_top]; ps->depth--;
    uint16_t body = OE_BCL_NONE;
    if (ps->val_top > fr.val_base) body = ps->vals[--ps->val_top];
    else if (!empty_ok) return bcl_fail(ps, OE_BCL_E_SYNTAX, end_off - 1u);
    uint8_t kind = (uint8_t)(fr.op == BOP_FORK ? OE_BCL_N_FORK :
                             fr.op == BOP_WITH ? OE_BCL_N_WITH : OE_BCL_N_GROUP);
    oe_bcl_node_t *nd = bcl_new(ps, kind, fr.span_off, end_off);
    if (!nd) return (int32_t)ps->ast->hdr.err_code;
    if (fr.op == BOP_FORK || fr.op == BOP_WITH) {
        nd->verb = (uint8_t)(fr.op == BOP_FORK ? OE_BCL_V_FORK : 0u);
        nd->lhs = fr.arg_lhs; nd->rhs = fr.arg_rhs;
        nd->aux = (uint16_t)(fr.op == BOP_FORK ? fr.aux : OE_BCL_NONE);
        nd->extra = body;
    } else {
        nd->lhs = body;
        nd->flags = (uint8_t)(fr.op == BOP_LPAREN ? OE_BCL_NF_PAREN_GROUP : 0u);
    }
    return 0;
}

static int32_t bcl_nest(bcl_ps_t *ps, uint8_t op, uint16_t aux,
                        uint16_t al, uint16_t ar, uint16_t off) {
    if (ps->depth >= OE_BCL_MAX_DEPTH) return bcl_fail(ps, OE_BCL_E_DEPTH, off);
    int32_t rc = bcl_op_push(ps, op, 0u, 0u, aux, off);
    if (rc != 0) return rc;
    bcl_op_t *e = &ps->ops[ps->op_top - 1u];
    e->arg_lhs = (uint8_t)al; e->arg_rhs = (uint8_t)ar;
    ps->depth++;
    return bcl_next(ps);
}

#if defined(__clang__) || defined(__GNUC__)
__attribute__((noinline))
#endif
static int32_t bcl_parse_prog(bcl_ps_t *ps) {
    oe_bast1_t *a = ps->ast;
    int32_t rc = bcl_op_push(ps, BOP_ROOT, 0u, 0u, OE_BCL_NONE, 0u);
    if (rc != 0 || (rc = bcl_next(ps)) != 0) return rc;
    bool exp_val = true;
    for (;;) {
        uint8_t tk = ps->lx.tk;
        uint16_t off = ps->lx.off, ai = 0u;
        if (exp_val) {
            if (tk == TK_SEP) { rc = bcl_next(ps); }
            else if (tk == TK_EOF) {
                return (ps->op_top == 1u && ps->val_top == 0u) ? 0 : bcl_fail(ps, OE_BCL_E_SYNTAX, off);
            } else if (tk == TK_RBRACE || tk == TK_RPAREN) {
                uint8_t top = ps->ops[ps->op_top - 1u].op;
                if (tk == TK_RBRACE && (top == BOP_FORK || top == BOP_WITH)) {
                    rc = bcl_close(ps, (uint16_t)(off + 1u), true);
                    if (rc == 0) rc = bcl_next(ps);
                    exp_val = false;
                } else {
                    bool m = (tk == TK_RBRACE && top == BOP_LBRACE) || (tk == TK_RPAREN && top == BOP_LPAREN);
                    return bcl_fail(ps, (uint8_t)(m ? OE_BCL_E_SYNTAX : OE_BCL_E_BRACE), off);
                }
            } else if (tk == TK_LBRACE || tk == TK_LPAREN) {
                rc = bcl_nest(ps, (uint8_t)(tk == TK_LBRACE ? BOP_LBRACE : BOP_LPAREN), OE_BCL_NONE, 0u, 0u, off);
            } else if (tk != TK_ARG) {
                return bcl_fail(ps, OE_BCL_E_SYNTAX, off);
            } else {
                int32_t sk;
            re_kw:
                sk = (ps->lx.ak == OE_BCL_AK_IDENT) ? bcl_kw(a->src + off, ps->lx.tlen, k_stmt_kw) : -1;
                if (sk == 0) {
                    a->hdr.flags |= OE_BCL_HF_BOOTSTRAP_PREFIX;
                    if ((rc = bcl_next(ps)) != 0) return rc;
                    if (ps->lx.tk != TK_ARG) return bcl_fail(ps, OE_BCL_E_SYNTAX, ps->lx.off);
                    off = ps->lx.off;
                    goto re_kw;
                }
                if (ps->lx.ak == OE_BCL_AK_PATH || ps->lx.ak == OE_BCL_AK_CELL) {
                    uint8_t prev = ps->ops[ps->op_top - 1u].op;
                    uint16_t end = (uint16_t)(off + ps->lx.tlen);
                    if ((rc = bcl_take(ps, OE_BCL_NONE, &ai)) != 0) return rc;
                    if (prev != BOP_PIPE && prev != BOP_BNC && ps->lx.tk != TK_PIPE && ps->lx.tk != TK_BNC_OPEN) {
                        return bcl_fail(ps, OE_BCL_E_UNKNOWN_VERB, off);
                    }
                    oe_bcl_node_t *nd = bcl_new(ps, OE_BCL_N_PATH_EP, off, end);
                    if (!nd) return (int32_t)a->hdr.err_code;
                    nd->aux = ai;
                    exp_val = false;
                } else if (ps->lx.ak != OE_BCL_AK_IDENT) {
                    return bcl_fail(ps, OE_BCL_E_UNKNOWN_VERB, off);
                } else if (sk == 1) {
                    uint16_t ns_s = a->hdr.arg_count, ns_c = 0u, pd = 0u;
                    if ((rc = bcl_next(ps)) != 0) return rc;
                    while (ps->lx.tk != TK_LBRACE) {
                        if (ps->lx.tk == TK_LPAREN) { pd++; ps->lx.ak = OE_BCL_AK_OP; }
                        else if (ps->lx.tk == TK_RPAREN) {
                            if (pd == 0u) return bcl_fail(ps, OE_BCL_E_BRACE, ps->lx.off);
                            pd--; ps->lx.ak = OE_BCL_AK_OP;
                        } else if (ps->lx.tk != TK_ARG) {
                            return bcl_fail(ps, (uint8_t)(pd ? OE_BCL_E_BRACE : OE_BCL_E_SYNTAX), ps->lx.off);
                        }
                        if ((rc = bcl_take(ps, OE_BCL_NONE, &ai)) != 0) return rc;
                        ns_c++;
                    }
                    if (pd != 0u) return bcl_fail(ps, OE_BCL_E_BRACE, ps->lx.off);
                    rc = bcl_nest(ps, BOP_WITH, OE_BCL_NONE, ns_s, ns_c, off);
                } else if (sk == 2) {
                    uint16_t vi = 0u, ti = OE_BCL_NONE;
                    if ((rc = bcl_next(ps)) != 0) return rc;
                    if (ps->lx.tk != TK_ARG || ps->lx.ak != OE_BCL_AK_VAR) return bcl_fail(ps, OE_BCL_E_SYNTAX, ps->lx.off);
                    if ((rc = bcl_take(ps, OE_BCL_NONE, &vi)) != 0) return rc;
                    if (ps->lx.tk == TK_ARG && ps->lx.ak == OE_BCL_AK_OP && ps->lx.tlen == 1u && a->src[ps->lx.off] == ':') {
                        if ((rc = bcl_next(ps)) != 0) return rc;
                        if (ps->lx.tk != TK_ARG || ps->lx.ak != OE_BCL_AK_TYPE) return bcl_fail(ps, OE_BCL_E_SYNTAX, ps->lx.off);
                        if ((rc = bcl_take(ps, OE_BCL_NONE, &ti)) != 0) return rc;
                    }
                    if (ps->lx.tk != TK_ARG || ps->lx.ak != OE_BCL_AK_OP || ps->lx.tlen != 1u || a->src[ps->lx.off] != '=') {
                        return bcl_fail(ps, OE_BCL_E_SYNTAX, ps->lx.off);
                    }
                    rc = bcl_op_push(ps, BOP_LET, 4u, 0u, vi, off);
                    if (rc == 0) { ps->ops[ps->op_top - 1u].extra = ti; rc = bcl_next(ps); }
                } else {
                    uint16_t vlen = ps->lx.tlen;
                    uint8_t verb = 0u, alias = 0u;
                    int32_t idx = bcl_kw(a->src + off, vlen, k_verbs);
                    if (idx >= 0) verb = (uint8_t)(idx + 1);
                    else if ((idx = bcl_kw(a->src + off, vlen, k_aliases)) >= 0) {
                        alias = (uint8_t)(idx + 1); verb = k_alias_verb[(uint32_t)idx];
                    } else return bcl_fail(ps, OE_BCL_E_UNKNOWN_VERB, off);
                    if ((rc = bcl_next(ps)) != 0) return rc;
                    uint16_t as = a->hdr.arg_count, ac = 0u, end = (uint16_t)(off + vlen);
                    while (ps->lx.tk == TK_ARG) {
                        uint16_t foff = ps->lx.off, flen = ps->lx.tlen;
                        uint8_t fak = ps->lx.ak, faf = ps->lx.af;
                        end = (uint16_t)(foff + flen);
                        if ((rc = bcl_take(ps, OE_BCL_NONE, &ai)) != 0) return rc;
                        ac++;
                        if (fak == OE_BCL_AK_FLAG) {
                            bool un = false;
                            if ((rc = bcl_hoist(ps, foff, flen, faf, &un)) != 0) return rc;
                            if (un) {
                                end = (uint16_t)(ps->lx.off + ps->lx.tlen);
                                if ((rc = bcl_take(ps, OE_BCL_NONE, &ai)) != 0) return rc;
                                ac++;
                            }
                        }
                        if (verb == OE_BCL_V_FORK && ps->lx.tk == TK_LBRACE) break;
                    }
                    if (verb == OE_BCL_V_FORK && ps->lx.tk == TK_LBRACE) {
                        rc = bcl_nest(ps, BOP_FORK, ac ? as : OE_BCL_NONE, as, ac, off);
                    } else {
                        oe_bcl_node_t *nd = bcl_new(ps, OE_BCL_N_VERB, off, end);
                        if (!nd) return (int32_t)a->hdr.err_code;
                        nd->verb = verb; nd->alias = alias; nd->lhs = as; nd->rhs = ac;
                        exp_val = false;
                    }
                }
            }
            if (rc != 0) return rc;
            continue;
        }

        if (tk == TK_EOF) {
            if ((rc = bcl_reduce(ps, 1u)) != 0) return rc;
            if (ps->op_top > 1u) return bcl_fail(ps, OE_BCL_E_BRACE, ps->ops[ps->op_top - 1u].span_off);
            a->hdr.root_idx = ps->val_top ? ps->vals[0] : OE_BCL_NONE;
            return 0;
        }
        if (tk == TK_RBRACE || tk == TK_RPAREN) {
            if ((rc = bcl_reduce(ps, 1u)) != 0) return rc;
            uint8_t top = ps->ops[ps->op_top - 1u].op;
            bool ok = (tk == TK_RBRACE && (top == BOP_LBRACE || top == BOP_FORK || top == BOP_WITH)) ||
                      (tk == TK_RPAREN && top == BOP_LPAREN);
            if (!ok) return bcl_fail(ps, OE_BCL_E_BRACE, off);
            rc = bcl_close(ps, (uint16_t)(off + 1u), false);
            if (rc == 0) rc = bcl_next(ps);
        } else if (tk == TK_SEP) {
            while (ps->lx.tk == TK_SEP) { if ((rc = bcl_next(ps)) != 0) return rc; }
            if (ps->lx.tk == TK_EOF || ps->lx.tk == TK_RBRACE || ps->lx.tk == TK_RPAREN) continue;
            if ((rc = bcl_reduce(ps, 1u)) == 0) {
                rc = bcl_op_push(ps, BOP_SEQ, 1u, 0u, OE_BCL_NONE, ps->lx.off);
            }
            exp_val = true;
        } else if (tk == TK_ASSERT) {
            if ((rc = bcl_reduce(ps, 4u)) != 0 || (rc = bcl_next(ps)) != 0) return rc;
            uint16_t pso = a->hdr.arg_count, pc = 0u, end = off;
            while (ps->lx.tk == TK_ARG) {
                if (ps->lx.ak == OE_BCL_AK_NUM) {
                    for (size_t k = 0u; k < ps->lx.tlen; k++) {
                        if (a->src[ps->lx.off + k] == '.') return bcl_fail(ps, OE_BCL_E_FLOAT, ps->lx.off + k);
                    }
                }
                end = (uint16_t)(ps->lx.off + ps->lx.tlen);
                if ((rc = bcl_take(ps, OE_BCL_NONE, &ai)) != 0) return rc;
                pc++;
            }
            if (pc == 0u) return bcl_fail(ps, OE_BCL_E_SYNTAX, ps->lx.off);
            uint8_t lhs = ps->vals[--ps->val_top];
            oe_bcl_node_t *nd = bcl_new(ps, OE_BCL_N_ASSERT, a->nodes[lhs].span_off, end);
            if (!nd) return (int32_t)a->hdr.err_code;
            nd->lhs = lhs; nd->aux = pso; nd->extra = pc;
        } else if (tk >= TK_PAR && tk <= TK_PIPE && tk != TK_BNC_CLOSE) {
            static const uint8_t k_op[7u] = { BOP_PAR, BOP_OR, BOP_AND, 0u, BOP_BNC, 0u, BOP_PIPE };
            static const uint8_t k_pr[7u] = { 2u, 3u, 3u, 0u, 5u, 0u, 5u };
            uint8_t op = k_op[tk - TK_PAR], pr = k_pr[tk - TK_PAR], fl = 0u;
            uint16_t aux = OE_BCL_NONE;
            if ((rc = bcl_reduce(ps, pr)) != 0 || (rc = bcl_next(ps)) != 0) return rc;
            if (tk == TK_OR && ps->lx.tk == TK_ARG && ps->lx.ak == OE_BCL_AK_VAR) {
                uint16_t end = (uint16_t)(ps->lx.off + ps->lx.tlen);
                if ((rc = bcl_take(ps, OE_BCL_NONE, &ai)) != 0) return rc;
                if (ps->lx.tk == TK_ARG || ps->lx.tk == TK_LBRACE || ps->lx.tk == TK_LPAREN) {
                    return bcl_fail(ps, OE_BCL_E_SYNTAX, ps->lx.off);
                }
                uint8_t lhs = ps->vals[--ps->val_top];
                oe_bcl_node_t *nd = bcl_new(ps, OE_BCL_N_OR, a->nodes[lhs].span_off, end);
                if (!nd) return (int32_t)a->hdr.err_code;
                nd->flags = OE_BCL_NF_HAS_VAR; nd->lhs = lhs; nd->aux = ai;
            } else {
                if (tk == TK_PIPE && ps->lx.tk == TK_ARG && ps->lx.ak == OE_BCL_AK_TYPE) {
                    if ((rc = bcl_take(ps, OE_BCL_NONE, &aux)) != 0) return rc;
                    fl = OE_BCL_NF_HAS_TYPE;
                } else if (tk == TK_BNC_OPEN) {
                    if (ps->lx.tk == TK_ARG && ps->lx.ak == OE_BCL_AK_TYPE) {
                        if (a->hdr.curve_count >= OE_BCL_MAX_CURVES) {
                            return bcl_fail(ps, OE_BCL_E_LIMIT_CURVES, ps->lx.off);
                        }
                        uint16_t ci = a->hdr.curve_count++, cerr = ps->lx.off;
                        int32_t crc = bcl_parse_curve(a->src + ps->lx.off + 1u, (size_t)ps->lx.off + 1u,
                                                      (size_t)ps->lx.tlen - 2u, &a->curves[ci], &cerr);
                        if (crc != 0) return bcl_fail(ps, (uint8_t)crc, cerr);
                        if ((rc = bcl_take(ps, ci, &ai)) != 0) return rc;
                        aux = ci; fl = OE_BCL_NF_HAS_CURVE;
                    }
                    if (ps->lx.tk != TK_BNC_CLOSE) return bcl_fail(ps, OE_BCL_E_BAD_CURVE, ps->lx.off);
                    if ((rc = bcl_next(ps)) != 0) return rc;
                }
                rc = bcl_op_push(ps, op, pr, fl, aux, off);
                exp_val = true;
            }
        } else return bcl_fail(ps, OE_BCL_E_SYNTAX, off);
        if (rc != 0) return rc;
    }
}

/* ── Public API ───────────────────────────────────────────────────────────── */
int32_t oe_bcl_parse(const char *line, size_t len, oe_bast1_t *out) {
    if (out == NULL) return (int32_t)OE_BCL_E_ARG;
    bcl_zero(&out->hdr, sizeof(out->hdr));
    out->hdr.magic = OE_MAGIC_BAST1;
    out->hdr.version = OE_BCL_VERSION;
    out->hdr.root_idx = OE_BCL_NONE;
    out->seed_u64 = 0u;

    uint8_t err = 0u;
    size_t eoff = 0u;
    if (line == NULL) {
        if (len == 0u) return 0;
        err = OE_BCL_E_ARG;
    } else if (len > OE_BCL_MAX_LINE) {
        err = OE_BCL_E_OVERSIZED; eoff = OE_BCL_MAX_LINE;
    } else {
        const uint8_t *b = (const uint8_t *)line;
        if ((len >= 2u && ((b[0] == 0xFFu && b[1] == 0xFEu) || (b[0] == 0xFEu && b[1] == 0xFFu))) ||
            (len >= 4u && b[0] == 0x00u && b[1] == 0x00u && b[2] == 0xFEu && b[3] == 0xFFu)) {
            err = OE_BCL_E_BOM;
        } else {
            for (size_t i = 0u; i < len; i++) {
                uint8_t ch = b[i];
                if (i + 2u < len && ch == 0xEFu && b[i + 1u] == 0xBBu && b[i + 2u] == 0xBFu) {
                    err = OE_BCL_E_BOM; eoff = i; break;
                }
                if (ch >= 0x80u) { err = OE_BCL_E_NON_ASCII; eoff = i; break; }
                if (ch == 0x7Fu || (ch < 0x20u && ch != '\t' && ch != '\n')) {
                    err = OE_BCL_E_CTRL; eoff = i; break;
                }
                out->src[i] = (char)ch;
            }
        }
    }
    if (err != 0u) { out->hdr.err_code = err; out->hdr.err_off = (uint16_t)eoff; return (int32_t)err; }

    out->hdr.src_len = (uint16_t)len;
    out->hdr.crc32c = bcl_crc32c((const uint8_t *)out->src, len);

    bcl_ps_t ps;
    bcl_zero(&ps, sizeof(ps));
    ps.lx.src = out->src; ps.lx.len = (uint32_t)len; ps.ast = out;
    return bcl_parse_prog(&ps);
}

static size_t bcl_put(char *out, size_t cap, size_t pos, const char *s) {
    while (*s != '\0' && pos + 1u < cap) out[pos++] = *s++;
    return pos;
}

size_t oe_bcl_format_prompt(uint16_t enclave16, const char *path,
                            char *out, size_t out_cap) {
    if (out == NULL || out_cap == 0u) return 0u;
    size_t pos = bcl_put(out, out_cap, 0u, "oe[fd00:b007:");
    if (enclave16 == 0u) {
        pos = bcl_put(out, out_cap, pos, ":1]:");
    } else {
        pos = bcl_put(out, out_cap, pos, "0:");
        bool started = false;
        for (unsigned s = 16u; s > 0u; ) {
            s -= 4u;
            uint8_t nib = (uint8_t)(((unsigned)enclave16 >> s) & 0x0Fu);
            if (nib != 0u || started || s == 0) {
                started = true;
                if (pos + 1u < out_cap) {
                    out[pos++] = (char)(nib < 10u ? (unsigned)('0' + nib) : (unsigned)('a' + nib - 10u));
                }
            }
        }
        pos = bcl_put(out, out_cap, pos, "::1]:");
    }
    pos = bcl_put(out, out_cap, pos, (path != NULL && path[0] != '\0') ? path : "/");
    pos = bcl_put(out, out_cap, pos, " $");
    out[pos] = '\0';
    return pos;
}

const char *oe_bcl_verb_name(uint8_t verb) {
    return (verb == 0u || verb > OE_BCL_VERB_COUNT) ? NULL : bcl_nth(k_verbs, (uint32_t)(verb - 1u));
}

const char *oe_bcl_alias_name(uint8_t alias) {
    return (alias == 0u || alias > OE_BCL_ALIAS_COUNT) ? NULL : bcl_nth(k_aliases, (uint32_t)(alias - 1u));
}

const char *oe_bcl_err_name(uint8_t err_code) {
    const char *s = bcl_nth(k_errs, (uint32_t)err_code);
    return s != NULL ? s : "E_UNKNOWN";
}

const char *oe_bcl_help_text(void) {
    return k_help;
}
