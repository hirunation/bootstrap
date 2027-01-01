/*
 * bootstrap v0.1 — BCL-1 Command Language Lexer, Parser & BAST-1 Canonical AST
 * Pure-ASCII grammar · 20 canonical verbs + 12 REPL aliases · 6 sigils
 * Zero malloc · zero libc · zero float · zero __int128 · zero raw pointers
 * Zero recursion · dual-compiled on x86_64 & wasm32 (-Wpadded -Werror)
 */
#ifndef BOOTSTRAP_OE_BCL_H
#define BOOTSTRAP_OE_BCL_H

#include "oe_abi.h"

/* ── Canonical Magic, Version & Hard DoS Ceilings ─────────────────────────── */
#define OE_MAGIC_BAST1             0x31545342u  /* "BST1" LE                  */
#define OE_BCL_VERSION             1u
#define OE_BCL_NONE                0xFFFFu

#define OE_BCL_MAX_LINE            1024u        /* Max command line bytes     */
#define OE_BCL_MAX_NODES           64u          /* Max AST nodes per command  */
#define OE_BCL_MAX_ARGS            128u         /* Max typed arg/token slots  */
#define OE_BCL_MAX_CURVES          8u           /* Max BNC curve annotations  */
#define OE_BCL_MAX_DEPTH           16u          /* Max nesting depth          */
#define OE_BCL_HELP_MAX_BYTES      1536u        /* .rodata ceiling for help   */

/* ── Canonical 20 Verbs (matches docs/SPECIFICATION.md Section 4) ─────────── */
enum oe_bcl_verb {
    OE_BCL_V_NONE     = 0u,
    OE_BCL_V_SYNTH    = 1u,
    OE_BCL_V_BOOT     = 2u,
    OE_BCL_V_EMERGE   = 3u,
    OE_BCL_V_PROVE    = 4u,
    OE_BCL_V_AUDIT    = 5u,
    OE_BCL_V_WITNESS  = 6u,
    OE_BCL_V_CLU      = 7u,
    OE_BCL_V_NS       = 8u,
    OE_BCL_V_NET      = 9u,
    OE_BCL_V_KEY      = 10u,
    OE_BCL_V_SNAP     = 11u,
    OE_BCL_V_FORK     = 12u,
    OE_BCL_V_COMMIT   = 13u,
    OE_BCL_V_ABORT    = 14u,
    OE_BCL_V_DIFF     = 15u,
    OE_BCL_V_REPLAY   = 16u,
    OE_BCL_V_TELEPORT = 17u,
    OE_BCL_V_EXPORT   = 18u,
    OE_BCL_V_RUN      = 19u,
    OE_BCL_V_SH       = 20u
};
#define OE_BCL_VERB_COUNT          20u

/* ── Friendly Terminal Aliases (preserve canonical verb in node.verb) ─────── */
enum oe_bcl_alias {
    OE_BCL_A_NONE   = 0u,
    OE_BCL_A_SHARE  = 1u,   /* -> OE_BCL_V_EXPORT */
    OE_BCL_A_HELP   = 2u,   /* -> OE_BCL_V_NS     */
    OE_BCL_A_STATUS = 3u,   /* -> OE_BCL_V_NS     */
    OE_BCL_A_LS     = 4u,   /* -> OE_BCL_V_NS     */
    OE_BCL_A_CAT    = 5u,   /* -> OE_BCL_V_NS     */
    OE_BCL_A_WRITE  = 6u,   /* -> OE_BCL_V_NS     */
    OE_BCL_A_MOUNT  = 7u,   /* -> OE_BCL_V_NS     */
    OE_BCL_A_VERIFY = 8u,   /* -> OE_BCL_V_PROVE  */
    OE_BCL_A_DECIDE = 9u,   /* -> OE_BCL_V_SYNTH  */
    OE_BCL_A_MESH   = 10u,  /* -> OE_BCL_V_NET    */
    OE_BCL_A_FIELD  = 11u,  /* -> OE_BCL_V_RUN    */
    OE_BCL_A_DEMO   = 12u   /* -> OE_BCL_V_RUN    */
};
#define OE_BCL_ALIAS_COUNT         12u

/* ── Algebraic AST Node Kinds ─────────────────────────────────────────────── */
enum oe_bcl_nkind {
    OE_BCL_N_NONE     = 0u,
    OE_BCL_N_VERB     = 1u,   /* lhs=first_arg, rhs=arg_count                 */
    OE_BCL_N_PIPE     = 2u,   /* lhs|rhs; aux=type_arg if NF_HAS_TYPE         */
    OE_BCL_N_BNC_PIPE = 3u,   /* lhs|~[curve]~>rhs; aux=curve_idx             */
    OE_BCL_N_SEQ      = 4u,   /* lhs ; rhs (or newline)                       */
    OE_BCL_N_AND      = 5u,   /* lhs && rhs                                   */
    OE_BCL_N_OR       = 6u,   /* lhs || $var (rhs=NONE) OR lhs || rhs         */
    OE_BCL_N_PAR      = 7u,   /* lhs ||| rhs                                  */
    OE_BCL_N_ASSERT   = 8u,   /* lhs |= pred; aux=pred_arg_off, extra=cnt     */
    OE_BCL_N_FORK     = 9u,   /* fork [target/flags] {extra}; lhs/rhs=args    */
    OE_BCL_N_WITH     = 10u,  /* with (ns_expr) {extra}; lhs/rhs=ns args      */
    OE_BCL_N_LET      = 11u,  /* let $var [: [T]] = lhs; aux=var, extra=type  */
    OE_BCL_N_GROUP    = 12u,  /* { lhs } or ( lhs )                           */
    OE_BCL_N_PATH_EP  = 13u   /* bare /path or @cell pipeline endpoint; aux   */
};

/* ── Typed Argument Kinds (Covers All 6 Sigils + Literals) ────────────────── */
enum oe_bcl_arg_kind {
    OE_BCL_AK_NONE   = 0u,
    OE_BCL_AK_IDENT  = 1u,    /* bare word / subverb / key                    */
    OE_BCL_AK_CELL   = 2u,    /* @cell (includes leading '@')                 */
    OE_BCL_AK_DIGEST = 3u,    /* #digest (includes leading '#')               */
    OE_BCL_AK_CAP    = 4u,    /* ^cap (includes leading '^')                  */
    OE_BCL_AK_PATH   = 5u,    /* /path or @cell:/path                         */
    OE_BCL_AK_VAR    = 6u,    /* $var (includes leading '$')                  */
    OE_BCL_AK_TYPE   = 7u,    /* [T] (includes '[...]')                       */
    OE_BCL_AK_STR    = 8u,    /* "..." or '...' (off/len = interior payload)  */
    OE_BCL_AK_NUM    = 9u,    /* int / 0x hex / unit / exact rational         */
    OE_BCL_AK_FLAG   = 10u,   /* --flag, --k=v, or -x                         */
    OE_BCL_AK_OP     = 11u    /* <= >= == != < > <+ +> :- -> & \              */
};

/* ── Flags ────────────────────────────────────────────────────────────────── */
#define OE_BCL_HF_BOOTSTRAP_PREFIX (1u << 0)  /* Leading "bootstrap " stripped*/
#define OE_BCL_HF_PLAN             (1u << 1)  /* --plan                       */
#define OE_BCL_HF_9PX              (1u << 2)  /* --9px                        */
#define OE_BCL_HF_AST              (1u << 3)  /* --ast                        */
#define OE_BCL_HF_IR               (1u << 4)  /* --ir                         */
#define OE_BCL_HF_DRY              (1u << 5)  /* --dry                        */
#define OE_BCL_HF_QUIET            (1u << 6)  /* --quiet                      */
#define OE_BCL_HF_AIRGAP           (1u << 7)  /* --airgap                     */
#define OE_BCL_HF_STRICT           (1u << 8)  /* --proof strict               */
#define OE_BCL_HF_HAS_SEED         (1u << 9)  /* --seed parsed into seed_u64  */

#define OE_BCL_NF_HAS_TYPE         (1u << 0)  /* PIPE has [T] in node.aux     */
#define OE_BCL_NF_HAS_CURVE        (1u << 1)  /* BNC_PIPE curve in node.aux   */
#define OE_BCL_NF_HAS_VAR          (1u << 2)  /* OR binds BSW1 to $var in aux */
#define OE_BCL_NF_PAREN_GROUP      (1u << 3)  /* GROUP used (...) not {...}   */

#define OE_BCL_AF_DQUOTE           (1u << 0)  /* Double-quoted literal        */
#define OE_BCL_AF_SQUOTE           (1u << 1)  /* Single-quoted literal        */
#define OE_BCL_AF_RANGE            (1u << 2)  /* @a..@b Merkle range          */
#define OE_BCL_AF_IPV6             (1u << 3)  /* Contains bracketed IPv6      */
#define OE_BCL_AF_FLAG_EQ          (1u << 4)  /* --flag=value inline form     */
#define OE_BCL_AF_QUAL_PATH        (1u << 5)  /* @cell:/path qualified form   */
#define OE_BCL_AF_RATIONAL         (1u << 6)  /* Exact n/d rational number    */

#define OE_BCL_CF_HAS_B            (1u << 0)
#define OE_BCL_CF_HAS_R            (1u << 1)
#define OE_BCL_CF_HAS_SVC_R        (1u << 2)
#define OE_BCL_CF_HAS_T            (1u << 3)
#define OE_BCL_CF_HAS_PI           (1u << 4)
#define OE_BCL_CF_KV               (1u << 5)  /* Parsed from key=val form     */
#define OE_BCL_CF_NAT64            (1u << 6)  /* NAT64 +20B expansion active  */
#define OE_BCL_CF_BYPASS_VEIL      (1u << 7)  /* Priority crest bypass flag   */

/* ── Global --proof & --fmt Encodings ─────────────────────────────────────── */
enum oe_bcl_proof_mode {
    OE_BCL_PROOF_DEFAULT = 0u,
    OE_BCL_PROOF_STRICT  = 1u,
    OE_BCL_PROOF_DEV     = 2u,
    OE_BCL_PROOF_OFF     = 3u
};

enum oe_bcl_fmt_mode {
    OE_BCL_FMT_DEFAULT = 0u,
    OE_BCL_FMT_TEXT    = 1u,
    OE_BCL_FMT_BIN     = 2u,
    OE_BCL_FMT_IR      = 3u,
    OE_BCL_FMT_HTML    = 4u,
    OE_BCL_FMT_URL     = 5u,
    OE_BCL_FMT_BOE     = 6u,
    OE_BCL_FMT_QR      = 7u,
    OE_BCL_FMT_QR_A4   = 8u,
    OE_BCL_FMT_WITNESS = 9u,
    OE_BCL_FMT_JSON    = 10u
};

/* ── Parse Status & Error Codes (0 = OK; err_off = exact byte offset) ─────── */
enum oe_bcl_err {
    OE_BCL_OK             = 0u,
    OE_BCL_E_ARG          = 1u,   /* NULL out or NULL line with len > 0         */
    OE_BCL_E_BOM          = 2u,   /* UTF-8/16/32 BOM smuggling detected         */
    OE_BCL_E_NON_ASCII    = 3u,   /* Byte >= 0x80 rejected                      */
    OE_BCL_E_CTRL         = 4u,   /* Disallowed control byte (<0x20 or 0x7F)    */
    OE_BCL_E_OVERSIZED    = 5u,   /* len > OE_BCL_MAX_LINE                      */
    OE_BCL_E_QUOTE        = 6u,   /* Unmatched ' or " quote                     */
    OE_BCL_E_BRACE        = 7u,   /* Unmatched '{' '}' '(' ')' '[' ']'          */
    OE_BCL_E_SYNTAX       = 8u,   /* Malformed grammar construct                */
    OE_BCL_E_UNKNOWN_VERB = 9u,   /* Verb not in 20 canonical verbs or aliases  */
    OE_BCL_E_BAD_CURVE    = 10u,  /* Malformed |~[b,r,R,T,pi]~> annotation      */
    OE_BCL_E_FLOAT        = 11u,  /* Float literal forbidden in curve/predicate */
    OE_BCL_E_OVERFLOW     = 12u,  /* Numeric literal exceeds uint64_t           */
    OE_BCL_E_DEPTH        = 13u,  /* Nesting depth > OE_BCL_MAX_DEPTH           */
    OE_BCL_E_LIMIT_NODES  = 14u,  /* AST node count > OE_BCL_MAX_NODES          */
    OE_BCL_E_LIMIT_ARGS   = 15u,  /* Arg count > OE_BCL_MAX_ARGS                */
    OE_BCL_E_LIMIT_CURVES = 16u   /* Curve count > OE_BCL_MAX_CURVES            */
};

/* ── Fixed-Size Zero-Pointer BAST-1 Structures (Zero Implicit Padding) ────── */
typedef struct {
    uint32_t magic;        /* [0..3]   OE_MAGIC_BAST1 ("BST1" LE)             */
    uint16_t version;      /* [4..5]   OE_BCL_VERSION (1)                     */
    uint16_t flags;        /* [6..7]   OE_BCL_HF_*                            */
    uint16_t node_count;   /* [8..9]   0..OE_BCL_MAX_NODES                    */
    uint16_t arg_count;    /* [10..11] 0..OE_BCL_MAX_ARGS                     */
    uint16_t curve_count;  /* [12..13] 0..OE_BCL_MAX_CURVES                   */
    uint16_t root_idx;     /* [14..15] root node idx (OE_BCL_NONE if empty)   */
    uint16_t src_len;      /* [16..17] valid bytes in bast->src[0..src_len-1] */
    uint16_t err_off;      /* [18..19] exact byte offset on parse error       */
    uint8_t  err_code;     /* [20]     enum oe_bcl_err                        */
    uint8_t  proof_mode;   /* [21]     enum oe_bcl_proof_mode                 */
    uint8_t  fmt_mode;     /* [22]     enum oe_bcl_fmt_mode                   */
    uint8_t  reserved;     /* [23]     MBZ                                    */
    uint32_t crc32c;       /* [24..27] Castagnoli CRC32C of src[0..src_len-1] */
    uint32_t pad0;         /* [28..31] MBZ (8B align for seed_u64)            */
} oe_bcl_hdr_t;
_Static_assert(sizeof(oe_bcl_hdr_t) == 32u, "oe_bcl_hdr_t == 32B");

typedef struct {
    uint64_t burst_b;      /* [0..7]   b (burst bytes)                        */
    uint64_t rate_r;       /* [8..15]  r (arrival rate B/s)                   */
    uint64_t svc_R;        /* [16..23] R (service rate B/s)                   */
    uint64_t latency_T;    /* [24..31] T (service latency ns)                 */
    uint32_t mtu_bytes;    /* [32..35] optional MTU (+20B when NAT64 active)  */
    uint16_t pi_id;        /* [36..37] TMST session type ID (pi)              */
    uint8_t  phy_min;      /* [38]     OE_PHY_LOOP(0)..OE_PHY_NATIVE(6)       */
    uint8_t  flags;        /* [39]     OE_BCL_CF_*                            */
} oe_bcl_curve_t;
_Static_assert(sizeof(oe_bcl_curve_t) == 40u, "oe_bcl_curve_t == 40B");

typedef struct {
    uint8_t  kind;         /* [0]      enum oe_bcl_nkind                      */
    uint8_t  verb;         /* [1]      enum oe_bcl_verb (0 if non-verb)       */
    uint8_t  alias;        /* [2]      enum oe_bcl_alias (0 if canonical)     */
    uint8_t  flags;        /* [3]      OE_BCL_NF_*                            */
    uint16_t lhs;          /* [4..5]   left child idx or first arg idx        */
    uint16_t rhs;          /* [6..7]   right child idx or arg count           */
    uint16_t aux;          /* [8..9]   curve/type/var/endpoint idx or NONE    */
    uint16_t span_off;     /* [10..11] start byte offset in bast->src         */
    uint16_t span_len;     /* [12..13] byte length in bast->src               */
    uint16_t extra;        /* [14..15] body node idx, pred_cnt, or type idx   */
} oe_bcl_node_t;
_Static_assert(sizeof(oe_bcl_node_t) == 16u, "oe_bcl_node_t == 16B");

typedef struct {
    uint16_t off;          /* [0..1]   byte offset in bast->src               */
    uint16_t len;          /* [2..3]   byte length in bast->src               */
    uint8_t  kind;         /* [4]      enum oe_bcl_arg_kind                   */
    uint8_t  flags;        /* [5]      OE_BCL_AF_*                            */
    uint16_t aux;          /* [6..7]   reserved / curve idx if curve arg      */
} oe_bcl_arg_t;
_Static_assert(sizeof(oe_bcl_arg_t) == 8u, "oe_bcl_arg_t == 8B");

/* Self-contained flat BAST-1 AST (3,432 B <= 4 KiB <= 6 KiB target) */
typedef struct {
    oe_bcl_hdr_t   hdr;                          /* [0..31]      32 B         */
    uint64_t       seed_u64;                     /* [32..39]      8 B         */
    oe_bcl_curve_t curves[OE_BCL_MAX_CURVES];    /* [40..359]   320 B         */
    oe_bcl_node_t  nodes[OE_BCL_MAX_NODES];      /* [360..1383] 1024 B        */
    oe_bcl_arg_t   args[OE_BCL_MAX_ARGS];        /* [1384..2407] 1024 B       */
    char           src[OE_BCL_MAX_LINE];         /* [2408..3431] 1024 B       */
} oe_bast1_t;
_Static_assert(sizeof(oe_bast1_t) == 3432u, "oe_bast1_t == 3432B");
_Static_assert(sizeof(oe_bast1_t) <= 6144u, "oe_bast1_t <= 6 KiB");

/* ── Public API (zero heap, zero libc, zero external imports) ─────────────── */
/* Parses pure-ASCII BCL-1 into self-contained out. Returns OE_BCL_OK (0) or
 * enum oe_bcl_err; on failure out->hdr.err_code & out->hdr.err_off are set. */
int32_t     oe_bcl_parse(const char *line, size_t len, oe_bast1_t *out);

/* Formats canonical prompt: "oe[fd00:b007::1]:/ $" (enclave16==0) or
 * "oe[fd00:b007:0:<hex>::1]:<path> $". Always NUL-terminates if out_cap > 0.
 * Returns byte length written (excluding NUL). */
size_t      oe_bcl_format_prompt(uint16_t enclave16, const char *path,
                                 char *out, size_t out_cap);

/* Canonical verb name ("synth".."sh") for 1..20, or NULL otherwise. */
const char *oe_bcl_verb_name(uint8_t verb);

/* Alias name ("share".."demo") for 1..12, or NULL otherwise. */
const char *oe_bcl_alias_name(uint8_t alias);

/* Short ASCII error code name ("OK", "E_BOM", ...) for enum oe_bcl_err. */
const char *oe_bcl_err_name(uint8_t err_code);

/* Compact pure-ASCII help text (<= OE_BCL_HELP_MAX_BYTES). */
const char *oe_bcl_help_text(void);

#endif /* BOOTSTRAP_OE_BCL_H */
