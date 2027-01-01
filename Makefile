# bootstrap v0.1 — Deterministic Dual-Target Build System (Phases P1, P2, P3 & P4)
# Usage: make [native | asan | wasm | lean | check-p1 | repro | check-p2 | repro-p2 | cli | check-p3 | repro-p3 | html | check-p4 | repro-p4 | clean]

export SOURCE_DATE_EPOCH := 0
export LC_ALL := C

# Tool auto-detection (prefers wasi-sdk LLVM 22, falls back to system clang/lld)
WASI_SDK ?= /home/nahiru/wasi-sdk-32.0-x86_64-linux
ifneq ($(wildcard $(WASI_SDK)/bin/clang),)
  WASM_CC      := $(WASI_SDK)/bin/clang
  WASM_CFG     := --no-default-config
  WASM_BIN_ENV := PATH="$(WASI_SDK)/bin:$$PATH"
  WASM_LD      := $(WASI_SDK)/bin/wasm-ld
  WASM_OBJDUMP := $(WASI_SDK)/bin/llvm-objdump
else
  WASM_CC      := clang
  WASM_CFG     :=
  WASM_BIN_ENV :=
  WASM_LD      := wasm-ld
  WASM_OBJDUMP := llvm-objdump
endif

ifeq ($(origin CC),default)
  CC := clang
endif
CC_ASAN ?= $(CC)
LAKE    ?= /home/nahiru/.elan/bin/lake
PYTHON  ?= python3

NODE_DEFAULT := /home/nahiru/.nvm/versions/node/v20.16.0/bin/node
ifeq ($(wildcard $(NODE_DEFAULT)),)
  NODE ?= node
else
  NODE ?= $(NODE_DEFAULT)
endif

WARN_FLAGS := -std=c17 -Wall -Wextra -Werror -Wpedantic -Wpadded \
              -Wconversion -Wsign-conversion -fno-strict-aliasing
CLANG_ONLY := $(shell $(CC) --version 2>/dev/null | grep -qi clang && echo -Wnewline-eof)
WARN_FLAGS += $(CLANG_ONLY)

ASAN_CLANG_ONLY := $(shell $(CC_ASAN) --version 2>/dev/null | grep -qi clang && echo -Wnewline-eof)
ASAN_WARN_FLAGS := -std=c17 -Wall -Wextra -Werror -Wpedantic -Wpadded \
                   -Wconversion -Wsign-conversion -fno-strict-aliasing $(ASAN_CLANG_ONLY)

FS_CFLAGS       := -ffreestanding -fno-stack-protector -fno-unwind-tables \
                   -fno-asynchronous-unwind-tables -Iinclude $(WARN_FLAGS)
ASAN_FS_CFLAGS  := -ffreestanding -fno-stack-protector -fno-unwind-tables \
                   -fno-asynchronous-unwind-tables -Iinclude $(ASAN_WARN_FLAGS)

NATIVE_CFLAGS := -O2 $(FS_CFLAGS)
HOST_CFLAGS   := -std=c17 -O2 -Iinclude $(WARN_FLAGS) -D_POSIX_C_SOURCE=200809L
ASAN_FLAGS    := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

WASM_STRICT_WARN := -std=c17 -Wall -Wextra -Werror -Wpedantic -Wpadded \
                    -Wconversion -Wsign-conversion -fno-strict-aliasing -Wnewline-eof

WASM_CFLAGS := $(WASM_CFG) --target=wasm32 -nostdlib -Oz -ffunction-sections \
               -fdata-sections -fno-stack-protector -fno-unwind-tables \
               -fno-asynchronous-unwind-tables -ffreestanding -Iinclude \
               $(WASM_STRICT_WARN)

WASM_LDFLAGS := $(WASM_CFG) --target=wasm32 -nostdlib -Oz -flto \
                -ffunction-sections -fdata-sections -fno-stack-protector \
                -fno-unwind-tables -fno-asynchronous-unwind-tables \
                -ffreestanding -Iinclude $(WASM_STRICT_WARN) \
                -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all \
                -Wl,--import-memory -Wl,--compress-relocations

# Phase P1 source manifests
CRYPTO_SRCS  := src/crypto/blake3.c src/crypto/crc32c.c \
                src/crypto/ed25519.c src/crypto/xchacha.c
CORE_P1_SRCS := src/core/slab.c
VM_P1_SRCS   := src/vm/bsv_check.c src/vm/tbvm1.c
BIOS_RT_SRCS := src/bios/boe1.c src/bios/genesis.c
BIOS_DEF_SRC := src/bios/brom1_default.c

# Full P1 build (includes brom1_default.c for native/ASan/K1 object checks)
P1_SRCS      := $(CRYPTO_SRCS) $(CORE_P1_SRCS) $(VM_P1_SRCS) \
                $(BIOS_RT_SRCS) $(BIOS_DEF_SRC)
P1_HDRS      := include/oe_abi.h include/oe_crypto.h include/oe_slab.h \
                include/oe_vm.h include/oe_bios.h

NATIVE_OBJS  := $(patsubst src/%.c,build/native/obj/%.o,$(P1_SRCS))
ASAN_OBJS    := $(patsubst src/%.c,build/asan/obj/%.o,$(P1_SRCS))
WASM_OBJS    := $(patsubst src/%.c,build/wasm/obj/%.o,$(P1_SRCS))

# Stage-0 TCB (Sigma0): strict --import-memory only, NO --allow-undefined, NO brom1_default.c
SIGMA0_SRCS    := $(CRYPTO_SRCS) $(CORE_P1_SRCS) $(VM_P1_SRCS) $(BIOS_RT_SRCS)
SIGMA0_EXPORTS := -Wl,--export=oe_genesis_boot \
                  -Wl,--export=oe_genesis_boot_ex \
                  -Wl,--export=oe_brom1_verify \
                  -Wl,--export=boe1_verify \
                  -Wl,--export=bsv_cert_check \
                  -Wl,--export=tbvm1_verify \
                  -Wl,--export=tbvm1_exec

# Standalone bsv_cert_check WASM size audit (cap: OE_CAP_BSV_BYTES = 4608 B)
# Imports strictly bounded to: env.memory, env.oe_blake3_hash, env.tbvm1_verify_ex
BSV_SRCS    := src/vm/bsv_check.c
BSV_EXPORTS := -Wl,--allow-undefined -Wl,--export=bsv_cert_check

# Phase P2 source manifests (Core Nucleus + B-ABI v1.0)
CORE_P2_SRCS := src/core/cap.c src/core/ns_9px.c src/core/bnc_fda.c
VM_P2_SRCS   := src/vm/clu_core.c
WASM_P2_SRCS := src/wasm/b_abi_exports.c

P2_EXTRA_SRCS := $(CORE_P2_SRCS) $(VM_P2_SRCS) $(WASM_P2_SRCS)
P2_SRCS       := $(CRYPTO_SRCS) $(CORE_P1_SRCS) $(CORE_P2_SRCS) \
                 $(VM_P1_SRCS) $(VM_P2_SRCS) $(BIOS_RT_SRCS) $(BIOS_DEF_SRC) \
                 $(WASM_P2_SRCS)
P2_HDRS       := $(P1_HDRS) include/oe_clu.h include/oe_cap.h \
                 include/oe_ns.h include/oe_net.h include/b_abi.h

P2_EXTRA_NATIVE_OBJS := $(patsubst src/%.c,build/native/obj/%.o,$(P2_EXTRA_SRCS))
P2_EXTRA_ASAN_OBJS   := $(patsubst src/%.c,build/asan/obj/%.o,$(P2_EXTRA_SRCS))
P2_EXTRA_WASM_OBJS   := $(patsubst src/%.c,build/wasm/obj/%.o,$(P2_EXTRA_SRCS))

P2_NATIVE_OBJS := $(NATIVE_OBJS) $(P2_EXTRA_NATIVE_OBJS)
P2_ASAN_OBJS   := $(ASAN_OBJS) $(P2_EXTRA_ASAN_OBJS)
P2_WASM_OBJS   := $(WASM_OBJS) $(P2_EXTRA_WASM_OBJS)

# B-ABI v1.0 libbootstrap-core.wasm (strict: NO --allow-undefined, exact 7 exports)
CORE_WASM_EXPORTS := -Wl,--export=oe_boot \
                     -Wl,--export=oe_step \
                     -Wl,--export=oe_ns_call \
                     -Wl,--export=oe_ring_poll \
                     -Wl,--export=oe_snap_export \
                     -Wl,--export=oe_snap_import \
                     -Wl,--export=oe_arena_ctl

# Standalone clu_core.wasm size audit (caps: <= 10240 B raw / <= 6144 B gz)
CLU_SRCS    := src/vm/clu_core.c
CLU_EXPORTS := -Wl,--allow-undefined \
               -Wl,--export=oe_clu_ctx_init \
               -Wl,--export=oe_clu_verify \
               -Wl,--export=oe_clu_verify_prog \
               -Wl,--export=oe_clu_exec_unit \
               -Wl,--export=oe_clu_dsp_step_q32 \
               -Wl,--export=oe_clu_install_fused \
               -Wl,--export=oe_clu_rollback_fused \
               -Wl,--export=oe_clu_step \
               -Wl,--export=oe_clu_run \
               -Wl,--export=oe_clu_arena_alloc_slot \
               -Wl,--export=oe_clu_arena_free_slot \
               -Wl,--export=oe_clu_retire_arena \
               -Wl,--export=oe_clu_ref_check \
               -Wl,--export=oe_clu_wcet_ns \
               -Wl,--export=oe_clu_cfl_check_q32

# Standalone ns_9px.wasm size audit (caps: <= 11264 B raw / <= 5632 B gz)
NS_SRCS    := src/core/ns_9px.c
NS_EXPORTS := -Wl,--allow-undefined \
              -Wl,--export=oe_ns_init \
              -Wl,--export=oe_ns_bind_cap_hook \
              -Wl,--export=oe_ns_bind_teleport \
              -Wl,--export=oe_ns_unmount_bios \
              -Wl,--export=oe_ns_register_provider \
              -Wl,--export=oe_ns_clone \
              -Wl,--export=oe_ns_notify \
              -Wl,--export=oe_ns_path_valid \
              -Wl,--export=oe_ns_frame_encode \
              -Wl,--export=oe_ns_frame_decode \
              -Wl,--export=oe_ns_stream_encode \
              -Wl,--export=oe_ns_stream_decode \
              -Wl,--export=oe_ns_dispatch

# Phase P3 source manifests (BK-IR compiler, GDG-1, LocalOracle, BCL-1, native CLI)
P3_SYNTH_SRCS := src/synth/bkc.c src/synth/gdg.c src/synth/oracle_local.c
P3_BCL_SRCS   := src/cli/bcl1.c
P3_FS_SRCS    := $(P3_SYNTH_SRCS) $(P3_BCL_SRCS)
P3_HOST_SRCS  := src/cli/hal_posix.c src/cli/main_native.c
P3_SRCS       := $(P2_SRCS) $(P3_FS_SRCS)
P3_HDRS       := $(P2_HDRS) include/oe_bkc.h include/oe_gdg.h \
                 include/oe_oracle.h include/oe_bcl.h

P3_FS_NATIVE_OBJS := $(patsubst src/%.c,build/native/obj/%.o,$(P3_FS_SRCS))
P3_FS_ASAN_OBJS   := $(patsubst src/%.c,build/asan/obj/%.o,$(P3_FS_SRCS))
P3_FS_WASM_OBJS   := $(patsubst src/%.c,build/wasm/obj/%.o,$(P3_FS_SRCS))
P3_HOST_OBJS      := $(patsubst src/%.c,build/host/obj/%.o,$(P3_HOST_SRCS))

P3_NATIVE_OBJS := $(P2_NATIVE_OBJS) $(P3_FS_NATIVE_OBJS)
P3_ASAN_OBJS   := $(P2_ASAN_OBJS) $(P3_FS_ASAN_OBJS)
P3_WASM_OBJS   := $(P2_WASM_OBJS) $(P3_FS_WASM_OBJS)

# Full P1+P2+P3 linked WASM audit (strict: NO --allow-undefined, cap <= 131,072 B raw)
P3_WASM_EXPORTS := $(CORE_WASM_EXPORTS) \
                   -Wl,--export=oe_bkc_init \
                   -Wl,--export=oe_bkc_parse \
                   -Wl,--export=oe_bkc_emit_brom \
                   -Wl,--export=oe_bkc_compile \
                   -Wl,--export=oe_bkc_compile_faulted \
                   -Wl,--export=oe_bkc_apply_delta \
                   -Wl,--export=oe_bkc_apply_delta_ex \
                   -Wl,--export=oe_bkc_build_a7_fused \
                   -Wl,--export=oe_bkc_wrap_boe1 \
                   -Wl,--export=oe_bkc_encode_summary \
                   -Wl,--export=oe_bkc_decompile \
                   -Wl,--export=oe_bkc_estimate_tokens \
                   -Wl,--export=oe_gdg_init \
                   -Wl,--export=oe_gdg_bind_oracle \
                   -Wl,--export=oe_gdg_oracle_decide \
                   -Wl,--export=oe_gdg_oracle_emit_ir \
                   -Wl,--export=oe_gdg_cegar_run \
                   -Wl,--export=oe_gdg_emerge_swap \
                   -Wl,--export=oe_gdg_set_flow_bypass \
                   -Wl,--export=oe_gdg_egress_allowed \
                   -Wl,--export=oe_gdg_probation_tick \
                   -Wl,--export=oe_gdg_rollback_exact \
                   -Wl,--export=oe_bln1_log_init \
                   -Wl,--export=oe_bln1_append \
                   -Wl,--export=oe_bln1_verify_rec \
                   -Wl,--export=oe_bln1_log_verify \
                   -Wl,--export=oe_bln1_export \
                   -Wl,--export=oe_bln1_verify_chain \
                   -Wl,--export=oracle_decide \
                   -Wl,--export=oracle_emit_ir \
                   -Wl,--export=oe_local_oracle_vtable \
                   -Wl,--export=oe_local_oracle_get \
                   -Wl,--export=oe_local_oracle_emit_ex \
                   -Wl,--export=oe_oracle_estimate_tokens \
                   -Wl,--export=oe_flagship_emit_ev64 \
                   -Wl,--export=oe_fieldlab_cfl_ok \
                   -Wl,--export=oe_fieldlab_init \
                   -Wl,--export=oe_fieldlab_step \
                   -Wl,--export=oe_fieldlab_run \
                   -Wl,--export=oe_fieldlab_export_fb \
                   -Wl,--export=oe_flagship_run_f1 \
                   -Wl,--export=oe_flagship_run_f2 \
                   -Wl,--export=oe_flagship_run_f3 \
                   -Wl,--export=oe_flagship_run_f4 \
                   -Wl,--export=oe_flagship_run_f5 \
                   -Wl,--export=oe_flagship_run_all \
                   -Wl,--export=oe_bcl_parse \
                   -Wl,--export=oe_bcl_format_prompt \
                   -Wl,--export=oe_bcl_verb_name \
                   -Wl,--export=oe_bcl_alias_name \
                   -Wl,--export=oe_bcl_err_name \
                   -Wl,--export=oe_bcl_help_text

STRIP ?= strip

.PHONY: all native asan wasm lean check-p1 repro hygiene \
        native-p2 asan-p2 wasm-p2 check-p2 repro-p2 \
        cli native-p3 asan-p3 wasm-p3 check-p3 repro-p3 \
        html check-p4 repro-p4 clean

all: check-p1

# ── Native x86_64/host strict freestanding objects + test runner ────────────
build/native/obj/%.o: src/%.c $(P1_HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(NATIVE_CFLAGS) -c $< -o $@

build/native/test_p1: $(NATIVE_OBJS) tests/test_p1.c $(P1_HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(HOST_CFLAGS) tests/test_p1.c $(NATIVE_OBJS) -o $@

native: build/native/test_p1

# ── ASan + UBSan build (override with CC_ASAN=gcc if desired) ───────────────
build/asan/obj/%.o: src/%.c $(P1_HDRS)
	@mkdir -p $(dir $@)
	$(CC_ASAN) $(ASAN_FLAGS) $(ASAN_FS_CFLAGS) -c $< -o $@

build/asan/test_p1: $(ASAN_OBJS) tests/test_p1.c $(P1_HDRS)
	@mkdir -p $(dir $@)
	$(CC_ASAN) $(ASAN_FLAGS) -std=c17 -Iinclude $(ASAN_WARN_FLAGS) -D_POSIX_C_SOURCE=200809L tests/test_p1.c $(ASAN_OBJS) -o $@

asan: build/asan/test_p1

# ── WebAssembly wasm32 -nostdlib -Oz -flto (K1 + Sigma0 <= 24 KiB) ─────────
build/wasm/obj/%.o: src/%.c $(P1_HDRS)
	@mkdir -p $(dir $@)
	$(WASM_CC) $(WASM_CFLAGS) -c $< -o $@

build/sigma0.wasm: $(WASM_OBJS) $(SIGMA0_SRCS) $(P1_HDRS) Makefile
	@mkdir -p $(dir $@)
	$(WASM_BIN_ENV) $(WASM_CC) $(WASM_LDFLAGS) \
	  $(SIGMA0_EXPORTS) $(SIGMA0_SRCS) -o $@
	@ls -l $@

build/bsv_check.wasm: $(BSV_SRCS) $(P1_HDRS) Makefile
	@mkdir -p $(dir $@)
	$(WASM_BIN_ENV) $(WASM_CC) $(WASM_LDFLAGS) \
	  $(BSV_EXPORTS) $(BSV_SRCS) -o $@
	@ls -l $@

wasm: $(WASM_OBJS) build/sigma0.wasm build/bsv_check.wasm

# ── Lean 4 Mathlib-free proof spine & K2 differential oracle ────────────────
lean:
	cd lean && $(LAKE) build

# ── Full Phase P1 Exit Gates (K1, K2, Lean 0-sorry, Sigma0, Hygiene) ───────
hygiene:
	$(PYTHON) tests/run_p1_gates.py --mode hygiene

repro: wasm
	$(PYTHON) tests/run_p1_gates.py --mode repro

check-p1: native asan wasm lean
	$(PYTHON) tests/run_p1_gates.py --mode all

# ── Phase P2: Core Nucleus, B-ABI v1.0, K3 Size/ABI & K5 10^5 Fuzz Gates ───
$(P2_EXTRA_NATIVE_OBJS): build/native/obj/%.o: src/%.c $(P2_HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(NATIVE_CFLAGS) -c $< -o $@

build/native/test_p2_fuzz: $(P3_NATIVE_OBJS) tests/test_p2_fuzz.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(HOST_CFLAGS) tests/test_p2_fuzz.c $(P3_NATIVE_OBJS) -o $@

native-p2: build/native/test_p2_fuzz

$(P2_EXTRA_ASAN_OBJS): build/asan/obj/%.o: src/%.c $(P2_HDRS)
	@mkdir -p $(dir $@)
	$(CC_ASAN) $(ASAN_FLAGS) $(ASAN_FS_CFLAGS) -c $< -o $@

build/asan/test_p2_fuzz: $(P3_ASAN_OBJS) tests/test_p2_fuzz.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(CC_ASAN) $(ASAN_FLAGS) -std=c17 -Iinclude $(ASAN_WARN_FLAGS) -D_POSIX_C_SOURCE=200809L tests/test_p2_fuzz.c $(P3_ASAN_OBJS) -o $@

asan-p2: build/asan/test_p2_fuzz

$(P2_EXTRA_WASM_OBJS): build/wasm/obj/%.o: src/%.c $(P2_HDRS)
	@mkdir -p $(dir $@)
	$(WASM_CC) $(WASM_CFLAGS) -c $< -o $@

build/libbootstrap-core.wasm: $(P3_WASM_OBJS) $(P3_SRCS) $(P3_HDRS) Makefile
	@mkdir -p $(dir $@)
	$(WASM_BIN_ENV) $(WASM_CC) $(WASM_LDFLAGS) \
	  $(CORE_WASM_EXPORTS) $(P3_SRCS) -o $@
	@ls -l $@

build/clu_core.wasm: $(CLU_SRCS) $(P2_HDRS) Makefile
	@mkdir -p $(dir $@)
	$(WASM_BIN_ENV) $(WASM_CC) $(WASM_LDFLAGS) \
	  $(CLU_EXPORTS) $(CLU_SRCS) -o $@
	@ls -l $@

build/ns_9px.wasm: $(NS_SRCS) $(P2_HDRS) Makefile
	@mkdir -p $(dir $@)
	$(WASM_BIN_ENV) $(WASM_CC) $(WASM_LDFLAGS) \
	  $(NS_EXPORTS) $(NS_SRCS) -o $@
	@ls -l $@

wasm-p2: $(P2_WASM_OBJS) build/libbootstrap-core.wasm build/clu_core.wasm build/ns_9px.wasm

repro-p2: wasm-p2
	$(PYTHON) tests/run_p2_gates.py --mode repro

check-p2: native-p2 asan-p2 wasm-p2
	$(PYTHON) tests/run_p2_gates.py --mode all

# ── Phase P3: BK-IR, GDG-1, LocalOracle, BCL-1, Native CLI & F1..F5 Gates ──
# Hosted CLI objects live under build/host/obj/ so P1/P2 freestanding nm audits
# over build/native/obj/ remain 100% pure zero-libc.
$(P3_FS_NATIVE_OBJS): build/native/obj/%.o: src/%.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(NATIVE_CFLAGS) -c $< -o $@

$(P3_FS_ASAN_OBJS): build/asan/obj/%.o: src/%.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(CC_ASAN) $(ASAN_FLAGS) $(ASAN_FS_CFLAGS) -c $< -o $@

$(P3_FS_WASM_OBJS): build/wasm/obj/%.o: src/%.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(WASM_CC) $(WASM_CFLAGS) -c $< -o $@

$(P3_HOST_OBJS): build/host/obj/%.o: src/%.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(HOST_CFLAGS) -c $< -o $@

build/bin/bootstrap: $(P2_NATIVE_OBJS) $(P3_FS_NATIVE_OBJS) $(P3_HOST_OBJS) $(P3_HDRS) Makefile
	@mkdir -p $(dir $@)
	$(CC) $(P2_NATIVE_OBJS) $(P3_FS_NATIVE_OBJS) $(P3_HOST_OBJS) -o $@.unstripped
	$(STRIP) -s -o $@ $@.unstripped
	@rm -f $@.unstripped
	@ls -l $@

cli: build/bin/bootstrap

build/native/test_p3_flagships: $(P3_NATIVE_OBJS) tests/test_p3_flagships.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(HOST_CFLAGS) tests/test_p3_flagships.c $(P3_NATIVE_OBJS) -o $@

native-p3: build/bin/bootstrap build/native/test_p3_flagships

build/asan/test_p3_flagships: $(P3_ASAN_OBJS) tests/test_p3_flagships.c $(P3_HDRS)
	@mkdir -p $(dir $@)
	$(CC_ASAN) $(ASAN_FLAGS) -std=c17 -Iinclude $(ASAN_WARN_FLAGS) -D_POSIX_C_SOURCE=200809L tests/test_p3_flagships.c $(P3_ASAN_OBJS) -o $@

asan-p3: build/asan/test_p3_flagships

build/libbootstrap-p3.wasm: $(P3_WASM_OBJS) $(P3_SRCS) $(P3_HDRS) Makefile
	@mkdir -p $(dir $@)
	$(WASM_BIN_ENV) $(WASM_CC) $(WASM_LDFLAGS) \
	  $(P3_WASM_EXPORTS) $(P3_SRCS) -o $@
	@ls -l $@

wasm-p3: $(P3_WASM_OBJS) build/libbootstrap-core.wasm build/libbootstrap-p3.wasm

repro-p3: wasm-p3
	$(PYTHON) tests/run_p3_gates.py --mode repro

check-p3: cli native-p3 asan-p3 wasm-p3
	$(PYTHON) tests/run_p3_gates.py --mode all

# ── Phase P4: Single-HTML Browser OE, K4/K7 Audit & Parity Gates ───────────
WEB_SRCS := web/hal_browser.js web/rdc1_term.js web/rdc1_style.css \
            web/template.html web/pack.mjs

dist/bootstrap.html: build/libbootstrap-core.wasm $(WEB_SRCS) Makefile
	@mkdir -p $(dir $@)
	$(NODE) web/pack.mjs
	@ls -l $@

html: dist/bootstrap.html

check-p4: html
	$(NODE) tests/test_p4_html.mjs
	$(PYTHON) tests/test_p4_parity.py

repro-p4: build/libbootstrap-core.wasm $(WEB_SRCS) Makefile
	@mkdir -p dist
	@rm -f dist/bootstrap.html
	@SOURCE_DATE_EPOCH=0 LC_ALL=C $(NODE) web/pack.mjs
	@h1=$$(sha256sum dist/bootstrap.html | awk '{print $$1}'); \
	 rm -f dist/bootstrap.html; \
	 SOURCE_DATE_EPOCH=0 LC_ALL=C $(NODE) web/pack.mjs; \
	 h2=$$(sha256sum dist/bootstrap.html | awk '{print $$1}'); \
	 echo "repro-p4: run1=$$h1 run2=$$h2"; \
	 if [ "$$h1" != "$$h2" ]; then \
	   echo "[FAIL] repro-p4: dist/bootstrap.html SHA-256 mismatch!" >&2; \
	   exit 1; \
	 fi; \
	 echo "[PASS] repro-p4: bit-identical dist/bootstrap.html (sha256=$$h1)"

# ── Phase P5: Live Edge Proxy, K6 Token Density & G1-G7 Gates ──────────────
.PHONY: check-p5 check-all

check-p5:
	$(NODE) tests/test_k6_tokens.mjs
	$(NODE) tests/test_p5_edge_gates.mjs

# ── Phase v0.2: Dual Live-Bundle, Co-Design Gates & Reproducibility ────────
LIVE_SRCS := edge/template_live.html edge/pack_live.mjs edge/live_bridge.js \
             edge/codesign.mjs edge/oracle_client.mjs edge/byok_worker.js

.PHONY: html-live check-v2 repro-v2 check-v3

dist/bootstrap-live.html: build/libbootstrap-core.wasm $(WEB_SRCS) $(LIVE_SRCS) Makefile
	@mkdir -p $(dir $@)
	$(NODE) edge/pack_live.mjs
	@ls -l $@

html-live: dist/bootstrap-live.html

check-v2: html html-live
	$(NODE) tests/test_v2_codesign.mjs

check-v3: html html-live
	$(NODE) tests/test_v3_autonomic.mjs

repro-v2: build/libbootstrap-core.wasm $(WEB_SRCS) $(LIVE_SRCS) Makefile
	@mkdir -p dist
	@rm -f dist/bootstrap-live.html
	@SOURCE_DATE_EPOCH=0 LC_ALL=C $(NODE) edge/pack_live.mjs
	@h1=$$(sha256sum dist/bootstrap-live.html | awk '{print $$1}'); \
	 rm -f dist/bootstrap-live.html; \
	 SOURCE_DATE_EPOCH=0 LC_ALL=C $(NODE) edge/pack_live.mjs; \
	 h2=$$(sha256sum dist/bootstrap-live.html | awk '{print $$1}'); \
	 echo "repro-v2: run1=$$h1 run2=$$h2"; \
	 if [ "$$h1" != "$$h2" ]; then \
	   echo "[FAIL] repro-v2: dist/bootstrap-live.html SHA-256 mismatch!" >&2; \
	   exit 1; \
	 fi; \
	 echo "[PASS] repro-v2: bit-identical dist/bootstrap-live.html (sha256=$$h1)"

check-all:
	$(MAKE) check-p1
	$(MAKE) check-p2
	$(MAKE) check-p3
	$(MAKE) check-p4
	$(MAKE) check-p5
	$(MAKE) check-v2
	$(MAKE) check-v3
	$(MAKE) repro
	$(MAKE) repro-p2
	$(MAKE) repro-p3
	$(MAKE) repro-p4
	$(MAKE) repro-v2

clean:
	rm -rf build
