# bootstrap v0.1 — Deterministic Dual-Target Build System (Phase P1)
# Usage: make [native | asan | wasm | lean | check-p1 | repro | clean]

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

.PHONY: all native asan wasm lean check-p1 repro hygiene clean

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

clean:
	rm -rf build
