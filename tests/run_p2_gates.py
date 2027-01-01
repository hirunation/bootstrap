#!/usr/bin/env python3
"""
bootstrap v0.1 — Phase P2 Verification Referee (K3, K5, Hygiene, repro-p2)
Pure Python 3 stdlib. Zero external dependencies.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from typing import Iterable, List, Sequence, Tuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"

CAP_CORE_WASM_BYTES = 131072     # 128 KiB iron cap for libbootstrap-core.wasm
CAP_CLU_CORE_RAW_BYTES = 10240   # 10.0 KiB raw wasm32 -Oz cap (target <=8192 B)
CAP_CLU_CORE_GZ_BYTES = 6144     # 6.0 KiB gzip-9 wire cap
CAP_NS_9PX_RAW_BYTES = 11264     # 11.0 KiB raw wasm32 -Oz cap
CAP_NS_9PX_GZ_BYTES = 5632       # 5.5 KiB gzip-9 wire cap
CAP_IFACE_SEC_BYTES = 380        # IMPORT + EXPORT section byte sum ceiling
CAP_PRADIX_FORK_US = 15.0        # P-Radix fork latency ceiling (microseconds)
REQ_FUZZ_STEPS = 100000          # K5 mandatory deterministic PRNG steps

EXPECTED_CORE_IMPORTS = {
    ("env", "memory", "memory"),
    ("b", "oe_ring_kick", "function"),
    ("b", "oe_host_clock", "function"),
    ("b", "oe_host_entropy", "function"),
    ("b", "oe_host_log_trap", "function"),
    ("b", "oe_host_wait", "function"),
    ("b", "oe_host_net_io", "function"),
    ("b", "oe_host_persist_io", "function"),
    ("b", "oe_host_synth_rpc", "function"),
    ("b", "oe_host_present", "function"),
    ("b", "oe_host_submod", "function"),
}

EXPECTED_CORE_EXPORTS = {
    "oe_boot",
    "oe_step",
    "oe_ns_call",
    "oe_ring_poll",
    "oe_snap_export",
    "oe_snap_import",
    "oe_arena_ctl",
}

WASI_SDK_DEFAULT = pathlib.Path("/home/nahiru/wasi-sdk-32.0-x86_64-linux")
NODE_CANDIDATES = [
    pathlib.Path("/home/nahiru/.nvm/versions/node/v20.16.0/bin/node"),
    pathlib.Path("node"),
]

# Encoded hygiene patterns (word-boundary flag, base64 pattern)
_FORBIDDEN_B64: Sequence[Tuple[bool, str]] = (
    (False, "bm9lbWE="),
    (False, "c292ZXJlaWdu"),
    (False, "c292cm9vdA=="),
    (False, "ZXZvbHV0aW9u"),
    (False, "dGhpbmtpbmcgZmFybQ=="),
    (False, "ZGVzay9mYXJt"),
    (True, "cjItZDA="),
    (True, "c2Nhcg=="),
    (False, "ZGFlbW9u"),
    (True, "UygwWzEtOV18MVswLTldfDIwKQ=="),
)

_FORBIDDEN_RE = [
    re.compile(
        (r"\b" + pat + r"\b") if is_word else pat,
        re.IGNORECASE,
    )
    for is_word, b64 in _FORBIDDEN_B64
    for pat in [base64.b64decode(b64).decode("ascii")]
]

_HYGIENE_DIRS = ("include", "src", "lean", "web", "edge", "tests", "docs")
_HYGIENE_ROOT_FILES = ("Makefile", "README.md")
_TEXT_EXTS = {
    ".c", ".h", ".lean", ".js", ".mjs", ".ts", ".py", ".sh", ".md", ".html",
    ".css", ".json", ".toml", ".yaml", ".yml", "",
}

_FREESTANDING_DIRS = ("src/crypto", "src/core", "src/vm", "src/bios", "src/synth", "src/wasm")
_BANNED_LIBC_RE = re.compile(
    r"\b(?:malloc|calloc|realloc|free|printf|fprintf|sprintf|snprintf|puts|fopen|exit|abort)\s*\("
)
_BANNED_TYPE_RE = re.compile(r"\b(?:float|double|__int128|__uint128_t|__int128_t)\b")
_BANNED_INC_RE = re.compile(
    r"#\s*include\s*<\s*(?:stdio|stdlib|string|math|time|unistd|fcntl|pthread|errno|assert)\.h\s*>"
)

_BANNED_WASM_TOKENS = (
    "__multi3", "__udivti3", "__divti3", "__umodti3", "__modti3",
    "wasi_", "__float", "__fix",
)
# Exclude LLVM disassembler alias "f32.select" for polymorphic opcode 0x1b
_BANNED_WASM_OPCODE_RE = re.compile(r"\b(?:f32\.(?!select\b)|f64\.)[a-z0-9_]+\b")


def _strip_c_comments(src: str) -> str:
    """Strip C /* */ and // comments while preserving newlines."""
    out: List[str] = []
    i = 0
    n = len(src)
    in_str: str | None = None
    while i < n:
        ch = src[i]
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _iter_public_files() -> Iterable[pathlib.Path]:
    for name in _HYGIENE_ROOT_FILES:
        p = ROOT / name
        if p.is_file():
            yield p
    for dname in _HYGIENE_DIRS:
        base = ROOT / dname
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [
                d for d in sorted(dirnames)
                if d not in (".lake", ".git", "__pycache__", "build", "node_modules")
            ]
            for fn in sorted(filenames):
                p = pathlib.Path(dirpath) / fn
                if p.suffix.lower() in _TEXT_EXTS:
                    yield p


def _find_tool(preferred: Sequence[pathlib.Path | str]) -> str:
    for item in preferred:
        p = pathlib.Path(item)
        if p.is_absolute() and p.is_file() and os.access(p, os.X_OK):
            return str(p)
        found = shutil.which(str(item))
        if found:
            return found
    raise FileNotFoundError(f"Tool not found among: {preferred}")


def _find_objdump() -> str:
    wasi = pathlib.Path(os.environ.get("WASI_SDK", str(WASI_SDK_DEFAULT)))
    return _find_tool([wasi / "bin" / "llvm-objdump", "llvm-objdump"])


def _find_node() -> str | None:
    for cand in NODE_CANDIDATES:
        if cand.is_absolute() and cand.is_file():
            return str(cand)
        found = shutil.which(str(cand))
        if found:
            return found
    return None


def _run(cmd: Sequence[str], *, cwd: pathlib.Path | None = None,
         env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)


def _pass(msg: str) -> None:
    print(f"[PASS] {msg}")


def _read_uleb128(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if pos >= end:
            raise ValueError("truncated LEB128")
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("LEB128 overflow")


def _read_name(data: bytes, pos: int, end: int) -> Tuple[str, int]:
    n, pos = _read_uleb128(data, pos, end)
    if pos + n > end:
        raise ValueError("truncated UTF-8 name")
    return data[pos:pos + n].decode("utf-8"), pos + n


def _parse_wasm_sections(data: bytes) -> List[Tuple[int, str, int, int, bytes]]:
    """Return list of (id, name, framed_len, body_len, body_bytes)."""
    names = {
        0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
        5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
        10: "code", 11: "data", 12: "datacount",
    }
    if len(data) < 8 or data[:4] != b"\x00asm" or data[4:8] != b"\x01\x00\x00\x00":
        raise ValueError("invalid WASM header")
    out: List[Tuple[int, str, int, int, bytes]] = []
    pos = 8
    n = len(data)
    while pos < n:
        sec_start = pos
        sec_id = data[pos]
        pos += 1
        sec_len, pos = _read_uleb128(data, pos, n)
        if pos + sec_len > n:
            raise ValueError("truncated WASM section body")
        body = data[pos:pos + sec_len]
        pos += sec_len
        out.append((sec_id, names.get(sec_id, f"sec{sec_id}"), pos - sec_start, sec_len, body))
    return out


def _parse_wasm_imports_detail(body: bytes) -> List[Tuple[str, str, str, bool]]:
    """Parse WASM import section body into (mod, name, kind, is_shared)."""
    pos = 0
    end = len(body)
    count, pos = _read_uleb128(body, pos, end)
    out: List[Tuple[str, str, str, bool]] = []
    for _ in range(count):
        mod, pos = _read_name(body, pos, end)
        name, pos = _read_name(body, pos, end)
        if pos >= end:
            raise ValueError("truncated import desc")
        desc = body[pos]
        pos += 1
        if desc == 0x00:
            _type_idx, pos = _read_uleb128(body, pos, end)
            out.append((mod, name, "function", False))
        elif desc == 0x01:
            if pos >= end:
                raise ValueError("truncated table elemtype")
            pos += 1
            if pos >= end:
                raise ValueError("truncated table limits")
            flags = body[pos]
            pos += 1
            _min, pos = _read_uleb128(body, pos, end)
            if flags & 0x01:
                _max, pos = _read_uleb128(body, pos, end)
            out.append((mod, name, "table", False))
        elif desc == 0x02:
            if pos >= end:
                raise ValueError("truncated memory limits")
            flags = body[pos]
            pos += 1
            _min, pos = _read_uleb128(body, pos, end)
            if flags & 0x01:
                _max, pos = _read_uleb128(body, pos, end)
            is_shared = (flags & 0x02) != 0
            out.append((mod, name, "memory", is_shared))
        elif desc == 0x03:
            if pos + 2 > end:
                raise ValueError("truncated global desc")
            pos += 2
            out.append((mod, name, "global", False))
        else:
            raise ValueError(f"unknown import kind 0x{desc:02x}")
    if pos != end:
        raise ValueError("trailing bytes in import section")
    return out


def _parse_wasm_exports_detail(body: bytes) -> List[Tuple[str, str]]:
    kind_names = {0x00: "function", 0x01: "table", 0x02: "memory", 0x03: "global"}
    pos = 0
    end = len(body)
    count, pos = _read_uleb128(body, pos, end)
    out: List[Tuple[str, str]] = []
    for _ in range(count):
        name, pos = _read_name(body, pos, end)
        if pos >= end:
            raise ValueError("truncated export desc")
        desc = body[pos]
        pos += 1
        _idx, pos = _read_uleb128(body, pos, end)
        out.append((name, kind_names.get(desc, f"kind{desc}")))
    if pos != end:
        raise ValueError("trailing bytes in export section")
    return out


def _asan_cmd(binary: pathlib.Path, extra: Sequence[str] = ()) -> List[str]:
    """Use setarch -R on x86_64 Linux to avoid LLVM 14 ASan shadow collision."""
    setarch = shutil.which("setarch")
    if setarch and os.uname().machine == "x86_64":
        return [setarch, "x86_64", "-R", str(binary), *extra]
    return [str(binary), *extra]


def check_hygiene() -> bool:
    ok = True
    checked_files = 0
    for p in _iter_public_files():
        try:
            data = p.read_bytes()
        except OSError as exc:
            _fail(f"hygiene: unreadable {p}: {exc}")
            ok = False
            continue
        if b"\x00" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        checked_files += 1
        rel = p.relative_to(ROOT).as_posix()

        for lineno, line in enumerate(text.splitlines(), 1):
            for rx in _FORBIDDEN_RE:
                m = rx.search(line)
                if m:
                    _fail(f"hygiene: forbidden term in {rel}:{lineno}: matched len={len(m.group(0))}")
                    ok = False

        if p.suffix in (".c", ".h"):
            if text and not text.endswith("\n"):
                _fail(f"hygiene: missing trailing newline in {rel}")
                ok = False
            if b"\r\n" in data:
                _fail(f"hygiene: CRLF line ending in {rel}")
                ok = False

    fs_files = 0
    for rel_dir in _FREESTANDING_DIRS:
        base = ROOT / rel_dir
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.c")):
            fs_files += 1
            rel = p.relative_to(ROOT).as_posix()
            stripped = _strip_c_comments(p.read_text(encoding="utf-8"))
            stripped_nonstr = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
            for rx, label in (
                (_BANNED_INC_RE, "hosted libc header include"),
                (_BANNED_LIBC_RE, "hosted libc call"),
                (_BANNED_TYPE_RE, "forbidden float/__int128 type"),
            ):
                m = rx.search(stripped_nonstr)
                if m:
                    _fail(f"freestanding: {label} in {rel}: {m.group(0)!r}")
                    ok = False

    if ok:
        _pass(f"hygiene: 0 forbidden terms across {checked_files} files; {fs_files} freestanding C17 files clean")
    return ok


def _audit_wasm_common(path: pathlib.Path, label: str, cap_raw: int,
                       cap_gz: int | None = None) -> Tuple[bool, List[Tuple[int, str, int, int, bytes]], List[Tuple[str, str, str, bool]], List[Tuple[str, str]]]:
    if not path.is_file():
        _fail(f"wasm[{label}]: missing {path.relative_to(ROOT)}")
        return False, [], [], []
    raw = path.read_bytes()
    size = len(raw)
    gz_size = len(gzip.compress(raw, compresslevel=9, mtime=0))
    sha = hashlib.sha256(raw).hexdigest()
    ok = True

    try:
        sections = _parse_wasm_sections(raw)
    except ValueError as exc:
        _fail(f"wasm[{label}]: {exc}")
        return False, [], [], []

    imp_detail: List[Tuple[str, str, str, bool]] = []
    exp_detail: List[Tuple[str, str]] = []
    try:
        for sec_id, _name, _flen, _blen, body in sections:
            if sec_id == 2:
                imp_detail = _parse_wasm_imports_detail(body)
            elif sec_id == 7:
                exp_detail = _parse_wasm_exports_detail(body)
    except ValueError as exc:
        _fail(f"wasm[{label}]: section parse error: {exc}")
        return False, sections, [], []

    sec_summary = ", ".join(f"{n}={bl}B" for _, n, _, bl, _ in sections)
    if size > cap_raw:
        _fail(f"wasm[{label}]: {size} B exceeds raw cap {cap_raw} B (+{size - cap_raw} B)")
        ok = False
    if cap_gz is not None and gz_size > cap_gz:
        _fail(f"wasm[{label}]: {gz_size} B gz exceeds wire cap {cap_gz} B (+{gz_size - cap_gz} B)")
        ok = False
    if size < 64:
        _fail(f"wasm[{label}]: suspiciously tiny ({size} B)")
        ok = False

    # Disassembly checks: zero float instructions, zero banned helper tokens
    objdump = _find_objdump()
    res_d = _run([objdump, "-d", str(path)])
    if res_d.returncode != 0:
        _fail(f"wasm[{label}]: llvm-objdump -d failed: {res_d.stderr.strip()}")
        return False, sections, imp_detail, exp_detail
    m_fp = _BANNED_WASM_OPCODE_RE.search(res_d.stdout)
    if m_fp:
        _fail(f"wasm[{label}]: forbidden float WASM instruction {m_fp.group(0)!r}")
        ok = False
    for bad in _BANNED_WASM_TOKENS:
        if bad in res_d.stdout:
            _fail(f"wasm[{label}]: banned token {bad!r} in disassembly")
            ok = False

    # Check binary memory imports are never shared
    for mod, name, kind, is_shared in imp_detail:
        if kind == "memory" and is_shared:
            _fail(f"wasm[{label}]: memory import {mod}.{name} must be non-shared")
            ok = False
        for bad in _BANNED_WASM_TOKENS:
            if bad in mod or bad in name:
                _fail(f"wasm[{label}]: banned import {mod}.{name}")
                ok = False

    # Node 20 WebAssembly.validate check
    node = _find_node()
    if node is None:
        _fail(f"wasm[{label}]: Node 20 not found for WebAssembly.validate")
        ok = False
    else:
        js = (
            "const fs=require('fs');"
            "const b=fs.readFileSync(process.argv[1]);"
            "if(!WebAssembly.validate(b)){console.error('validate=false');process.exit(1);}"
            "const m=new WebAssembly.Module(b);"
            "const imps=WebAssembly.Module.imports(m);"
            "const exps=WebAssembly.Module.exports(m);"
            "console.log(JSON.stringify({valid:true,imps,exps}));"
        )
        res_n = _run([node, "-e", js, str(path)])
        if res_n.returncode != 0:
            _fail(f"wasm[{label}]: Node WebAssembly.validate failed: {res_n.stderr.strip()}")
            ok = False
        else:
            info = json.loads(res_n.stdout.strip())
            if info.get("valid") is not True:
                _fail(f"wasm[{label}]: Node WebAssembly.validate !== true")
                ok = False
            n_imps = info.get("imps", [])
            n_exps = info.get("exps", [])
            print(f"       node-wasm[{label}]: validate=true imps={len(n_imps)} exps={len(n_exps)}")

    gz_note = ""
    if cap_gz is not None:
        gz_note = f" (cap {cap_gz} B, headroom {cap_gz - gz_size} B)"
    print(f"       wasm[{label}]: {size} B raw ({gz_size} B gz{gz_note}), raw cap {cap_raw} B "
          f"(headroom {cap_raw - size} B), sha256={sha[:16]}")
    print(f"       sections[{label}]: {sec_summary}")
    return ok, sections, imp_detail, exp_detail


def check_k3() -> bool:
    ok = True

    core_path = BUILD / "libbootstrap-core.wasm"
    core_ok, core_secs, core_imps, core_exps = _audit_wasm_common(
        core_path, "libbootstrap-core", CAP_CORE_WASM_BYTES
    )
    ok = core_ok and ok

    if core_secs:
        imp_body = sum(bl for sid, _, _, bl, _ in core_secs if sid == 2)
        exp_body = sum(bl for sid, _, _, bl, _ in core_secs if sid == 7)
        imp_framed = sum(fl for sid, _, fl, _, _ in core_secs if sid == 2)
        exp_framed = sum(fl for sid, _, fl, _, _ in core_secs if sid == 7)
        iface_body = imp_body + exp_body
        iface_framed = imp_framed + exp_framed
        print(f"       iface[libbootstrap-core]: IMPORT={imp_body}B EXPORT={exp_body}B "
              f"sum={iface_body}B (framed={iface_framed}B, cap<{CAP_IFACE_SEC_BYTES}B)")
        if iface_body >= CAP_IFACE_SEC_BYTES:
            _fail(f"k3: IMPORT+EXPORT body {iface_body} B >= {CAP_IFACE_SEC_BYTES} B")
            ok = False

        imp_set = {(m, n, k) for m, n, k, _ in core_imps}
        if len(core_imps) != len(EXPECTED_CORE_IMPORTS) or imp_set != EXPECTED_CORE_IMPORTS:
            missing = sorted(EXPECTED_CORE_IMPORTS - imp_set)
            extra = sorted(imp_set - EXPECTED_CORE_IMPORTS)
            _fail(f"k3: libbootstrap-core imports mismatch: count={len(core_imps)} "
                  f"missing={missing} extra={extra}")
            ok = False

        exp_names = [n for n, _ in core_exps]
        exp_set = set(exp_names)
        if len(exp_names) != len(EXPECTED_CORE_EXPORTS) or exp_set != EXPECTED_CORE_EXPORTS:
            missing_e = sorted(EXPECTED_CORE_EXPORTS - exp_set)
            extra_e = sorted(exp_set - EXPECTED_CORE_EXPORTS)
            _fail(f"k3: libbootstrap-core exports mismatch: count={len(exp_names)} "
                  f"missing={missing_e} extra={extra_e}")
            ok = False
        for ename, ekind in core_exps:
            if ekind != "function":
                _fail(f"k3: export {ename} expected function, got {ekind}")
                ok = False

        # Ensure defined memory is not accidentally exported or duplicated
        mem_secs = [bl for sid, _, _, bl, _ in core_secs if sid == 5]
        if mem_secs:
            _fail("k3: libbootstrap-core must use --import-memory only (found memory section)")
            ok = False

        if core_ok and imp_set == EXPECTED_CORE_IMPORTS and exp_set == EXPECTED_CORE_EXPORTS and iface_body < CAP_IFACE_SEC_BYTES:
            _pass("k3[libbootstrap-core]: <=128KiB, 1 non-shared env.memory, exact 10 b.* imports, "
                  "exact 7 exports, 0 banned symbols/floats")

    # Standalone module-size audits (dual-metric raw + gzip-9 wire caps)
    clu_path = BUILD / "clu_core.wasm"
    clu_ok, _, _, clu_exps = _audit_wasm_common(
        clu_path, "clu_core", CAP_CLU_CORE_RAW_BYTES, CAP_CLU_CORE_GZ_BYTES
    )
    if clu_ok and clu_exps:
        clu_raw = clu_path.stat().st_size
        clu_gz = len(gzip.compress(clu_path.read_bytes(), compresslevel=9, mtime=0))
        note = " (<=8192B raw target met!)" if clu_raw <= 8192 else ""
        _pass(f"k3[clu_core]: {clu_raw} B <= {CAP_CLU_CORE_RAW_BYTES} B raw, "
              f"{clu_gz} B <= {CAP_CLU_CORE_GZ_BYTES} B gz, {len(clu_exps)} exports{note}")
    elif clu_ok and not clu_exps:
        _fail("k3[clu_core]: 0 exports")
        clu_ok = False
    ok = clu_ok and ok

    ns_path = BUILD / "ns_9px.wasm"
    ns_ok, _, _, ns_exps = _audit_wasm_common(
        ns_path, "ns_9px", CAP_NS_9PX_RAW_BYTES, CAP_NS_9PX_GZ_BYTES
    )
    if ns_ok and ns_exps:
        ns_raw = ns_path.stat().st_size
        ns_gz = len(gzip.compress(ns_path.read_bytes(), compresslevel=9, mtime=0))
        _pass(f"k3[ns_9px]: {ns_raw} B <= {CAP_NS_9PX_RAW_BYTES} B raw, "
              f"{ns_gz} B <= {CAP_NS_9PX_GZ_BYTES} B gz, {len(ns_exps)} exports")
    elif ns_ok and not ns_exps:
        _fail("k3[ns_9px]: 0 exports")
        ns_ok = False
    ok = ns_ok and ok

    # Verify zero hosted-libc undefined symbols in freestanding native objects
    nm = shutil.which("llvm-nm") or shutil.which("nm")
    obj_dir = BUILD / "native" / "obj"
    if nm and obj_dir.is_dir():
        banned_undef = {
            "malloc", "calloc", "realloc", "free", "printf", "fprintf",
            "sprintf", "snprintf", "puts", "fopen", "exit", "abort", "strlen",
        }
        for obj in sorted(obj_dir.rglob("*.o")):
            res = _run([nm, "-u", str(obj)])
            if res.returncode != 0:
                continue
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if not parts:
                    continue
                sym = parts[-1].lstrip("_")
                if sym in banned_undef:
                    _fail(f"k3: banned libc symbol {parts[-1]} in {obj.relative_to(ROOT)}")
                    ok = False

    if ok:
        _pass("k3: all P2 WASM ABI, section-budget, non-shared memory & freestanding checks passed")
    return ok


def _parse_fuzz_metrics(stdout: str) -> Tuple[int | None, float | None]:
    steps = None
    fork_us = None
    m_steps = re.search(r"\bfuzz_steps=(\d+)\b", stdout)
    if m_steps:
        steps = int(m_steps.group(1))
    m_fork = re.search(r"\bpradix_fork_us=([0-9]+(?:\.[0-9]+)?)\b", stdout)
    if m_fork:
        fork_us = float(m_fork.group(1))
    return steps, fork_us


def check_k5() -> bool:
    ok = True
    native_bin = BUILD / "native" / "test_p2_fuzz"
    asan_bin = BUILD / "asan" / "test_p2_fuzz"
    if not native_bin.is_file():
        _fail("k5: build/native/test_p2_fuzz missing")
        return False

    t0 = time.monotonic()
    rn = _run([str(native_bin)], cwd=ROOT)
    ms_n = (time.monotonic() - t0) * 1000.0
    if rn.stdout.strip():
        for line in rn.stdout.strip().splitlines():
            print(f"       {line}")
    if rn.returncode != 0:
        _fail(f"k5[native]: failed rc={rn.returncode}: {rn.stderr.strip()}")
        ok = False
    else:
        steps, fork_us = _parse_fuzz_metrics(rn.stdout)
        if steps is None or steps < REQ_FUZZ_STEPS:
            _fail(f"k5[native]: fuzz_steps={steps} < required {REQ_FUZZ_STEPS}")
            ok = False
        elif fork_us is None or fork_us >= CAP_PRADIX_FORK_US:
            _fail(f"k5[native]: pradix_fork_us={fork_us} >= {CAP_PRADIX_FORK_US} us")
            ok = False
        else:
            _pass(f"k5[native]: {steps} steps, P-Radix fork {fork_us:.3f} us < {CAP_PRADIX_FORK_US:.1f} us ({ms_n:.1f} ms)")

    if not asan_bin.is_file():
        _fail("k5: build/asan/test_p2_fuzz missing")
        return False
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    t1 = time.monotonic()
    ra = _run(_asan_cmd(asan_bin), cwd=ROOT, env=env)
    ms_a = (time.monotonic() - t1) * 1000.0
    if ra.returncode != 0:
        _fail(f"k5[asan+ubsan]: failed rc={ra.returncode}:\n{ra.stderr.strip()}\n{ra.stdout.strip()}")
        ok = False
    else:
        steps_a, _fork_a = _parse_fuzz_metrics(ra.stdout)
        if steps_a is None or steps_a < REQ_FUZZ_STEPS:
            _fail(f"k5[asan+ubsan]: fuzz_steps={steps_a} < required {REQ_FUZZ_STEPS}")
            ok = False
        else:
            _pass(f"k5[asan+ubsan]: {steps_a} steps clean, 0 UB/leaks/ASan errors ({ms_a:.1f} ms)")
    return ok


def check_repro_p2() -> bool:
    core_path = BUILD / "libbootstrap-core.wasm"
    clu_path = BUILD / "clu_core.wasm"
    ns_path = BUILD / "ns_9px.wasm"
    for p in (core_path, clu_path, ns_path):
        if not p.is_file():
            _fail(f"repro-p2: missing {p.relative_to(ROOT)} (run make wasm-p2 first)")
            return False

    h1 = {
        "core": hashlib.sha256(core_path.read_bytes()).hexdigest(),
        "clu": hashlib.sha256(clu_path.read_bytes()).hexdigest(),
        "ns": hashlib.sha256(ns_path.read_bytes()).hexdigest(),
    }

    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = "0"
    env["LC_ALL"] = "C"
    r1 = _run(["make", "-B", "wasm-p2"], cwd=ROOT, env=env)
    if r1.returncode != 0:
        _fail(f"repro-p2: rebuild failed:\n{r1.stderr}\n{r1.stdout}")
        return False

    h2 = {
        "core": hashlib.sha256(core_path.read_bytes()).hexdigest(),
        "clu": hashlib.sha256(clu_path.read_bytes()).hexdigest(),
        "ns": hashlib.sha256(ns_path.read_bytes()).hexdigest(),
    }
    ok = (h1 == h2)
    if ok:
        _pass(f"repro-p2: deterministic SOURCE_DATE_EPOCH=0 rebuild matches "
              f"(core={h1['core'][:16]}, clu={h1['clu'][:16]}, ns={h1['ns'][:16]})")
    else:
        _fail(f"repro-p2: non-deterministic wasm! {h1} != {h2}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="bootstrap v0.1 Phase P2 verification harness")
    ap.add_argument(
        "--mode",
        choices=("all", "hygiene", "k3", "k5", "repro"),
        default="all",
    )
    args = ap.parse_args()

    results: List[Tuple[str, bool]] = []
    if args.mode in ("all", "hygiene"):
        results.append(("hygiene", check_hygiene()))
    if args.mode in ("all", "k3"):
        results.append(("k3", check_k3()))
    if args.mode in ("all", "k5"):
        results.append(("k5", check_k5()))
    if args.mode == "repro":
        results.append(("repro-p2", check_repro_p2()))

    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    print(f"=== P2 GATES: {passed}/{total} passed ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
