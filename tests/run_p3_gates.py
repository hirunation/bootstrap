#!/usr/bin/env python3
"""
bootstrap v0.1 — Phase P3 Verification Referee (CLI, F1..F5, WASM, Hygiene, repro-p3)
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

CAP_CLI_BYTES = 512000           # < 512,000 B (500 KiB) stripped native CLI
CAP_CORE_WASM_BYTES = 131072     # <= 128 KiB raw libbootstrap-core.wasm
CAP_P3_WASM_BYTES = 131072       # <= 128 KiB raw libbootstrap-p3.wasm (P1+P2+P3)
CAP_IFACE_SEC_BYTES = 380        # libbootstrap-core.wasm IMPORT+EXPORT ceiling
CAP_F1_REJECT_US = 5000.0        # F1 bsv_cert_check reject <= 5 ms
CAP_F1_REPAIR_TOK = 60           # F1 repair delta <= 60 tokens
MIN_BKC_RATIO_X100 = 350         # >= 3.50x compact vs verbose JSON
MIN_F3_GAS_RATIO_X100 = 300      # >= 3.00x fused vs unfused CLU gas cut
MIN_BCL_FUZZ_STEPS = 1000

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

REQUIRED_P3_EXPORTS = EXPECTED_CORE_EXPORTS | {
    "oe_bkc_compile",
    "oe_bkc_compile_faulted",
    "oe_bkc_apply_delta",
    "oe_bkc_build_a7_fused",
    "oe_gdg_init",
    "oe_gdg_cegar_run",
    "oe_gdg_emerge_swap",
    "oe_bln1_log_verify",
    "oracle_decide",
    "oracle_emit_ir",
    "oe_local_oracle_vtable",
    "oe_fieldlab_cfl_ok",
    "oe_fieldlab_step",
    "oe_flagship_run_f1",
    "oe_flagship_run_f2",
    "oe_flagship_run_f3",
    "oe_flagship_run_f4",
    "oe_flagship_run_f5",
    "oe_flagship_run_all",
    "oe_bcl_parse",
    "oe_bcl_format_prompt",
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
_FREESTANDING_EXTRA_FILES = ("src/cli/bcl1.c",)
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
# Exclude LLVM 22's disassembler alias "f32.select" for polymorphic opcode 0x1b
_BANNED_WASM_OPCODE_RE = re.compile(r"\b(?:f32\.(?!select\b)|f64\.)[a-z0-9_]+\b")


def _strip_c_comments(src: str) -> str:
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
            if pos + 2 > end:
                raise ValueError("truncated table limits")
            pos += 1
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

    fs_candidates: List[pathlib.Path] = []
    for rel_dir in _FREESTANDING_DIRS:
        base = ROOT / rel_dir
        if base.is_dir():
            fs_candidates.extend(sorted(base.rglob("*.c")))
    for rel_file in _FREESTANDING_EXTRA_FILES:
        fp = ROOT / rel_file
        if fp.is_file():
            fs_candidates.append(fp)

    for p in fs_candidates:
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
        _pass(f"hygiene: 0 forbidden terms across {checked_files} files; "
              f"{len(fs_candidates)} freestanding C17 files clean")
    return ok


def check_cli() -> bool:
    ok = True
    cli_bin = BUILD / "bin" / "bootstrap"
    if not cli_bin.is_file():
        _fail(f"cli: missing {cli_bin.relative_to(ROOT)}")
        return False

    size = cli_bin.stat().st_size
    if size >= CAP_CLI_BYTES:
        _fail(f"cli: stripped size {size} B >= {CAP_CLI_BYTES} B (+{size - CAP_CLI_BYTES} B)")
        ok = False
    else:
        _pass(f"cli[size]: {size} B < {CAP_CLI_BYTES} B (headroom {CAP_CLI_BYTES - size} B)")

    # --boot-report-json smoke + JSON validity
    r_boot = _run([str(cli_bin), "--boot-report-json"], cwd=ROOT)
    if r_boot.returncode != 0:
        _fail(f"cli[--boot-report-json]: rc={r_boot.returncode}: {r_boot.stderr.strip()}")
        ok = False
    else:
        try:
            doc = json.loads(r_boot.stdout)
        except json.JSONDecodeError as exc:
            _fail(f"cli[--boot-report-json]: invalid JSON: {exc}\n{r_boot.stdout[:400]}")
            ok = False
        else:
            status_ok = doc.get("status", None) == 0
            bc_ok = doc.get("boot_count", None) == 1
            pcr_ok = isinstance(doc.get("pcr"), list) and len(doc.get("pcr", [])) == 7
            pcr7_ok = isinstance(doc.get("pcr7"), str) and len(doc.get("pcr7", "")) == 64
            if not (status_ok and bc_ok and pcr_ok and pcr7_ok):
                _fail(f"cli[--boot-report-json]: unexpected fields: status_ok={status_ok} "
                      f"boot_count={doc.get('boot_count')} pcr_len={len(doc.get('pcr', [])) if isinstance(doc.get('pcr'), list) else None} "
                      f"pcr7_ok={pcr7_ok}")
                ok = False
            else:
                _pass(f"cli[--boot-report-json]: valid JSON, status=0, boot_count=1, PCR[0..6]+PCR[7]")

    # --demo all offline flagship smoke
    t0 = time.monotonic()
    r_demo = _run([str(cli_bin), "--demo", "all"], cwd=ROOT)
    demo_ms = (time.monotonic() - t0) * 1000.0
    if r_demo.returncode != 0:
        _fail(f"cli[--demo all]: rc={r_demo.returncode}: {r_demo.stderr.strip()}\n{r_demo.stdout.strip()}")
        ok = False
    else:
        combined = r_demo.stdout + "\n" + r_demo.stderr
        missing = [tag for tag in ("F1", "F2", "F3", "F4", "F5") if tag not in combined]
        if missing:
            _fail(f"cli[--demo all]: output missing flagship tags: {missing}")
            ok = False
        else:
            for line in r_demo.stdout.strip().splitlines()[:8]:
                print(f"       {line}")
            _pass(f"cli[--demo all]: F1..F5 passed in {demo_ms:.1f} ms")
    return ok


def _audit_wasm_common(path: pathlib.Path, label: str, cap_raw: int) -> Tuple[
    bool,
    List[Tuple[int, str, int, int, bytes]],
    List[Tuple[str, str, str, bool]],
    List[Tuple[str, str]],
]:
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
    if size < 64:
        _fail(f"wasm[{label}]: suspiciously tiny ({size} B)")
        ok = False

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

    for mod, name, kind, is_shared in imp_detail:
        if kind == "memory" and is_shared:
            _fail(f"wasm[{label}]: memory import {mod}.{name} must be non-shared")
            ok = False
        for bad in _BANNED_WASM_TOKENS:
            if bad in mod or bad in name:
                _fail(f"wasm[{label}]: banned import {mod}.{name}")
                ok = False

    mem_secs = [bl for sid, _, _, bl, _ in sections if sid == 5]
    if mem_secs:
        _fail(f"wasm[{label}]: must use --import-memory only (found memory section)")
        ok = False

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
            "console.log(JSON.stringify({valid:true,imps:WebAssembly.Module.imports(m).length,"
            "exps:WebAssembly.Module.exports(m).length}));"
        )
        res_n = _run([node, "-e", js, str(path)])
        if res_n.returncode != 0:
            _fail(f"wasm[{label}]: Node WebAssembly.validate failed: {res_n.stderr.strip()}")
            ok = False
        else:
            info = json.loads(res_n.stdout.strip())
            print(f"       node-wasm[{label}]: validate={info.get('valid')} "
                  f"imps={info.get('imps')} exps={info.get('exps')}")

    print(f"       wasm[{label}]: {size} B raw ({gz_size} B gz), cap {cap_raw} B "
          f"(headroom {cap_raw - size} B), sha256={sha[:16]}")
    print(f"       sections[{label}]: {sec_summary}")
    return ok, sections, imp_detail, exp_detail


def check_wasm() -> bool:
    ok = True

    # 1. libbootstrap-core.wasm (strict B-ABI v1.0 unchanged)
    core_path = BUILD / "libbootstrap-core.wasm"
    core_ok, core_secs, core_imps, core_exps = _audit_wasm_common(
        core_path, "libbootstrap-core", CAP_CORE_WASM_BYTES
    )
    ok = core_ok and ok
    if core_secs:
        imp_body = sum(bl for sid, _, _, bl, _ in core_secs if sid == 2)
        exp_body = sum(bl for sid, _, _, bl, _ in core_secs if sid == 7)
        iface_body = imp_body + exp_body
        print(f"       iface[libbootstrap-core]: IMPORT={imp_body}B EXPORT={exp_body}B "
              f"sum={iface_body}B (cap<{CAP_IFACE_SEC_BYTES}B)")
        if iface_body >= CAP_IFACE_SEC_BYTES:
            _fail(f"wasm[core]: IMPORT+EXPORT body {iface_body} B >= {CAP_IFACE_SEC_BYTES} B")
            ok = False
        imp_set = {(m, n, k) for m, n, k, _ in core_imps}
        if imp_set != EXPECTED_CORE_IMPORTS:
            _fail(f"wasm[core]: imports mismatch: missing={sorted(EXPECTED_CORE_IMPORTS - imp_set)} "
                  f"extra={sorted(imp_set - EXPECTED_CORE_IMPORTS)}")
            ok = False
        exp_set = {n for n, _ in core_exps}
        if exp_set != EXPECTED_CORE_EXPORTS:
            _fail(f"wasm[core]: exports mismatch: missing={sorted(EXPECTED_CORE_EXPORTS - exp_set)} "
                  f"extra={sorted(exp_set - EXPECTED_CORE_EXPORTS)}")
            ok = False
        if core_ok and imp_set == EXPECTED_CORE_IMPORTS and exp_set == EXPECTED_CORE_EXPORTS and iface_body < CAP_IFACE_SEC_BYTES:
            _pass(f"wasm[core]: {core_path.stat().st_size} B <= {CAP_CORE_WASM_BYTES} B, "
                  f"exact B-ABI v1.0 (1 mem, 10 b.*, 7 exports)")

    # 2. libbootstrap-p3.wasm (full P1+P2+P3 linked <= 128 KiB raw!)
    p3_path = BUILD / "libbootstrap-p3.wasm"
    p3_ok, _p3_secs, p3_imps, p3_exps = _audit_wasm_common(
        p3_path, "libbootstrap-p3", CAP_P3_WASM_BYTES
    )
    ok = p3_ok and ok
    p3_imp_set = {(m, n, k) for m, n, k, _ in p3_imps}
    extra_imps = p3_imp_set - EXPECTED_CORE_IMPORTS
    if extra_imps:
        _fail(f"wasm[p3]: unexpected imports outside B-ABI v1.0: {sorted(extra_imps)}")
        ok = False
    if ("env", "memory", "memory") not in p3_imp_set:
        _fail("wasm[p3]: missing env.memory import")
        ok = False
    p3_exp_set = {n for n, _ in p3_exps}
    missing_exps = sorted(REQUIRED_P3_EXPORTS - p3_exp_set)
    if missing_exps:
        _fail(f"wasm[p3]: missing required exports: {missing_exps}")
        ok = False
    if p3_ok and not extra_imps and not missing_exps:
        _pass(f"wasm[p3]: {p3_path.stat().st_size} B <= {CAP_P3_WASM_BYTES} B raw, "
              f"{len(p3_imps)} B-ABI imports, {len(p3_exps)} exports, 0 banned symbols/floats")

    # 3. Verify zero hosted-libc undefined symbols in build/native/obj/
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
                    _fail(f"wasm/fs: banned libc symbol {parts[-1]} in {obj.relative_to(ROOT)}")
                    ok = False

    if ok:
        _pass("wasm: P3 dual-artifact size, ABI, non-shared memory & freestanding checks passed")
    return ok


def _parse_kv_metrics(stdout: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for k, v in re.findall(r"\b([a-z0-9_]+)=([0-9]+(?:\.[0-9]+)?)\b", stdout):
        out[k] = float(v)
    return out


def _validate_flagship_metrics(label: str, stdout: str) -> bool:
    m = _parse_kv_metrics(stdout)
    ok = True
    checks = [
        ("f1_reject_us", lambda v: v <= CAP_F1_REJECT_US, f"<= {CAP_F1_REJECT_US:.0f} us"),
        ("f1_repair_tok", lambda v: v <= CAP_F1_REPAIR_TOK, f"<= {CAP_F1_REPAIR_TOK}"),
        ("f1_boot_on_fail", lambda v: v == 0.0, "== 0"),
        ("f2_violations", lambda v: v == 0.0, "== 0"),
        ("f2_ctrl_drops", lambda v: v == 0.0, "== 0"),
        ("f3_gas_ratio_x100", lambda v: v >= MIN_F3_GAS_RATIO_X100, f">= {MIN_F3_GAS_RATIO_X100}"),
        ("f3_drops", lambda v: v == 0.0, "== 0"),
        ("f4_import_match", lambda v: v == 1.0, "== 1"),
        ("f4_tamper_rejected", lambda v: v == 1.0, "== 1"),
        ("f5_mass_drift", lambda v: v == 0.0, "== 0"),
        ("f5_cfl_ok", lambda v: v == 1.0, "== 1"),
        ("f5_bypass_ok", lambda v: v == 1.0, "== 1"),
        ("bkc_ratio_x100", lambda v: v >= MIN_BKC_RATIO_X100, f">= {MIN_BKC_RATIO_X100}"),
        ("bcl_fuzz_steps", lambda v: v >= MIN_BCL_FUZZ_STEPS, f">= {MIN_BCL_FUZZ_STEPS}"),
    ]
    for key, pred, desc in checks:
        if key not in m:
            _fail(f"{label}: missing metric {key}")
            ok = False
        elif not pred(m[key]):
            _fail(f"{label}: metric {key}={m[key]} failed ({desc})")
            ok = False
    return ok


def check_flagships() -> bool:
    ok = True
    native_bin = BUILD / "native" / "test_p3_flagships"
    asan_bin = BUILD / "asan" / "test_p3_flagships"
    if not native_bin.is_file():
        _fail("flagships: build/native/test_p3_flagships missing")
        return False

    t0 = time.monotonic()
    rn = _run([str(native_bin)], cwd=ROOT)
    ms_n = (time.monotonic() - t0) * 1000.0
    if rn.stdout.strip():
        for line in rn.stdout.strip().splitlines():
            print(f"       {line}")
    if rn.returncode != 0:
        _fail(f"flagships[native]: failed rc={rn.returncode}: {rn.stderr.strip()}")
        ok = False
    elif not _validate_flagship_metrics("flagships[native]", rn.stdout):
        ok = False
    else:
        _pass(f"flagships[native]: F1..F5 + BCL-1 + BK-IR passed in {ms_n:.1f} ms")

    if not asan_bin.is_file():
        _fail("flagships: build/asan/test_p3_flagships missing")
        return False
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    t1 = time.monotonic()
    ra = _run(_asan_cmd(asan_bin), cwd=ROOT, env=env)
    ms_a = (time.monotonic() - t1) * 1000.0
    if ra.returncode != 0:
        _fail(f"flagships[asan+ubsan]: failed rc={ra.returncode}:\n"
              f"{ra.stderr.strip()}\n{ra.stdout.strip()}")
        ok = False
    elif not _validate_flagship_metrics("flagships[asan+ubsan]", ra.stdout):
        ok = False
    else:
        _pass(f"flagships[asan+ubsan]: F1..F5 + BCL-1 + BK-IR clean, 0 UB/leaks/ASan ({ms_a:.1f} ms)")
    return ok


def check_repro_p3() -> bool:
    core_path = BUILD / "libbootstrap-core.wasm"
    p3_path = BUILD / "libbootstrap-p3.wasm"
    for p in (core_path, p3_path):
        if not p.is_file():
            _fail(f"repro-p3: missing {p.relative_to(ROOT)} (run make wasm-p3 first)")
            return False

    h1 = {
        "core": hashlib.sha256(core_path.read_bytes()).hexdigest(),
        "p3": hashlib.sha256(p3_path.read_bytes()).hexdigest(),
    }

    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = "0"
    env["LC_ALL"] = "C"
    r1 = _run(["make", "-B", "wasm-p3"], cwd=ROOT, env=env)
    if r1.returncode != 0:
        _fail(f"repro-p3: rebuild failed:\n{r1.stderr}\n{r1.stdout}")
        return False

    h2 = {
        "core": hashlib.sha256(core_path.read_bytes()).hexdigest(),
        "p3": hashlib.sha256(p3_path.read_bytes()).hexdigest(),
    }
    ok = (h1 == h2)
    if ok:
        _pass(f"repro-p3: deterministic SOURCE_DATE_EPOCH=0 rebuild matches "
              f"(core={h1['core'][:16]}, p3={h1['p3'][:16]})")
    else:
        _fail(f"repro-p3: non-deterministic wasm! {h1} != {h2}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="bootstrap v0.1 Phase P3 verification harness")
    ap.add_argument(
        "--mode",
        choices=("all", "hygiene", "cli", "flagships", "wasm", "repro"),
        default="all",
    )
    args = ap.parse_args()

    results: List[Tuple[str, bool]] = []
    if args.mode in ("all", "hygiene"):
        results.append(("hygiene", check_hygiene()))
    if args.mode in ("all", "cli"):
        results.append(("cli", check_cli()))
    if args.mode in ("all", "flagships"):
        results.append(("flagships", check_flagships()))
    if args.mode in ("all", "wasm"):
        results.append(("wasm", check_wasm()))
    if args.mode == "repro":
        results.append(("repro-p3", check_repro_p3()))

    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    print(f"=== P3 GATES: {passed}/{total} passed ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
