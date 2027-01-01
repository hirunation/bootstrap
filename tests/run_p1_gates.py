#!/usr/bin/env python3
"""
bootstrap v0.1 — Phase P1 Verification Referee (K1, K2, Lean 4, Sigma0, Hygiene)
Pure Python 3 stdlib. Zero external dependencies.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Iterable, List, Sequence, Tuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
LEAN_DIR = ROOT / "lean"

CAP_SIGMA0_RAW_BYTES = 28672  # 28.0 KiB raw wasm32 -Oz
CAP_SIGMA0_GZ_BYTES = 18944   # 18.5 KiB gzip-9 wire
CAP_BSV_RAW_BYTES = 8192     # 8.0 KiB raw wasm32 -Oz cap (all 7 BSC1 sections)
CAP_BSV_GZ_BYTES = 4608      # 4.5 KiB gzip-9 wire cap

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

# Files/dirs subject to public-repository hygiene checks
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

_BANNED_WASM_IMPORTS_SUBSTR = (
    "__multi3", "__udivti3", "__divti3", "__umodti3", "__modti3",
    "wasi_", "__float", "__fix",
)
# Exclude LLVM 22's disassembler alias "f32.select" for polymorphic opcode 0x1b
_BANNED_WASM_OPCODE_RE = re.compile(r"\b(?:f32\.(?!select\b)|f64\.)[a-z0-9_]+\b")

_LEAN_FORBIDDEN_RE = re.compile(r"\b(?:sorry|admit|axiom|unsafe|implemented_by)\b")
_LEAN_MATHLIB_RE = re.compile(r"^\s*import\s+Mathlib\b", re.MULTILINE)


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


def _strip_lean_comments(src: str) -> str:
    """Strip Lean -- line comments and nested /- -/ block comments."""
    out: List[str] = []
    i = 0
    n = len(src)
    depth = 0
    while i < n:
        if depth > 0:
            if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
                depth += 1
                i += 2
                continue
            if i + 1 < n and src[i] == "-" and src[i + 1] == "/":
                depth -= 1
                i += 2
                continue
            if src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if i + 1 < n and src[i] == "-" and src[i + 1] == "-":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
            depth = 1
            i += 2
            continue
        out.append(src[i])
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
         env: dict[str, str] | None = None, capture: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=capture,
        check=False,
    )


def _fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)


def _pass(msg: str) -> None:
    print(f"[PASS] {msg}")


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

    # Freestanding ISO C17 source purity checks
    fs_files = 0
    for rel_dir in _FREESTANDING_DIRS:
        base = ROOT / rel_dir
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.c")):
            fs_files += 1
            rel = p.relative_to(ROOT).as_posix()
            stripped = _strip_c_comments(p.read_text(encoding="utf-8"))
            # Remove string literals before token checks to avoid doc/selftest false positives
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


def check_lean() -> bool:
    if not LEAN_DIR.is_dir():
        _fail("lean: lean/ directory missing")
        return False
    boot_dir = LEAN_DIR / "Bootstrap"
    if not boot_dir.is_dir():
        _fail("lean: lean/Bootstrap/ directory missing")
        return False
    lean_files = sorted(boot_dir.glob("*.lean"))
    if not lean_files:
        _fail("lean: no .lean files found in lean/Bootstrap/")
        return False

    ok = True
    for p in lean_files:
        rel = p.relative_to(ROOT).as_posix()
        raw = p.read_text(encoding="utf-8")
        if _LEAN_MATHLIB_RE.search(raw):
            _fail(f"lean: Mathlib import forbidden in {rel}")
            ok = False
        code = _strip_lean_comments(raw)
        # Strip string literals to avoid matching prose inside CLI formatting
        code_nonstr = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
        for m in _LEAN_FORBIDDEN_RE.finditer(code_nonstr):
            _fail(f"lean: forbidden keyword {m.group(0)!r} in {rel}")
            ok = False

    if ok:
        _pass(f"lean: {len(lean_files)} Mathlib-free modules in lean/Bootstrap/, 0 sorry/admit/axiom/unsafe")
    return ok


def _parse_wasm_sections(data: bytes) -> List[Tuple[str, int]]:
    """Minimal WASM binary section parser (magic + version + LEB128 sections)."""
    names = {
        0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
        5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
        10: "code", 11: "data", 12: "datacount",
    }
    if len(data) < 8 or data[:4] != b"\x00asm" or data[4:8] != b"\x01\x00\x00\x00":
        raise ValueError("invalid WASM header")
    out: List[Tuple[str, int]] = []
    pos = 8
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len = 0
        shift = 0
        while True:
            if pos >= len(data):
                raise ValueError("truncated LEB128 section length")
            b = data[pos]
            pos += 1
            sec_len |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                break
            shift += 7
        if pos + sec_len > len(data):
            raise ValueError("truncated WASM section body")
        out.append((names.get(sec_id, f"sec{sec_id}"), sec_len))
        pos += sec_len
    return out


def _audit_wasm_artifact(path: pathlib.Path, cap_bytes: int, label: str,
                         allowed_imports: set[Tuple[str, str, str]],
                         target_bytes: int | None = None,
                         cap_gz_bytes: int | None = None) -> bool:
    if not path.is_file():
        _fail(f"wasm[{label}]: missing {path.relative_to(ROOT)}")
        return False
    raw = path.read_bytes()
    size = len(raw)
    gz_size = len(gzip.compress(raw, compresslevel=9, mtime=0))
    sha = hashlib.sha256(raw).hexdigest()
    ok = True

    try:
        sections = _parse_wasm_sections(raw)
    except ValueError as exc:
        _fail(f"wasm[{label}]: {exc}")
        return False

    sec_summary = ", ".join(f"{n}={sz}B" for n, sz in sections)
    if size > cap_bytes:
        _fail(f"wasm[{label}]: {size} B exceeds raw cap {cap_bytes} B (+{size - cap_bytes} B)")
        ok = False
    if cap_gz_bytes is not None and gz_size > cap_gz_bytes:
        _fail(f"wasm[{label}]: {gz_size} B gz exceeds wire cap {cap_gz_bytes} B (+{gz_size - cap_gz_bytes} B)")
        ok = False
    if size < 64:
        _fail(f"wasm[{label}]: suspiciously tiny ({size} B) — possible --gc-sections strip")
        ok = False

    objdump = _find_objdump()
    res_h = _run([objdump, "-h", str(path)])
    if res_h.returncode != 0:
        _fail(f"wasm[{label}]: llvm-objdump -h failed: {res_h.stderr.strip()}")
        return False

    res_d = _run([objdump, "-d", str(path)])
    if res_d.returncode != 0:
        _fail(f"wasm[{label}]: llvm-objdump -d failed: {res_d.stderr.strip()}")
        return False
    m_fp = _BANNED_WASM_OPCODE_RE.search(res_d.stdout)
    if m_fp:
        _fail(f"wasm[{label}]: forbidden float WASM instruction {m_fp.group(0)!r}")
        ok = False
    for bad in _BANNED_WASM_IMPORTS_SUBSTR:
        if bad in res_d.stdout:
            _fail(f"wasm[{label}]: banned symbol/import token {bad!r} in disassembly")
            ok = False

    node = _find_node()
    export_count = 0
    if node:
        js = (
            "const fs=require('fs');"
            "const b=fs.readFileSync(process.argv[1]);"
            "if(!WebAssembly.validate(b)){console.error('validate=false');process.exit(1);}"
            "const m=new WebAssembly.Module(b);"
            "const imps=WebAssembly.Module.imports(m);"
            "const exps=WebAssembly.Module.exports(m);"
            "console.log(JSON.stringify({imps,exps:exps.map(e=>e.name)}));"
        )
        res_n = _run([node, "-e", js, str(path)])
        if res_n.returncode != 0:
            _fail(f"wasm[{label}]: Node WebAssembly.validate failed: {res_n.stderr.strip()}")
            ok = False
        else:
            import json
            info = json.loads(res_n.stdout.strip())
            imps = info.get("imps", [])
            exps = info.get("exps", [])
            export_count = len(exps)
            print(f"       node-wasm[{label}]: {res_n.stdout.strip()}")
            for imp in imps:
                mod = imp.get("module", "")
                name = imp.get("name", "")
                kind = imp.get("kind", "")
                if (mod, name, kind) not in allowed_imports:
                    _fail(f"wasm[{label}]: unexpected host import {mod}.{name} ({kind})")
                    ok = False
                for bad in _BANNED_WASM_IMPORTS_SUBSTR:
                    if bad in mod or bad in name:
                        _fail(f"wasm[{label}]: banned import {mod}.{name}")
                        ok = False
            if export_count == 0:
                _fail(f"wasm[{label}]: 0 exports found (check --export list)")
                ok = False
    else:
        # Fallback if node is unavailable: parse export count via /usr/bin/llvm-objdump
        sys_od = shutil.which("llvm-objdump")
        if sys_od:
            rx = _run([sys_od, "-x", str(path)])
            if rx.returncode == 0:
                export_count = len(re.findall(r"^\s*export\[", rx.stdout, re.MULTILINE))
        if export_count == 0:
            _fail(f"wasm[{label}]: could not verify exports (node missing)")
            ok = False

    target_note = ""
    if target_bytes is not None:
        delta = target_bytes - size
        target_note = f", vs 18.5KiB target: {'-' if delta >= 0 else '+'}{abs(delta)} B"
    gz_note = ""
    if cap_gz_bytes is not None:
        gz_note = f" (cap {cap_gz_bytes} B, headroom {cap_gz_bytes - gz_size} B)"
    print(f"       wasm[{label}]: {size} B raw ({gz_size} B gz{gz_note}), raw cap {cap_bytes} B "
          f"(headroom {cap_bytes - size} B{target_note}), sha256={sha[:16]}")
    print(f"       sections[{label}]: {sec_summary}")
    if ok:
        if cap_gz_bytes is not None:
            _pass(f"wasm[{label}]: {size} B <= {cap_bytes} B raw, {gz_size} B <= {cap_gz_bytes} B gz, "
                  f"0 banned imports/helpers/floats, {export_count} exports")
        else:
            _pass(f"wasm[{label}]: {size} B <= {cap_bytes} B, 0 banned imports/helpers/floats, {export_count} exports")
    return ok


def check_k1() -> bool:
    ok = True
    # Check native object files compiled for freestanding P1 modules
    sigma0 = BUILD / "sigma0.wasm"
    bsv = BUILD / "bsv_check.wasm"
    sigma0_imports = {("env", "memory", "memory")}
    bsv_imports = {
        ("env", "memory", "memory"),
        ("env", "oe_blake3_hash", "function"),
        ("env", "tbvm1_verify_ex", "function"),
    }
    ok = _audit_wasm_artifact(sigma0, CAP_SIGMA0_RAW_BYTES, "sigma0", sigma0_imports, cap_gz_bytes=CAP_SIGMA0_GZ_BYTES) and ok
    ok = _audit_wasm_artifact(bsv, CAP_BSV_RAW_BYTES, "bsv_check", bsv_imports,
                              cap_gz_bytes=CAP_BSV_GZ_BYTES) and ok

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
                    _fail(f"k1: banned libc symbol {parts[-1]} in {obj.relative_to(ROOT)}")
                    ok = False
    if ok:
        _pass("k1: dual-target strict ABI & freestanding symbol checks passed")
    return ok


def check_repro() -> bool:
    sigma0 = BUILD / "sigma0.wasm"
    bsv = BUILD / "bsv_check.wasm"
    if not sigma0.is_file() or not bsv.is_file():
        _fail("repro: run make wasm first")
        return False
    h1_s = hashlib.sha256(sigma0.read_bytes()).hexdigest()
    h1_b = hashlib.sha256(bsv.read_bytes()).hexdigest()

    env = os.environ.copy()
    env["SOURCE_DATE_EPOCH"] = "0"
    env["LC_ALL"] = "C"
    r1 = _run(["make", "-B", "wasm"], cwd=ROOT, env=env)
    if r1.returncode != 0:
        _fail(f"repro: rebuild failed:\n{r1.stderr}\n{r1.stdout}")
        return False
    h2_s = hashlib.sha256(sigma0.read_bytes()).hexdigest()
    h2_b = hashlib.sha256(bsv.read_bytes()).hexdigest()
    ok = (h1_s == h2_s) and (h1_b == h2_b)
    if ok:
        _pass(f"repro: deterministic SOURCE_DATE_EPOCH=0 rebuild matches (sigma0={h1_s[:16]}, bsv={h1_b[:16]})")
    else:
        _fail(f"repro: non-deterministic wasm! sigma0 {h1_s[:16]}!={h2_s[:16]} bsv {h1_b[:16]}!={h2_b[:16]}")
    return ok


def _parse_bsk2_stats(path: pathlib.Path) -> Tuple[int, int, int, dict[int, int]]:
    """Parse BSK2 differential vector stream (16B hdr 0x324B5342 LE + records)."""
    data = path.read_bytes()
    if len(data) < 16:
        raise ValueError(f"BSK2 file too short: {len(data)} bytes")
    import struct
    magic, version, reserved, count, reserved2 = struct.unpack_from("<IHHII", data, 0)
    if magic != 0x324B5342:
        raise ValueError(f"unexpected BSK2 magic: 0x{magic:08x}")
    pos = 16
    ok_cnt = 0
    err_cnt = 0
    by_rc: dict[int, int] = {}
    parsed = 0
    while parsed < count:
        if pos + 16 > len(data):
            raise ValueError(f"truncated BSK2 record header at idx={parsed}, off={pos}")
        _vec_id, rc, img_len, cert_len = struct.unpack_from("<IIII", data, pos)
        pos += 16
        # old_root[32] + bsw1_core[48] + img[img_len] + cert[cert_len]
        need = 32 + 48 + img_len + cert_len
        if pos + need > len(data):
            raise ValueError(f"truncated BSK2 payload at idx={parsed}, need={need}")
        pos += need
        by_rc[rc] = by_rc.get(rc, 0) + 1
        if rc == 0:
            ok_cnt += 1
        else:
            err_cnt += 1
        parsed += 1
    if pos != len(data):
        raise ValueError(f"trailing bytes in BSK2: parsed {pos} != total {len(data)}")
    return parsed, ok_cnt, err_cnt, by_rc


def _find_lean_oracle() -> pathlib.Path | None:
    candidates = [
        LEAN_DIR / ".lake" / "build" / "bin" / "bootstrap-lean",
        LEAN_DIR / ".lake" / "build" / "bin" / "bootstrap_lean",
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c
    return None


def _asan_cmd(binary: pathlib.Path, extra: Sequence[str] = ()) -> List[str]:
    """Use setarch -R on x86_64 Linux to avoid LLVM 14 ASan shadow collision."""
    setarch = shutil.which("setarch")
    if setarch and os.uname().machine == "x86_64":
        return [setarch, "x86_64", "-R", str(binary), *extra]
    return [str(binary), *extra]


def check_k2(min_vectors: int = 1000) -> bool:
    oracle = _find_lean_oracle()
    if oracle is None:
        _fail("k2: bootstrap-lean binary not found under lean/.lake/build/bin/")
        return False

    native_bin = BUILD / "native" / "test_p1"
    asan_bin = BUILD / "asan" / "test_p1"
    if not native_bin.is_file():
        _fail("k2: build/native/test_p1 missing")
        return False

    with tempfile.TemporaryDirectory(prefix="oe_k2_") as td:
        vec_path = pathlib.Path(td) / "k2_vectors.bsk2"
        req_count = max(min_vectors, 1200)
        t0 = time.monotonic()
        gen = _run([str(oracle), "--count", str(req_count), "--out", str(vec_path)], cwd=ROOT)
        if gen.returncode != 0 or not vec_path.is_file() or vec_path.stat().st_size == 0:
            _fail(f"k2: bootstrap-lean failed (rc={gen.returncode}): "
                  f"{gen.stderr.strip()} {gen.stdout.strip()}")
            return False
        t_gen_ms = (time.monotonic() - t0) * 1000.0
        if gen.stdout.strip():
            for line in gen.stdout.strip().splitlines()[:2]:
                print(f"       {line}")

        try:
            total, ok_cnt, err_cnt, by_rc = _parse_bsk2_stats(vec_path)
        except ValueError as exc:
            _fail(f"k2: invalid BSK2 output from bootstrap-lean: {exc}")
            return False

        if total < min_vectors:
            _fail(f"k2: vector count {total} < required {min_vectors}")
            return False
        if ok_cnt < 50 or err_cnt < 50:
            _fail(f"k2: degenerate corpus balance ok={ok_cnt}, err={err_cnt}")
            return False

        t1 = time.monotonic()
        rn = _run([str(native_bin), "--check-k2", str(vec_path)], cwd=ROOT)
        t_nat_ms = (time.monotonic() - t1) * 1000.0
        if rn.stdout.strip():
            for line in rn.stdout.strip().splitlines():
                print(f"       {line}")
        if rn.returncode != 0:
            _fail(f"k2: native C17 oracle mismatch (rc={rn.returncode}): {rn.stderr.strip()}")
            return False

        if asan_bin.is_file():
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            ra = _run(_asan_cmd(asan_bin, ["--check-k2", str(vec_path)]), cwd=ROOT, env=env)
            if ra.returncode != 0:
                _fail(f"k2: ASan/UBSan C17 oracle failed (rc={ra.returncode}): {ra.stderr.strip()}")
                return False

        codes = ", ".join(f"0x{k:02x}:{v}" for k, v in sorted(by_rc.items()))
        _pass(f"k2: {total}/{total} (100.00%) Lean4<->C17 bit-exact match "
              f"(ok={ok_cnt}, err={err_cnt}, gen={t_gen_ms:.1f}ms, c17={t_nat_ms:.1f}ms)")
        print(f"       codes: {codes}")
        return True


def check_tests() -> bool:
    ok = True
    native_bin = BUILD / "native" / "test_p1"
    asan_bin = BUILD / "asan" / "test_p1"
    if not native_bin.is_file():
        _fail("tests: build/native/test_p1 missing")
        return False

    t0 = time.monotonic()
    rn = _run([str(native_bin)], cwd=ROOT)
    ms_n = (time.monotonic() - t0) * 1000.0
    if rn.stdout.strip():
        for line in rn.stdout.strip().splitlines():
            print(f"       {line}")
    if rn.returncode != 0:
        _fail(f"tests[native]: failed rc={rn.returncode}: {rn.stderr.strip()}")
        ok = False
    else:
        _pass(f"tests[native]: passed in {ms_n:.1f} ms")

    if not asan_bin.is_file():
        _fail("tests: build/asan/test_p1 missing")
        return False
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    t1 = time.monotonic()
    ra = _run(_asan_cmd(asan_bin), cwd=ROOT, env=env)
    ms_a = (time.monotonic() - t1) * 1000.0
    if ra.returncode != 0:
        _fail(f"tests[asan+ubsan]: failed rc={ra.returncode}:\n{ra.stderr.strip()}\n{ra.stdout.strip()}")
        ok = False
    else:
        _pass(f"tests[asan+ubsan]: passed in {ms_a:.1f} ms")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="bootstrap v0.1 Phase P1 verification harness")
    ap.add_argument(
        "--mode",
        choices=("all", "hygiene", "lean", "k1", "k2", "tests", "repro"),
        default="all",
    )
    ap.add_argument("--min-vectors", type=int, default=1000)
    args = ap.parse_args()

    results: List[Tuple[str, bool]] = []
    if args.mode in ("all", "hygiene"):
        results.append(("hygiene", check_hygiene()))
    if args.mode in ("all", "lean"):
        results.append(("lean", check_lean()))
    if args.mode in ("all", "k1"):
        results.append(("k1", check_k1()))
    if args.mode in ("all", "tests"):
        results.append(("tests", check_tests()))
    if args.mode in ("all", "k2"):
        results.append(("k2", check_k2(args.min_vectors)))
    if args.mode == "repro":
        results.append(("repro", check_repro()))

    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    print(f"=== P1 GATES: {passed}/{total} passed ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
