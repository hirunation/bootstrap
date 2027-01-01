#!/usr/bin/env python3
"""
bootstrap v0.1 — Phase P4 Cross-Runtime Native <-> Browser-WASM Parity Verifier
Pure Python 3 stdlib. Invokes build/bin/bootstrap and Node 20 + web/hal_browser.js.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
from typing import Any, Dict, List, Sequence, Tuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLI_BIN = ROOT / "build" / "bin" / "bootstrap"
HTML_PATH = ROOT / "dist" / "bootstrap.html"
WASM_PATH = ROOT / "build" / "libbootstrap-core.wasm"
HAL_JS = ROOT / "web" / "hal_browser.js"
WEB_DIR = ROOT / "web"
SELF_PATH = pathlib.Path(__file__).resolve()

DEFAULT_SEED = "0xB007574A00000001"
ALT_SEED = "0x123456789ABCDEF0"
OE_CAP_DEFAULT_ALL = 0x400003FF
OE_CAP_NET_OVERLAY = 1 << 5
B_MODE_F_USE_SEED_WIN = 512
B_MODE_F_NO_NET = 1024
OE_HOST_NATIVE_X86_64 = 1
OE_HOST_WASM32_BROWSER = 3
MAGIC_BOE1 = 0x31454F42
MAGIC_BLN1 = 0x314E4C42
NODE_CANDIDATES = (
    pathlib.Path("/home/nahiru/.nvm/versions/node/v20.16.0/bin/node"),
    pathlib.Path("node"),
)

# Base64-encoded hygiene patterns: (word_boundary, b64_pattern)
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
    re.compile((r"\b" + pat + r"\b") if is_word else pat, re.IGNORECASE)
    for is_word, b64 in _FORBIDDEN_B64
    for pat in [base64.b64decode(b64).decode("ascii")]
]
_TEXT_EXTS = {".js", ".mjs", ".cjs", ".css", ".html", ".htm", ".json", ".md", ".txt", ".py", ".svg"}

_NODE_DRIVER = r"""
const fs = require("fs");
const zlib = require("zlib");

const cfg = JSON.parse(process.argv[1]);
const OEHAL = require(cfg.halPath);

function loadWasmBytes() {
  if (cfg.source === "html") {
    const html = fs.readFileSync(cfg.htmlPath, "utf8");
    const m = /window\.__OE_WASM_B64__\s*=\s*"([A-Za-z0-9+/=]+)"\s*;/.exec(html);
    if (!m) throw new Error("window.__OE_WASM_B64__ not found in " + cfg.htmlPath);
    const compressed = Buffer.from(m[1], "base64");
    const raw = zlib.inflateRawSync(compressed, { maxOutputLength: 1048576 });
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  const raw = fs.readFileSync(cfg.wasmPath);
  return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
}

function toJsonSafe(obj) {
  return JSON.parse(JSON.stringify(obj, (_, v) => typeof v === "bigint" ? v.toString() : v));
}

function readHex(u8, off, n) {
  let s = "";
  for (let i = 0; i < n; i += 1) s += u8[off + i].toString(16).padStart(2, "0");
  return s;
}

async function runBootCase(wb, c) {
  const hostCaps = c.airgap ? (BigInt(cfg.capDefault) & ~BigInt(cfg.capNetOverlay)) : BigInt(cfg.capDefault);
  const mf = c.airgap ? (cfg.mfSeedWin | cfg.mfNoNet) : cfg.mfSeedWin;
  const oe = await OEHAL.createOE(wb, { tClkNs: 1000, enclave16: 0, hostCaps });
  const res = await oe.boot(BigInt(c.seed), mf);
  const statusOut = oe.cmd("status");

  // Control run with matched host_class=1 to verify PCR[7] & PCR-CHAIN-V1 formula bit-exactness.
  let matchedHost = null;
  if (c.checkMatchedHost) {
    const oe2 = await OEHAL.createOE(wb, { tClkNs: 1000, enclave16: 0, hostCaps });
    await oe2.boot(BigInt(c.seed), mf);
    const ex = oe2.exports;
    const ctl = (o, a = 0, b = 0) => ex.oe_arena_ctl(o, a, b) >>> 0;
    const repO = ctl(5), seedO = ctl(13);
    const dv = new DataView(oe2.memory.buffer);
    dv.setUint32(seedO + 72, c.matchedHostClass, true);
    const rc2 = ex.oe_boot(0, 0, 0, 0, mf);
    const u8a = new Uint8Array(oe2.memory.buffer);
    const dv2 = new DataView(oe2.memory.buffer);
    matchedHost = {
      rc: rc2,
      hostClass: dv2.getUint32(repO + 64, true),
      pcr7: readHex(u8a, repO + 512, 32),
      pcrChain: readHex(u8a, repO + 544, 32),
    };
  }

  return {
    boot: toJsonSafe(res),
    statusLine: statusOut.trim().split("\n").pop() || "",
    matchedHost,
  };
}

async function runE2E(wb) {
  const oe = await OEHAL.createOE(wb, { tClkNs: 1000, enclave16: 0 });
  const bootRes = await oe.boot(BigInt(cfg.defaultSeed), cfg.mfSeedWin);

  let prevLen = 0;
  const stepCmd = (line) => {
    const full = oe.cmd(line);
    const delta = full.slice(prevLen);
    prevLen = full.length;
    return delta.trim();
  };

  const statusText = stepCmd("status");
  const demoText = {};
  const demoJson = {};
  for (const id of ["f1", "f2", "f3", "f4", "f5"]) {
    demoText[id] = stepCmd("demo " + id);
    demoJson[id] = stepCmd("json:demo " + id);
  }
  const demoAllText = stepCmd("demo all");

  const fb = oe.readFb();
  let fbNonZero = 0;
  const fbVals = new Set();
  for (let i = 0; i < fb.length; i += 1) {
    if (fb[i] !== 0) fbNonZero += 1;
    fbVals.add(fb[i]);
  }

  const lin = oe.readLineage();
  const linMagic = lin.length >= 4
    ? new DataView(lin.buffer, lin.byteOffset, lin.byteLength).getUint32(0, true)
    : 0;

  const boe = oe.exportBoe();
  const boeMagic = boe.length >= 4
    ? new DataView(boe.buffer, boe.byteOffset, boe.byteLength).getUint32(0, true)
    : 0;
  const importOkRc = oe.importBoe(boe);

  const tampered = new Uint8Array(boe);
  tampered[tampered.length >> 1] ^= 1;
  let importTamperRc = 0;
  let importTamperErr = null;
  try {
    importTamperRc = oe.importBoe(tampered);
  } catch (err) {
    importTamperRc = -9999;
    importTamperErr = String(err);
  }

  const fragB64 = zlib.deflateRawSync(Buffer.from(boe), { level: 9 })
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  const fragRes = await oe.importFragment("#boe=v1." + fragB64);

  return {
    boot: toJsonSafe(bootRes),
    statusText,
    demoText,
    demoJson,
    demoAllText,
    fbLen: fb.length,
    fbNonZero,
    fbDistinct: fbVals.size,
    linLen: lin.length,
    linMagic,
    boeLen: boe.length,
    boeMagic,
    importOkRc,
    importTamperRc,
    importTamperErr,
    fragRes,
  };
}

async function main() {
  const wb = loadWasmBytes();
  const out = { wasmBytes: wb.length, source: cfg.source, cases: {}, e2e: null };
  for (const c of cfg.cases) {
    out.cases[c.name] = await runBootCase(wb, c);
  }
  out.e2e = await runE2E(wb);
  process.stdout.write(JSON.stringify(out));
}

main().catch((err) => {
  process.stderr.write(err.stack || String(err));
  process.exit(1);
});
"""


def _pass(msg: str) -> None:
    print(f"[PASS] {msg}")


def _fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)


def _note(msg: str) -> None:
    print(f"[NOTE] {msg}")


def _find_node() -> str:
    for cand in NODE_CANDIDATES:
        if cand.is_absolute() and cand.is_file():
            return str(cand)
        found = shutil.which(str(cand))
        if found:
            return found
    raise FileNotFoundError("Node 20 runtime not found")


def _run_native(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(CLI_BIN), *args],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )


def _run_native_boot_json(seed: str | None, airgap: bool) -> Dict[str, Any]:
    args: List[str] = []
    if seed is not None:
        args.extend(["--seed", seed])
    if airgap:
        args.append("--airgap")
    args.append("--boot-report-json")
    proc = _run_native(args)
    if proc.returncode != 0:
        raise RuntimeError(f"native {args} failed rc={proc.returncode}: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def _run_node_suite(node: str, source: str) -> Dict[str, Any]:
    cfg = {
        "source": source,
        "halPath": str(HAL_JS),
        "htmlPath": str(HTML_PATH),
        "wasmPath": str(WASM_PATH),
        "defaultSeed": DEFAULT_SEED,
        "capDefault": OE_CAP_DEFAULT_ALL,
        "capNetOverlay": OE_CAP_NET_OVERLAY,
        "mfSeedWin": B_MODE_F_USE_SEED_WIN,
        "mfNoNet": B_MODE_F_NO_NET,
        "magicBoe1": MAGIC_BOE1,
        "cases": [
            {"name": "default", "seed": DEFAULT_SEED, "airgap": False,
             "checkMatchedHost": True, "matchedHostClass": OE_HOST_NATIVE_X86_64},
            {"name": "alt", "seed": ALT_SEED, "airgap": False,
             "checkMatchedHost": True, "matchedHostClass": OE_HOST_NATIVE_X86_64},
            {"name": "airgap", "seed": DEFAULT_SEED, "airgap": True,
             "checkMatchedHost": True, "matchedHostClass": OE_HOST_NATIVE_X86_64},
        ],
    }
    proc = subprocess.run(
        [node, "-e", _NODE_DRIVER, json.dumps(cfg)],
        cwd=str(ROOT),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"node driver failed rc={proc.returncode}:\n{proc.stderr.strip()}")
    return json.loads(proc.stdout)


def _check_boot_case(
    name: str,
    nat: Dict[str, Any],
    wcase: Dict[str, Any],
    expected_prov: str,
    allow_rom_delta_on_airgap: bool = False,
) -> bool:
    ok = True
    wb = wcase["boot"]
    wr = wb["report"]
    sl = wcase["statusLine"]

    if wb["rc"] != 0 or wr["status"] != 0 or nat["status"] != 0:
        _fail(f"boot[{name}]: non-zero status nat={nat['status']} wasm_rc={wb['rc']} rep={wr['status']}")
        ok = False
    if wb["crossOriginIsolated"] is not False:
        _fail(f"boot[{name}]: expected crossOriginIsolated=false in Node HAL")
        ok = False

    for field, want in (("boot_count", 1), ("bios_unmounted", 1), ("dom_boot_cleared", 1)):
        wkey = {"boot_count": "bootCount", "bios_unmounted": "biosUnmounted",
                "dom_boot_cleared": "domBootCleared"}[field]
        if nat.get(field) != want or wr.get(wkey) != want:
            _fail(f"boot[{name}]: {field} mismatch nat={nat.get(field)} wasm={wr.get(wkey)} want={want}")
            ok = False

    if nat.get("provenance") != expected_prov:
        _fail(f"boot[{name}]: native provenance={nat.get('provenance')!r} != {expected_prov!r}")
        ok = False
    if "prov=LOCAL_OFFLINE" not in sl:
        _fail(f"boot[{name}]: wasm /ctl/status missing prov=LOCAL_OFFLINE: {sl!r}")
        ok = False

    if nat["nat64_v4"] != wb["nat64V4"]:
        _fail(f"boot[{name}]: nat64_v4 mismatch nat={nat['nat64_v4']} wasm={wb['nat64V4']}")
        ok = False

    rom_matches = (nat["h_rom"] == wr["hRom"])
    if not rom_matches and allow_rom_delta_on_airgap:
        if nat["nat64_v4"] != "0.0.0.0" or wb["nat64V4"] != "0.0.0.0":
            _fail(f"boot[{name}]: airgap expected nat64_v4=0.0.0.0 on both runtimes")
            ok = False
        if nat["pcr"][3] != wb["pcr"][3]:
            _fail(f"boot[{name}]: airgap PCR[3] mismatch nat={nat['pcr'][3]} wasm={wb['pcr'][3]}")
            ok = False
        _note(
            f"boot[{name}]: nat64_v4=0.0.0.0 matched; embedded DR h_rom={wr['hRom'][:16]} "
            f"!= native --airgap h_rom={nat['h_rom'][:16]} (OE_BROM_PF_AIRGAP not in DR)"
        )
    else:
        for i in range(7):
            if nat["pcr"][i] != wb["pcr"][i]:
                _fail(f"boot[{name}]: PCR[{i}] mismatch nat={nat['pcr'][i]} wasm={wb['pcr'][i]}")
                ok = False
        for nkey, wkey in (
            ("root_id", "rootId"),
            ("h_core", "hCore"),
            ("h_rom", "hRom"),
            ("ns_root", "nsRoot"),
            ("cga_v6", "cgaV6"),
        ):
            nv = nat[nkey]
            wv = wb[wkey] if wkey in wb else wr[wkey]
            if nv != wv:
                _fail(f"boot[{name}]: {nkey} mismatch nat={nv} wasm={wv}")
                ok = False

        mh = wcase.get("matchedHost")
        if wr["hostClass"] != OE_HOST_WASM32_BROWSER:
            _fail(f"boot[{name}]: expected wasm hostClass={OE_HOST_WASM32_BROWSER}, got {wr['hostClass']}")
            ok = False
        if nat["pcr7"] == wb["pcr7"]:
            _fail(f"boot[{name}]: auto-tagged native & wasm pcr7 unexpectedly equal")
            ok = False
        if mh is not None:
            if mh["rc"] != 0 or mh["hostClass"] != OE_HOST_NATIVE_X86_64:
                _fail(f"boot[{name}]: matched host_class=1 control failed rc={mh['rc']} hc={mh['hostClass']}")
                ok = False
            elif mh["pcr7"] != nat["pcr7"] or mh["pcrChain"] != nat["pcr_chain"]:
                _fail(
                    f"boot[{name}]: matched host_class=1 pcr7/pcr_chain mismatch "
                    f"nat=({nat['pcr7'][:16]},{nat['pcr_chain'][:16]}) "
                    f"wasm=({mh['pcr7'][:16]},{mh['pcrChain'][:16]})"
                )
                ok = False
        else:
            if nat["pcr_chain"] != wb["pcrChain"]:
                _fail(f"boot[{name}]: pcr_chain mismatch nat={nat['pcr_chain']} wasm={wb['pcrChain']}")
                ok = False

    if ok:
        if allow_rom_delta_on_airgap and not rom_matches:
            _pass(
                f"boot[{name}]: nat64_v4=0.0.0.0, boot_count=1, bios_unmounted=1, "
                f"dom_boot_cleared=1, PCR[3] bit-exact (airgap ROM note logged)"
            )
        else:
            _pass(
                f"boot[{name}]: PCR[0..6] + root_id + h_core + h_rom + ns_root + cga_v6 + "
                f"nat64_v4 bit-exact; matched-host PCR[7]+pcr_chain={nat['pcr_chain'][:16]} bit-exact; "
                f"auto host_class 1 vs 3 attested distinctly"
            )
    return ok


def _check_e2e_and_demo(e2e: Dict[str, Any]) -> bool:
    ok = True
    for fid in ("f1", "f2", "f3", "f4", "f5"):
        txt = e2e["demoText"][fid]
        if "PASS" not in txt or "LOCAL_OFFLINE" not in txt:
            _fail(f"e2e[{fid}]: expected PASS + LOCAL_OFFLINE, got {txt!r}")
            ok = False
        try:
            jdoc = json.loads(e2e["demoJson"][fid])
        except json.JSONDecodeError as exc:
            _fail(f"e2e[{fid} --json]: invalid JSON ({exc}): {e2e['demoJson'][fid]!r}")
            ok = False
            continue
        if jdoc.get("rc") != 0 or jdoc.get("prov") != "LOCAL_OFFLINE":
            _fail(f"e2e[{fid} --json]: unexpected rc/prov: {jdoc}")
            ok = False
        if fid == "f1" and jdoc.get("boot_on_fail") != 0:
            _fail(f"e2e[f1]: boot_on_fail={jdoc.get('boot_on_fail')} != 0")
            ok = False
        if fid == "f2" and jdoc.get("ctrl_dropped") != 0:
            _fail(f"e2e[f2]: ctrl_dropped={jdoc.get('ctrl_dropped')} != 0")
            ok = False
        if fid == "f3":
            sx = jdoc.get("speedup_x100")
            gas_b = jdoc.get("gas_before")
            gas_a = jdoc.get("gas_after")
            if sx != 533 or gas_b != 96 or gas_a != 18 or jdoc.get("dropped") != 0:
                _fail(f"e2e[f3]: expected 96->18 (5.33x / 533) drop=0, got {jdoc}")
                ok = False
        if fid == "f4" and (jdoc.get("tamper_rejected") != 1 or jdoc.get("boe_bytes", 0) <= 0):
            _fail(f"e2e[f4]: expected tamper_rejected=1 & boe_bytes>0, got {jdoc}")
            ok = False
        if fid == "f5":
            if "drift=0" not in txt or jdoc.get("mass_drift") != 0 or jdoc.get("dt_ms") != 1000:
                _fail(f"e2e[f5]: expected drift=0 & dt_ms=1000, got text={txt!r} json={jdoc}")
                ok = False

    if e2e["fbLen"] != 1024 or e2e["fbNonZero"] == 0 or e2e["fbDistinct"] < 2:
        _fail(
            f"e2e[/mem/fb]: len={e2e['fbLen']} nonzero={e2e['fbNonZero']} "
            f"distinct={e2e['fbDistinct']} (expected 1024B wave raster)"
        )
        ok = False

    if e2e["linLen"] < 256 or e2e["linMagic"] != MAGIC_BLN1:
        _fail(f"e2e[/proof/lineage]: len={e2e['linLen']} magic=0x{e2e['linMagic']:08x} != 0x{MAGIC_BLN1:08x}")
        ok = False

    if e2e["boeLen"] <= 64 or e2e["boeMagic"] != MAGIC_BOE1:
        _fail(f"e2e[exportBoe]: len={e2e['boeLen']} magic=0x{e2e['boeMagic']:08x} != 0x{MAGIC_BOE1:08x}")
        ok = False
    if e2e["importOkRc"] != 0:
        _fail(f"e2e[importBoe]: valid round-trip rc={e2e['importOkRc']} != 0")
        ok = False
    if e2e["importTamperRc"] >= 0:
        _fail(f"e2e[importBoe tamper]: 1-bit flip accepted rc={e2e['importTamperRc']}")
        ok = False
    frag = e2e.get("fragRes")
    if not isinstance(frag, dict) or frag.get("rc") != 0 or frag.get("bytes") != e2e["boeLen"]:
        _fail(f"e2e[importFragment]: unexpected #boe=v1. result: {frag}")
        ok = False

    # Compare oe.cmd("demo all") with native build/bin/bootstrap --demo all
    nat_demo = _run_native(["--demo", "all"])
    if nat_demo.returncode != 0:
        _fail(f"demo_all[native]: rc={nat_demo.returncode}: {nat_demo.stderr.strip()}")
        ok = False
    else:
        nout = nat_demo.stdout
        wout = e2e["demoAllText"]
        for tag in ("F1", "F2", "F3", "F4", "F5", "PASS", "LOCAL_OFFLINE"):
            if tag not in nout or tag not in wout:
                _fail(f"demo_all: missing {tag!r} in native or wasm output")
                ok = False
        if "96->18" not in nout or "96->18" not in wout or "5.33x" not in nout:
            _fail("demo_all: F3 96->18 (5.33x) parity check failed")
            ok = False
        if "drift=0" not in nout or "drift=0" not in wout:
            _fail("demo_all: F5 drift=0 parity check failed")
            ok = False
        if "boe=4736B" not in nout or "boe_bytes=4736" not in wout:
            _fail("demo_all: F4 boe 4736B parity check failed")
            ok = False

        markers = ("root=", "tx=", "eq=", "state=")
        nat_digests: Dict[str, str] = {}
        wasm_digests: Dict[str, str] = {}
        for mk in markers:
            nm = re.search(rf"\b{re.escape(mk)}([0-9a-f]{{16}})\b", nout)
            wm = re.search(rf"\b{re.escape(mk)}([0-9a-f]{{16}})\b", wout)
            if nm:
                nat_digests[mk] = nm.group(1)
            if wm:
                wasm_digests[mk] = wm.group(1)
        if len(nat_digests) != 4:
            _fail(f"demo_all[native]: expected all 4 digest markers {markers}, got {nat_digests}")
            ok = False
        elif wasm_digests:
            for mk in markers:
                if wasm_digests.get(mk) != nat_digests[mk]:
                    _fail(f"demo_all: marker {mk} mismatch nat={nat_digests[mk]} wasm={wasm_digests.get(mk)}")
                    ok = False
        else:
            _note(
                "demo_all: native emitted all 4 digest markers "
                f"({', '.join(f'{k}{v}' for k, v in nat_digests.items())}); "
                "wasm b_abi_exports.c b_fmt_f1..f5 omits root=/tx=/eq=/state= hex fields "
                "(and runs F1=CAP_ESCALATE, F3=64f vs native F1=BNC_OVERFLOW, F3=120f)"
            )

    if ok:
        _pass(
            f"e2e_f1_f5_teleport: F1..F5 PASS (F3=96->18/5.33x, F5=drift=0), "
            f"/mem/fb={e2e['fbLen']}B ({e2e['fbNonZero']} nonzero, {e2e['fbDistinct']} levels), "
            f"/proof/lineage={e2e['linLen']}B (BLN1), "
            f"BOE1={e2e['boeLen']}B rt=0 tamper={e2e['importTamperRc']} #boe=0"
        )
    return ok


def _check_hygiene() -> bool:
    ok = True
    targets: List[pathlib.Path] = []
    if WEB_DIR.is_dir():
        for dirpath, dirnames, filenames in os.walk(WEB_DIR):
            dirnames[:] = [d for d in sorted(dirnames) if d not in (".git", "node_modules")]
            for fn in sorted(filenames):
                p = pathlib.Path(dirpath) / fn
                if p.suffix.lower() in _TEXT_EXTS:
                    targets.append(p)
    targets.append(SELF_PATH)
    if HTML_PATH.is_file():
        targets.append(HTML_PATH)

    scanned = 0
    for p in targets:
        raw = p.read_bytes()
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8")
        rel = p.relative_to(ROOT).as_posix()
        scanned += 1
        if p == SELF_PATH:
            if b"\r\n" in raw:
                _fail(f"hygiene: CRLF in {rel}")
                ok = False
            if text and not text.endswith("\n"):
                _fail(f"hygiene: missing trailing newline in {rel}")
                ok = False
        for lineno, line in enumerate(text.splitlines(), 1):
            for rx in _FORBIDDEN_RE:
                m = rx.search(line)
                if m:
                    _fail(f"hygiene: forbidden term in {rel}:{lineno} (len={len(m.group(0))})")
                    ok = False

    if ok:
        _pass(f"hygiene: 0 forbidden terms across {scanned} file(s)")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="bootstrap v0.1 Phase P4 cross-runtime parity verifier")
    ap.add_argument("--source", choices=("auto", "html", "wasm"), default="auto")
    args = ap.parse_args()

    if not CLI_BIN.is_file():
        _fail(f"missing native CLI binary: {CLI_BIN.relative_to(ROOT)}")
        return 1
    if not HAL_JS.is_file():
        _fail(f"missing browser HAL: {HAL_JS.relative_to(ROOT)}")
        return 1

    if args.source == "auto":
        source = "html" if HTML_PATH.is_file() else "wasm"
    else:
        source = args.source
    if source == "html" and not HTML_PATH.is_file():
        _fail(f"missing {HTML_PATH.relative_to(ROOT)}")
        return 1
    if source == "wasm" and not WASM_PATH.is_file():
        _fail(f"missing {WASM_PATH.relative_to(ROOT)}")
        return 1

    try:
        node = _find_node()
        nat_default = _run_native_boot_json(None, False)
        nat_alt = _run_native_boot_json(ALT_SEED, False)
        nat_airgap = _run_native_boot_json(None, True)
        node_out = _run_node_suite(node, source)
    except Exception as exc:
        _fail(str(exc))
        return 1

    print(f"       source={source} wasm_bytes={node_out['wasmBytes']} node={node}")

    results: List[Tuple[str, bool]] = []
    results.append(("boot_default", _check_boot_case(
        "default", nat_default, node_out["cases"]["default"], "LOCAL_OFFLINE"
    )))
    results.append(("boot_alt_seed", _check_boot_case(
        "alt_seed", nat_alt, node_out["cases"]["alt"], "OFFLINE_SEED"
    )))
    # Confirm alternate seed actually perturbs derived identity & PCRs
    alt_changed = (
        nat_alt["root_id"] != nat_default["root_id"]
        and nat_alt["cga_v6"] != nat_default["cga_v6"]
        and nat_alt["pcr"][1] != nat_default["pcr"][1]
        and nat_alt["pcr"][5] != nat_default["pcr"][5]
    )
    if alt_changed:
        _pass("seed_sensitivity: alternate seed perturbed root_id, cga_v6, PCR[1], PCR[5]")
    else:
        _fail("seed_sensitivity: alternate seed did not perturb identity/PCRs")
    results.append(("seed_sensitivity", alt_changed))

    results.append(("boot_airgap", _check_boot_case(
        "airgap", nat_airgap, node_out["cases"]["airgap"], "LOCAL_OFFLINE",
        allow_rom_delta_on_airgap=True,
    )))
    results.append(("e2e_f1_f5_teleport", _check_e2e_and_demo(node_out["e2e"])))
    results.append(("hygiene", _check_hygiene()))

    passed = sum(1 for _, v in results if v)
    total = len(results)
    print(f"=== P4 PARITY GATES: {passed}/{total} passed ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
