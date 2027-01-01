/* bootstrap v0.1 — RDC-1 Rio-Tiled Terminal OE (zero deps, zero network) */
(function () {
  "use strict";

  var MAX_LINES = 420;
  var MAX_HIST = 64;
  var MAX_BLN_SHOW = 8;
  var PROMPT_FALLBACK = "oe[fd00:b007::1]:/ $";
  var ALLOWED_ROOT_RE = /^\/(?:ctl|ns|clu|net|key|proof|proc|mem|snap|synth|bios)(?:\/|$)/;
  var KEY_VAL_RE = /^([a-zA-Z_][a-zA-Z0-9_.-]*)=([^\s]+)$/;
  var TAG_RE = /^(?:F[1-5]|B[0-6]|CEGAR|MESH|EMERGE|TELEPORT|FIELDLAB|BLN1|BSC1|BSW1|BOE1|BROM1|CLU-128|BNC-FDA|LOCAL_OFFLINE|OFFLINE_SEED|LIVE_GEMINI|CACHE_HIT|BCL-1|9PX)$/;
  var ACT_NAMES = [
    "NONE", "BOOT_OK", "CEGAR", "QSP_SWAP",
    "ROLLBACK", "QUAR", "PROMOTE", "BYP_ON", "BYP_OFF"
  ];
  var CHORDS = [
    { key: "1", label: "F1 CEGAR", cmd: "demo f1", demo: "f1" },
    { key: "2", label: "F2 Mesh",  cmd: "demo f2", demo: "f2" },
    { key: "3", label: "F3 CLU",   cmd: "demo f3", demo: "f3" },
    { key: "4", label: "F4 Fork",  cmd: "demo f4", demo: "f4" },
    { key: "5", label: "F5 Field", cmd: "demo f5", demo: "f5" },
    { key: "h", label: "help",     cmd: "help",    demo: "" },
    { key: "c", label: "clear",    cmd: "@clear",  demo: "" }
  ];

  var state = {
    ready: false,
    bootMs: 0,
    crossOriginIsolated: Boolean(globalThis.crossOriginIsolated),
    netCalls: 0,
    provenance: "LOCAL_OFFLINE",
    pcr: [],
    rootId: "",
    cgaV6: "fd00:b007::1",
    nat64V4: "0.0.0.0",
    lastError: "",
    lastDemo: "",
    cmdCount: 0
  };
  globalThis.__OE_STATE__ = state;

  var oe = null;
  var ui = {};
  var fbCells = [];
  var history = [];
  var histIdx = 0;
  var histDraft = "";
  var lastCons = "";
  var lastFieldSummary = "ready";
  var lastBootInfo = null;
  var natLbl = "";
  var cmdInterceptor = null;
  var textDec = typeof TextDecoder === "function" ? new TextDecoder("utf-8", { fatal: false }) : null;

  /* ── Safe DOM & Binary Helpers (zero innerHTML on untrusted text) ────────── */
  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }

  function hexBytes(u8, off, len) {
    var s = "";
    var end = Math.min(u8.length, off + len);
    for (var i = off; i < end; i++) {
      var b = u8[i];
      s += (b < 16 ? "0" : "") + b.toString(16);
    }
    return s;
  }

  function u64Str(dv, off) {
    var lo = dv.getUint32(off, true);
    var hi = dv.getUint32(off + 4, true);
    if (hi === 0) return String(lo);
    if (typeof BigInt === "function") {
      return (BigInt(lo) + (BigInt(hi) << 32n)).toString(10);
    }
    return String(lo + hi * 4294967296);
  }

  function u64Num(dv, off) {
    return dv.getUint32(off, true) + dv.getUint32(off + 4, true) * 4294967296;
  }

  function decodeUtf8(bytes) {
    if (!bytes || !bytes.length) return "";
    if (textDec) return textDec.decode(bytes);
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  function b64UrlEncode(u8) {
    var bin = "";
    var chunk = 0x4000;
    for (var i = 0; i < u8.length; i += chunk) {
      var sub = u8.subarray(i, Math.min(i + chunk, u8.length));
      bin += String.fromCharCode.apply(null, sub);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function compressRaw(u8) {
    if (typeof CompressionStream !== "function") {
      return Promise.reject(new Error("CompressionStream unavailable"));
    }
    var p = 0;
    var src = new ReadableStream({
      pull: function (ctrl) {
        if (p >= u8.length) ctrl.close();
        else { ctrl.enqueue(u8.subarray(p, p + 4096)); p += 4096; }
      }
    });
    var reader = src.pipeThrough(new CompressionStream("deflate-raw")).getReader();
    var chunks = [];
    var total = 0;
    function pump() {
      return reader.read().then(function (r) {
        if (r.done) {
          var out = new Uint8Array(total);
          var off = 0;
          for (var i = 0; i < chunks.length; i++) {
            out.set(chunks[i], off);
            off += chunks[i].byteLength;
          }
          return out;
        }
        chunks.push(r.value);
        total += r.value.byteLength;
        return pump();
      });
    }
    return pump();
  }

  function toU8(v) {
    if (!v) return null;
    if (v instanceof Uint8Array) return v;
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    return null;
  }

  function promptText() {
    var addr = state.cgaV6 || "fd00:b007::1";
    if (addr === "fd00:b007::1" || addr.length > 26) {
      return PROMPT_FALLBACK;
    }
    return "oe[" + addr + "]:/ $";
  }

  /* ── Syntax-Highlighted Terminal Output ──────────────────────────────────── */
  function appendToken(parent, tok) {
    var m = KEY_VAL_RE.exec(tok);
    if (m) {
      var k = m[1];
      var v = m[2];
      parent.appendChild(el("span", "tok-k", k));
      parent.appendChild(document.createTextNode("="));
      var vCls = "tok-val";
      if (v === "PASS" || v === "ok" || v === "BSV_OK" || v === "LIVE_GEMINI") vCls = "tok-ok";
      else if (v === "FAIL" || v === "BOE_BOMB" || k === "bcl_err" || (k === "rc" && v !== "0")) vCls = "tok-err";
      else if (v === "LOCAL_OFFLINE" || v === "OFFLINE_SEED" || v === "CACHE_HIT") vCls = "tok-p";
      parent.appendChild(el("span", vCls, v));
      return;
    }
    if (tok === "PASS" || tok === "BSV_OK" || tok === "OK") {
      parent.appendChild(el("span", "tok-ok", tok));
      return;
    }
    if (tok === "FAIL" || tok === "BOE_BOMB" || tok === "TAMPER" || tok === "ERR") {
      parent.appendChild(el("span", "tok-err", tok));
      return;
    }
    if (TAG_RE.test(tok) || ALLOWED_ROOT_RE.test(tok) || tok.indexOf("oe[") === 0 || tok.indexOf("fd00:") === 0) {
      parent.appendChild(el("span", "tok-p", tok));
      return;
    }
    parent.appendChild(document.createTextNode(tok));
  }

  function appendLine(text, kind) {
    if (!ui.cons) return;
    var row = el("div", "oe-line" + (kind ? " " + kind : ""));
    if (kind === "echo" || kind === "err") {
      row.textContent = text;
    } else {
      var parts = String(text).split(/(\s+)/);
      for (var i = 0; i < parts.length; i++) {
        var p = parts[i];
        if (!p) continue;
        if (/^\s+$/.test(p)) row.appendChild(document.createTextNode(p));
        else appendToken(row, p);
      }
    }
    ui.cons.appendChild(row);
    while (ui.cons.childNodes.length > MAX_LINES) {
      ui.cons.removeChild(ui.cons.firstChild);
    }
    ui.cons.scrollTop = ui.cons.scrollHeight;
  }

  function appendBlock(text, kind) {
    var lines = String(text).replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
    while (lines.length && lines[lines.length - 1] === "") lines.pop();
    for (var i = 0; i < lines.length; i++) {
      appendLine(lines[i], kind);
    }
  }

  function clearCons() {
    if (ui.cons) ui.cons.textContent = "";
  }

  function setProvPill(label, cls) {
    if (!ui.provPill) return;
    ui.provPill.textContent = label;
    ui.provPill.className = "oe-pill" + (cls ? " " + cls : "");
  }

  function setProvenance(badge) {
    var b = String(badge || "LOCAL_OFFLINE");
    state.provenance = b;
    var cls = (b === "LIVE_GEMINI" || b === "LOCAL_OFFLINE") ? "ok" : (b === "ERROR" ? "err" : "");
    setProvPill(b, cls);
  }

  function fmtErr(err) {
    if (!err) return "unknown error";
    var m = err.message ? String(err.message) : String(err);
    var c = err.code ? String(err.code) : "";
    return (c && m.indexOf(c) !== 0) ? (c + ": " + m) : m;
  }

  function setErr(msg) {
    state.lastError = String(msg || "");
    if (state.lastError) {
      setProvPill("ERROR", "err");
      appendLine("[!] " + state.lastError, "err");
    }
  }

  /* ── Layout Builder (Rio Tiled Dark Editor) ──────────────────────────────── */
  function buildUi(root) {
    root.textContent = "";
    ui.root = root;

    var top = el("header", "oe-top");
    ui.top = top;
    var topL = el("div", "oe-top-l");
    var brand = el("span", "oe-brand");
    brand.appendChild(el("b", "", "bootstrap"));
    ui.ver = el("span", "", " v0.1"); brand.appendChild(ui.ver);
    topL.appendChild(brand);
    topL.appendChild(el("span", "oe-sep", "|"));
    ui.topAddr = el("span", "oe-addr", "oe[fd00:b007::1]");
    topL.appendChild(ui.topAddr);

    var topR = el("div", "oe-top-r");
    ui.provPill = el("span", "oe-pill", state.provenance);
    topR.appendChild(ui.provPill);
    ui.isoPill = el("span", "oe-pill iso oe-hide-sm", "crossOriginIsolated: " + String(state.crossOriginIsolated));
    topR.appendChild(ui.isoPill);
    ui.bootStat = el("span", "oe-stat", "boot: --");
    topR.appendChild(ui.bootStat);

    ui.btnHtml = el("button", "oe-btn", "export .html");
    ui.btnHtml.type = "button";
    ui.btnHtml.addEventListener("click", function () { exportHtml(); });
    topR.appendChild(ui.btnHtml);

    ui.btnBoe = el("button", "oe-btn", "export .boe");
    ui.btnBoe.type = "button";
    ui.btnBoe.addEventListener("click", function () { exportBoe(); });
    topR.appendChild(ui.btnBoe);

    ui.btnInsp = el("button", "oe-btn oe-btn-insp", "insp");
    ui.btnInsp.type = "button";
    ui.btnInsp.addEventListener("click", function () {
      ui.grid.classList.toggle("insp-open");
    });
    topR.appendChild(ui.btnInsp);

    top.appendChild(topL);
    top.appendChild(topR);

    var grid = el("div", "oe-grid");
    ui.grid = grid;

    /* Primary terminal pane */
    var termPane = el("section", "oe-pane oe-term-pane");
    termPane.setAttribute("aria-label", "Terminal console");
    var termHdr = el("div", "oe-pane-hdr");
    termHdr.appendChild(el("span", "p-path", "/ctl/cons"));
    ui.termMeta = el("span", "p-meta", "BCL-1 · net=0");
    termHdr.appendChild(ui.termMeta);
    termPane.appendChild(termHdr);

    ui.cons = el("div", "oe-cons");
    ui.cons.setAttribute("role", "log");
    ui.cons.setAttribute("aria-live", "polite");
    termPane.appendChild(ui.cons);

    var pbar = el("form", "oe-prompt-bar");
    pbar.setAttribute("autocomplete", "off");
    ui.ps1 = el("span", "oe-ps1", PROMPT_FALLBACK);
    ui.cmd = el("input", "oe-cmd");
    ui.cmd.id = "oe-cmd-input";
    ui.cmd.name = "oe_cmd";
    ui.cmd.type = "text";
    ui.cmd.autocomplete = "off";
    ui.cmd.spellcheck = false;
    ui.cmd.placeholder = "help | demo f1..f5 | field step 2 | export --html";
    ui.cmd.setAttribute("aria-label", "BCL-1 command input");
    pbar.appendChild(ui.ps1);
    pbar.appendChild(ui.cmd);
    pbar.addEventListener("submit", onSubmit);
    ui.cmd.addEventListener("keydown", onCmdKeyDown);
    termPane.addEventListener("click", function (ev) {
      if (ev.target === ui.btnHtml || ev.target === ui.btnBoe) return;
      var sel = globalThis.getSelection ? String(globalThis.getSelection()) : "";
      if (!sel) ui.cmd.focus();
    });
    termPane.appendChild(pbar);

    /* Right inspector stack */
    var insp = el("aside", "oe-insp");
    insp.setAttribute("aria-label", "Live kernel inspector");

    /* Section 1: Identity, PCR[0..6], /ctl/status, /net/calc */
    var sId = el("div", "oe-sec");
    var sIdH = el("div", "oe-pane-hdr");
    sIdH.appendChild(el("span", "p-path", "/ctl/status · PCR[0..6]"));
    ui.metaWasm = el("span", "p-meta", "");
    sIdH.appendChild(ui.metaWasm);
    sId.appendChild(sIdH);

    var sIdB = el("div", "oe-sec-body");
    var kvId = el("div", "oe-kv");
    ui.vRoot = addKv(kvId, "root_id", "--", "pur");
    ui.vCga = addKv(kvId, "cga_v6", "--", "org");
    ui.vNat64 = addKv(kvId, "nat64_v4", "--", "");
    ui.vMode = addKv(kvId, "mode", "--", "");
    sIdB.appendChild(kvId);

    ui.pcrBox = el("div", "oe-pcr");
    ui.pcrHex = [];
    for (var p = 0; p < 7; p++) {
      var pr = el("div", "oe-pcr-row");
      pr.appendChild(el("span", "oe-pcr-idx", "PCR[" + p + "]"));
      var ph = el("span", "oe-pcr-hex", "--");
      pr.appendChild(ph);
      ui.pcrBox.appendChild(pr);
      ui.pcrHex.push(ph);
    }
    sIdB.appendChild(ui.pcrBox);

    sIdB.appendChild(el("div", "oe-sub-sep"));
    var kvSt = el("div", "oe-kv");
    ui.vStatus = addKv(kvSt, "/ctl/status", "--", "");
    ui.vNetCalc = addKv(kvSt, "/net/calc", "--", "");
    sIdB.appendChild(kvSt);
    sId.appendChild(sIdB);
    insp.appendChild(sId);

    /* Section 2: /mem/fb 32x32 FieldLab half-block raster */
    var sFb = el("div", "oe-sec");
    var sFbH = el("div", "oe-pane-hdr");
    sFbH.appendChild(el("span", "p-path", "/mem/fb · 32x32 FieldLab"));
    ui.btnStep = el("button", "oe-btn mini", "field step 2");
    ui.btnStep.type = "button";
    ui.btnStep.addEventListener("click", function () { runCommand("field step 2", false); });
    sFbH.appendChild(ui.btnStep);
    sFb.appendChild(sFbH);

    var fbWrap = el("div", "oe-fb-wrap");
    ui.fb = el("div", "oe-fb");
    ui.fb.setAttribute("aria-label", "FieldLab 32 by 32 wave raster");
    fbCells = [];
    for (var r = 0; r < 16; r++) {
      var fbRow = el("div", "oe-fb-r");
      for (var c = 0; c < 32; c++) {
        var sp = el("span", "f0 b0", "\u2580");
        fbRow.appendChild(sp);
        fbCells.push(sp);
      }
      ui.fb.appendChild(fbRow);
    }
    fbWrap.appendChild(ui.fb);
    var fbLeg = el("div", "oe-fb-legend");
    ui.fbInfo = el("span", "", "awaiting /mem/fb");
    fbLeg.appendChild(ui.fbInfo);
    fbLeg.appendChild(el("span", "", "0.8m..2.0m"));
    fbWrap.appendChild(fbLeg);
    sFb.appendChild(fbWrap);
    insp.appendChild(sFb);

    /* Section 3: /proof/lineage 256B BLN1 chain */
    var sBln = el("div", "oe-sec");
    var sBlnH = el("div", "oe-pane-hdr");
    sBlnH.appendChild(el("span", "p-path", "/proof/lineage · BLN1"));
    ui.blnCnt = el("span", "p-meta", "0 rec");
    sBlnH.appendChild(ui.blnCnt);
    sBln.appendChild(sBlnH);

    var blnB = el("div", "oe-sec-body");
    ui.blnTip = el("div", "oe-bln-tip", "tip: --");
    blnB.appendChild(ui.blnTip);
    ui.blnList = el("div", "oe-bln-list");
    blnB.appendChild(ui.blnList);
    sBln.appendChild(blnB);
    insp.appendChild(sBln);

    grid.appendChild(termPane);
    grid.appendChild(insp);

    /* Bottom chord strip */
    var bar = el("footer", "oe-chords");
    ui.bar = bar;
    for (var i = 0; i < CHORDS.length; i++) {
      (function (ch) {
        var b = el("button", "oe-chord");
        b.type = "button";
        b.appendChild(el("b", "", "[" + ch.key + "]"));
        b.appendChild(document.createTextNode(" " + ch.label));
        b.addEventListener("click", function () { triggerChord(ch); });
        bar.appendChild(b);
      })(CHORDS[i]);
    }
    bar.appendChild(el("span", "oe-chord-sp"));
    bar.appendChild(el("span", "oe-chord-hint oe-hide-sm", "Up/Down history · Alt+1..5"));

    root.appendChild(top);
    root.appendChild(grid);
    root.appendChild(bar);
  }

  function addKv(parent, key, val, cls) {
    parent.appendChild(el("span", "k", key));
    var v = el("span", "v" + (cls ? " " + cls : ""), val);
    parent.appendChild(v);
    return v;
  }

  /* ── Inspector Refresh (reads real bytes from WASM) ──────────────────────── */
  function readPathBytes(path, maxLen) {
    if (!oe || typeof oe.readFile !== "function") return null;
    try {
      return toU8(oe.readFile(path, maxLen || 8192));
    } catch (_e) {
      return null;
    }
  }

  function pixCls(v) {
    if (v === 255) return "w";
    var idx = Math.floor((v * 15) / 250);
    if (idx < 0) idx = 0;
    if (idx > 15) idx = 15;
    return idx.toString(16);
  }

  function renderFb(raw) {
    var bytes = toU8(raw);
    if (!bytes || bytes.length < 1024) {
      ui.fbInfo.textContent = "empty";
      return;
    }
    var minV = 255, maxV = 0, walls = 0;
    for (var r = 0; r < 16; r++) {
      var y0 = r * 2;
      var y1 = y0 + 1;
      for (var c = 0; c < 32; c++) {
        var v0 = bytes[y0 * 32 + c];
        var v1 = bytes[y1 * 32 + c];
        if (v0 === 255) walls++; else { if (v0 < minV) minV = v0; if (v0 > maxV) maxV = v0; }
        if (v1 === 255) walls++; else { if (v1 < minV) minV = v1; if (v1 > maxV) maxV = v1; }
        fbCells[r * 32 + c].className = "f" + pixCls(v0) + " b" + pixCls(v1);
      }
    }
    ui.fbInfo.textContent = lastFieldSummary + " · w=" + walls + " [" + minV + ".." + maxV + "]";
  }

  function renderLineage(raw) {
    var bytes = toU8(raw);
    ui.blnList.textContent = "";
    if (!bytes || bytes.length < 64) {
      ui.blnCnt.textContent = "0 rec";
      ui.blnTip.textContent = "tip: --";
      return;
    }
    var dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    var magic = dv.getUint32(0, true);
    if (magic !== 0x314E4C42) {
      ui.blnCnt.textContent = "invalid";
      return;
    }
    var count = dv.getUint16(6, true);
    var avail = Math.floor((bytes.length - 64) / 256);
    var n = Math.min(count, avail);
    ui.blnCnt.textContent = n + " rec";
    ui.blnTip.textContent = "tip: " + hexBytes(bytes, 32, 16);

    var recs = [];
    for (var i = 0; i < n; i++) {
      var o = 64 + i * 256;
      var act = bytes[o + 33];
      recs.push({
        seq: u64Num(dv, o + 8),
        gasB: dv.getUint32(o + 24, true),
        gasA: dv.getUint32(o + 28, true),
        act: ACT_NAMES[act] || ("ACT_" + act),
        bsv: dv.getUint16(o + 34, true),
        dig: hexBytes(bytes, o + 224, 6)
      });
    }
    recs.sort(function (a, b) { return b.seq - a.seq; });
    var show = Math.min(recs.length, MAX_BLN_SHOW);
    for (var j = 0; j < show; j++) {
      var it = recs[j];
      var row = el("div", "oe-bln-row");
      row.appendChild(el("span", "bs", "#" + it.seq));
      row.appendChild(el("span", "ba", it.act));
      row.appendChild(el("span", "bg", it.gasB + "->" + it.gasA));
      row.appendChild(el("span", "bd", it.dig));
      ui.blnList.appendChild(row);
    }
  }

  function renderStatusAndNet() {
    var stBytes = readPathBytes("/ctl/status", 128);
    if (stBytes && stBytes.length >= 96) {
      var sdv = new DataView(stBytes.buffer, stBytes.byteOffset, stBytes.byteLength);
      if (sdv.getUint32(0, true) === 0x4C544342) {
        var steps = u64Str(sdv, 24);
        var nsCalls = u64Str(sdv, 32);
        var mode = sdv.getUint32(12, true);
        var tick = u64Str(sdv, 88);
        var modeLbl = ["COLD", "WARM", "FORK", "REPLAY"][mode] || String(mode);
        ui.vMode.textContent = modeLbl + " · tick=" + tick;
        ui.vStatus.textContent = "steps=" + steps + " ns=" + nsCalls;
      }
    }

    var netBytes = readPathBytes("/net/calc", 64);
    if (netBytes && netBytes.length >= 64) {
      var ndv = new DataView(netBytes.buffer, netBytes.byteOffset, netBytes.byteLength);
      var qObs = u64Str(ndv, 0);
      var qMax = u64Str(ndv, 8);
      var dObsUs = Math.floor(u64Num(ndv, 16) / 1000);
      var dMaxUs = Math.floor(u64Num(ndv, 24) / 1000);
      var drop = ndv.getUint32(52, true);
      ui.vNetCalc.textContent = "Q " + qObs + "/" + qMax + " D " + dObsUs + "/" + dMaxUs + "us drop=" + drop;
    }
  }

  function applyBootInfo(br) {
    if (!br) return;
    if (br.rootId) state.rootId = String(br.rootId);
    if (br.cgaV6) state.cgaV6 = String(br.cgaV6);
    if (br.nat64V4) state.nat64V4 = String(br.nat64V4);
    if (Array.isArray(br.pcr)) state.pcr = br.pcr.slice(0, 7).map(String);
    if (br.report && typeof br.report.bootMode === "number") {
      var ml = ["COLD", "WARM", "FORK", "REPLAY"][br.report.bootMode] || String(br.report.bootMode);
      ui.vMode.textContent = ml;
    }
  }

  function updateMeta() { ui.termMeta.textContent = "BCL-1 · cmds=" + state.cmdCount + " · net=0"; }
  function setNat64Label(t) {
    natLbl = t ? String(t) : "";
    ui.vNat64.textContent = ((!state.nat64V4 || state.nat64V4 === "0.0.0.0") && natLbl) ? natLbl : (state.nat64V4 || "--");
  }

  function syncReport() {
    ui.vRoot.textContent = state.rootId ? state.rootId.slice(0, 20) + ".." : "--";
    ui.vRoot.title = state.rootId;
    ui.vCga.textContent = state.cgaV6 || "--";
    ui.vCga.title = state.cgaV6;
    setNat64Label(natLbl);
    ui.topAddr.textContent = "oe[" + (state.cgaV6 || "fd00:b007::1") + "]";
    ui.ps1.textContent = promptText();

    for (var i = 0; i < 7; i++) {
      var h = state.pcr[i] || "";
      ui.pcrHex[i].textContent = h ? h.slice(0, 24) : "--";
      ui.pcrHex[i].title = h;
    }
  }

  function readLiveReport() {
    if (!oe || !oe.exports || typeof oe.exports.oe_arena_ctl !== "function" || !oe.memory) {
      return false;
    }
    try {
      var r = oe.exports.oe_arena_ctl(5, 0, 0);
      var m = new Uint8Array(oe.memory.buffer);
      if (r < 0 || r + 576 > m.length) return false;
      var pcr = [];
      for (var i = 0; i < 7; i++) pcr.push(hexBytes(m, r + 288 + i * 32, 32));
      var cgaParts = [];
      for (var j = 0; j < 8; j++) cgaParts.push(hexBytes(m, r + 208 + j * 2, 2));
      var v4 = m[r + 59] + "." + m[r + 58] + "." + m[r + 57] + "." + m[r + 56];
      var rootHex = hexBytes(m, r + 144, 32);
      var bm = m[r + 8];
      applyBootInfo({
        rootId: rootHex,
        cgaV6: cgaParts.join(":"),
        nat64V4: v4,
        pcr: pcr,
        report: { bootMode: bm }
      });
      if (lastBootInfo) {
        lastBootInfo.rootId = rootHex;
        lastBootInfo.cgaV6 = state.cgaV6;
        lastBootInfo.nat64V4 = v4;
        lastBootInfo.pcr = pcr;
      }
      return true;
    } catch (_e) {
      return false;
    }
  }

  function refreshLiveState(res) {
    var gotLive = readLiveReport();
    if (res && typeof res === "object") {
      var rv = res.rootId || res.root;
      if (rv && (!gotLive || !state.rootId || String(rv).length >= state.rootId.length)) {
        state.rootId = String(rv);
      }
      var cv = res.cgaV6 || res.cga;
      if (cv && (!gotLive || !state.cgaV6 || String(cv).length >= state.cgaV6.length)) {
        state.cgaV6 = String(cv);
      }
      if (res.nat64V4) state.nat64V4 = String(res.nat64V4);
      if (res.airgap != null) natLbl = res.airgap ? "0.0.0.0 (airgap)" : "";
      if (Array.isArray(res.pcr) && res.pcr.length) {
        state.pcr = res.pcr.slice(0, 7).map(String);
      } else if (res.pcr0 && (!gotLive || !state.pcr[0] || String(res.pcr0).length >= state.pcr[0].length)) {
        state.pcr[0] = String(res.pcr0);
      }
      if (lastBootInfo) {
        lastBootInfo.rootId = state.rootId;
        lastBootInfo.cgaV6 = state.cgaV6;
        lastBootInfo.nat64V4 = state.nat64V4;
        lastBootInfo.pcr = state.pcr.slice(0, 7);
        if (res.epoch !== undefined) lastBootInfo.epoch = res.epoch;
        if (res.lineage !== undefined) lastBootInfo.lineage = res.lineage;
      }
    }
    refreshAll();
  }

  function refreshAll() {
    syncReport();
    renderStatusAndNet();
    if (oe && typeof oe.readFb === "function") {
      try { renderFb(oe.readFb()); } catch (_e) {}
    } else {
      renderFb(readPathBytes("/mem/fb"));
    }
    var bln = null;
    if (oe && typeof oe.readLineage === "function") {
      try { bln = oe.readLineage(); } catch (_e) {}
    }
    renderLineage(bln || readPathBytes("/proof/lineage"));
    updateMeta();
  }

  /* ── Downloads & Quine Export ────────────────────────────────────────────── */
  function triggerDownload(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = el("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function exportBoe() {
    if (!oe || typeof oe.exportBoe !== "function") {
      setErr("export .boe unavailable: runtime not booted");
      return;
    }
    try {
      var raw = toU8(oe.exportBoe());
      if (!raw || !raw.length) {
        setErr("export .boe returned empty container");
        return;
      }
      var blob = new Blob([raw], { type: "application/octet-stream" });
      triggerDownload(blob, "bootstrap-state.boe");
      appendLine("export --boe PASS bytes=" + raw.length + " file=bootstrap-state.boe");
    } catch (err) {
      setErr("export .boe failed: " + fmtErr(err));
    }
  }

  async function exportHtml(overrideBoe, opts) {
    try {
      var hashStr = "";
      var raw = toU8(overrideBoe) ||
        (oe && typeof oe.exportBoe === "function" ? toU8(oe.exportBoe()) : null);
      if (raw && raw.length) {
        var deflated = await compressRaw(raw);
        hashStr = "#boe=v1." + b64UrlEncode(deflated);
      }
      var clone = document.documentElement.cloneNode(true);
      var mount = clone.querySelector("#oe-root");
      if (mount) mount.textContent = "";
      var stripped = false;
      var dropIds = ["#oe-byok", "#oe-codesign", "#oe-live", "#oe-live-style", "#oe-live-bar"];
      for (var d = 0; d < dropIds.length; d++) {
        var node = clone.querySelector(dropIds[d]);
        if (node && node.parentNode) {
          node.parentNode.removeChild(node);
          stripped = true;
        }
      }
      if (stripped || (opts && opts.offline)) {
        var csp = clone.querySelector('meta[http-equiv="Content-Security-Policy"]');
        if (csp) {
          csp.setAttribute(
            "content",
            "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'none'; img-src data: blob:; worker-src blob:;"
          );
        }
      }
      var pay = clone.querySelector("#oe-payload");
      if (pay) {
        var src = pay.textContent
          .replace(/window\.__OE_INIT_HASH__=[^;]*;/g, "")
          .replace(/window\.__OE_BOE_B64__=[^;]*;/g, "");
        if (hashStr) {
          src += "window.__OE_INIT_HASH__=" + JSON.stringify(hashStr) + ";";
        }
        pay.textContent = src;
      }
      var fname = (opts && opts.filename) ? String(opts.filename) : "bootstrap-snapshot.html";
      var docText = "<!doctype html>\n" + clone.outerHTML + "\n";
      var blob = new Blob([docText], { type: "text/html;charset=utf-8" });
      triggerDownload(blob, fname);
      appendLine("export --html PASS bytes=" + docText.length + " hash_len=" + hashStr.length + " file=" + fname);
      return { bytes: docText.length, hashLen: hashStr.length, filename: fname };
    } catch (err) {
      setErr("export .html failed: " + fmtErr(err));
      return null;
    }
  }

  /* ── Command Execution & Keyboard Chords ─────────────────────────────────── */
  function runOeCmd(cmd, demoTag) {
    if (cmd === "export --html" || cmd === "share --html") {
      state.cmdCount++;
      exportHtml();
      refreshAll();
      return;
    }
    if (cmd === "export --boe" || cmd === "share --boe") {
      state.cmdCount++;
      exportBoe();
      refreshAll();
      return;
    }
    if (!oe || typeof oe.cmd !== "function") {
      setErr("runtime not ready");
      return;
    }
    try {
      var full = oe.cmd(cmd);
      var out = typeof full === "string" ? full : "";
      var delta = out;
      if (lastCons && out.indexOf(lastCons) === 0) {
        delta = out.slice(lastCons.length);
      }
      lastCons = out;
      if (delta) appendBlock(delta);
      if (cmd.indexOf("field step") === 0 || cmd === "demo f5") {
        var fm = /drift=(-?\d+)/.exec(delta || out);
        var sm = /total=(\d+)/.exec(delta || out) || /steps=(\d+)/.exec(delta || out);
        lastFieldSummary = "s=" + (sm ? sm[1] : "?") + " d=" + (fm ? fm[1] : "0");
      }
      if (demoTag) state.lastDemo = demoTag;
      else if (/^demo\s+(f[1-5])\b/i.test(cmd)) state.lastDemo = cmd.slice(5, 7).toLowerCase();
      state.cmdCount++;
      state.lastError = "";
      setProvPill(state.provenance, "ok");
    } catch (err) {
      setErr(fmtErr(err));
    }
    refreshAll();
  }

  function runCommand(raw, echoCmd, demoTag) {
    var cmd = String(raw || "").trim();
    if (!cmd) return;
    if (cmd === "clear" || cmd === "cls" || cmd === "@clear") {
      clearCons();
      return;
    }
    if (echoCmd !== false) appendLine(promptText() + " " + cmd, "echo");
    if (cmdInterceptor) {
      try {
        var iRes = cmdInterceptor(cmd);
        if (iRes && typeof iRes.then === "function") {
          iRes.then(function (handled) {
            if (!handled) runOeCmd(cmd, demoTag);
            else refreshAll();
          }, function (err) {
            setErr(fmtErr(err));
            refreshAll();
          });
          return;
        }
        if (iRes) {
          refreshAll();
          return;
        }
      } catch (err) {
        setErr(fmtErr(err));
        refreshAll();
        return;
      }
    }
    runOeCmd(cmd, demoTag);
  }

  function triggerChord(ch) {
    if (ch.cmd === "@clear") {
      clearCons();
      return;
    }
    runCommand(ch.cmd, true, ch.demo);
  }

  function onSubmit(ev) {
    ev.preventDefault();
    var line = ui.cmd.value;
    ui.cmd.value = "";
    if (!line.trim()) return;
    if (history[history.length - 1] !== line) {
      history.push(line);
      if (history.length > MAX_HIST) history.shift();
    }
    histIdx = history.length;
    histDraft = "";
    runCommand(line, true);
  }

  function onCmdKeyDown(ev) {
    if (ev.key === "ArrowUp") {
      if (!history.length) return;
      ev.preventDefault();
      if (histIdx === history.length) histDraft = ui.cmd.value;
      if (histIdx > 0) histIdx--;
      ui.cmd.value = history[histIdx];
    } else if (ev.key === "ArrowDown") {
      if (!history.length) return;
      ev.preventDefault();
      if (histIdx < history.length - 1) {
        histIdx++;
        ui.cmd.value = history[histIdx];
      } else {
        histIdx = history.length;
        ui.cmd.value = histDraft;
      }
    }
  }

  function onGlobalKeyDown(ev) {
    if (ev.ctrlKey || ev.metaKey) return;
    var active = document.activeElement;
    var tag = active && active.tagName ? active.tagName.toUpperCase() : "";
    if ((tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") &&
        (active !== ui.cmd || ui.cmd.value.length > 0) && !ev.altKey) {
      return;
    }
    var k = ev.key.toLowerCase();
    for (var i = 0; i < CHORDS.length; i++) {
      if (CHORDS[i].key === k) {
        ev.preventDefault();
        triggerChord(CHORDS[i]);
        return;
      }
    }
  }

  /* ── Boot Sequence (uses globalThis.OEHAL & window.__OE_WASM_B64__) ──────── */
  async function bootOe() {
    var t0 = (globalThis.performance && performance.now) ? performance.now() : Date.now();
    var meta = globalThis.__OE_META__ || {};
    if (meta.wasmRawBytes) {
      ui.metaWasm.textContent = Math.round(meta.wasmRawBytes / 1024) + " KiB";
    }
    var hal = globalThis.OEHAL;
    var wasmB64 = globalThis.__OE_WASM_B64__;
    if (!hal) {
      setErr("OEHAL missing (hal_browser.js not loaded)");
      return;
    }
    if (!wasmB64) {
      setErr("__OE_WASM_B64__ missing");
      return;
    }

    var bootHash = globalThis.location && globalThis.location.hash
      ? globalThis.location.hash
      : (globalThis.__OE_INIT_HASH__ || "");

    try {
      var wasmComp = hal.b64ToBytes(wasmB64);
      var wasmBytes = await hal.inflateCapped(wasmComp, 16 * 1024 * 1024);
      oe = await hal.createOE(wasmBytes, {});
      var br = await oe.boot();
      if (!br || br.rc !== 0) {
        throw new Error("oe_boot rc=" + (br ? br.rc : "null"));
      }
      lastBootInfo = br;
      applyBootInfo(br);

      if (bootHash && bootHash.indexOf("#boe=v1.") === 0) {
        try {
          var hRes = await oe.importFragment(bootHash);
          if (!hRes) throw new Error("invalid #boe=v1. fragment");
          if (hRes.rc < 0) throw new Error("importBoe rc=" + hRes.rc);
          readLiveReport();
          appendLine("hash #boe=v1. import PASS bytes=" + hRes.bytes);
        } catch (hErr) {
          var hMsg = fmtErr(hErr);
          state.lastError = hMsg;
          appendLine("hash #boe=v1. FAIL " + hMsg, "err");
        }
      }

      var t1 = (globalThis.performance && performance.now) ? performance.now() : Date.now();
      state.bootMs = Math.round((t1 - t0) * 10) / 10;
      state.ready = true;
      state.provenance = "LOCAL_OFFLINE";
      setProvPill(state.provenance, state.lastError ? "err" : "ok");
      ui.bootStat.textContent = "boot: " + state.bootMs + "ms";

      syncReport();
      appendLine("bootstrap v0.1 · B0..B6 genesis sealed in " + state.bootMs + "ms prov=" + state.provenance, "banner");
      appendLine("  B0 POST -> B1 IDENTITY -> B2 BSC1 BSV_OK -> B3 CLU-128 -> B4 9PX -> B5 BNC-FDA -> B6 SEAL", "banner");
      if (state.rootId) appendLine("  root_id=" + state.rootId.slice(0, 32) + " cga=" + state.cgaV6 + " nat64=" + state.nat64V4, "banner");
      var initConsBytes = readPathBytes("/ctl/cons", 8192);
      if (initConsBytes && initConsBytes.length) {
        lastCons = decodeUtf8(initConsBytes);
        appendBlock(lastCons);
      }
      refreshAll();
    } catch (err) {
      var tFail = (globalThis.performance && performance.now) ? performance.now() : Date.now();
      state.bootMs = Math.round((tFail - t0) * 10) / 10;
      ui.bootStat.textContent = "boot: ERR";
      setErr(fmtErr(err));
    }
  }

  function init() {
    var root = document.getElementById("oe-root");
    if (!root) return;
    buildUi(root);
    globalThis.__OE_RDC1__ = {
      getOE: function () { return oe; },
      getBootInfo: function () { return lastBootInfo; },
      refreshLiveState: refreshLiveState,
      bumpCmdCount: function () { state.cmdCount++; updateMeta(); },
      setVersion: function (v) { ui.ver.textContent = " " + (v || "v0.1"); },
      setNat64Label: setNat64Label,
      appendLine: appendLine,
      setProvenance: setProvenance,
      registerInterceptor: function (fn) {
        cmdInterceptor = typeof fn === "function" ? fn : null;
      },
      getDom: function () {
        return {
          root: ui.root,
          header: ui.top,
          chords: ui.bar,
          log: ui.cons,
          input: ui.cmd
        };
      },
      exportOfflineHtml: function (boeBytes) {
        return exportHtml(boeBytes, { offline: true, filename: "bootstrap-world.html" });
      }
    };
    document.addEventListener("keydown", onGlobalKeyDown);
    bootOe();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
