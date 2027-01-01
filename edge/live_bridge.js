/* bootstrap v0.3 — Live Co-Design Oracle Bridge (zero storage, zero external deps) */
(function () {
  "use strict";

  var MAX_POLL_MS = 10000;
  var POLL_STEP_MS = 25;
  var MAX_BYOK_BYTES = 262144;
  var SVG_NS = ["http", "//www.w3.org/2000/svg"].join(":");
  var DEFAULT_BOOT_BKIR = "@1 d1l\nC u0=LUT:crc32c_t8 g=32 m=128\nN ring(4,2M,4K->100M@100u)\nK ag=^net:none,^clu:u0,^mem:16K\nS /net/ext:-*\nP airgap no_esc\nW boot(ag)|SEAL";
  var DEFAULT_SYNTH_GOAL = "4-node low-latency ring";
  var DEFAULT_CEGAR_GOAL = "repair unsafe network bound";
  var DEFAULT_TOURN_GOAL = "fast airgap mesh";
  var DEFAULT_SPIKE_PRIO = "zero alert drops";
  var DEFAULT_FLOOD_PRIO = "stable physics wave";
  var FAULT_KINDS = { bnc: 1, cap: 1, cfl: 1, clu: 1 };
  var MORPH_KINDS = { spike: 1, flood: 1, breach: 1 };
  var STAGES = [
    ["intent", "\u2460 Intent"],
    ["gemini", "\u2461 Gemini"],
    ["sig0", "\u2462 \u03a3\u2080 Gate"],
    ["bios", "\u2463 Micro-BIOS"],
    ["quine", "\u2464 Quine"]
  ];

  var api = null, cs = null, ledger = null, client = null;
  var byokBlobUrl = null, byokWorker = null, busy = false, ui = {};
  var currentMode = "offline", lastProv = "LOCAL_OFFLINE";
  var activeBkir = DEFAULT_BOOT_BKIR, activeSpec = null;
  var lastApiMs = 0, lastProofMs = 0, runApiMs = 0, runProofMs = 0, stepMark = 0;
  var unsafeExec = 0, unsafeTotal = 0, bootSynced = false;

  function nowMs() {
    return (globalThis.performance && performance.now) ? performance.now() : Date.now();
  }
  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }
  function svgEl(tag, attrs, txt) {
    var n = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      var ks = Object.keys(attrs);
      for (var i = 0; i < ks.length; i++) n.setAttribute(ks[i], String(attrs[ks[i]]));
    }
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }
  function stripQuotes(s) {
    var t = String(s || "").trim();
    if (t.length >= 2) {
      var a = t.charAt(0), b = t.charAt(t.length - 1);
      if ((a === '"' && b === '"') || (a === "'" && b === "'")) return t.slice(1, -1).trim();
    }
    return t;
  }
  function errMsg(e) { return e && e.message ? String(e.message) : String(e); }
  function detectMode() {
    var p = globalThis.location ? String(globalThis.location.protocol || "") : "";
    return (p === "http:" || p === "https:") ? "edge" : "offline";
  }
  function edgeOrigin() {
    var p = globalThis.location ? String(globalThis.location.protocol || "") : "";
    return (p === "http:" || p === "https:") ? String(globalThis.location.origin || "").replace(/\/+$/, "") : "";
  }
  function logLine(t, cls) { if (api && api.appendLine) api.appendLine(String(t), cls || ""); }
  function bumpCmd() { if (api && api.bumpCmdCount) api.bumpCmdCount(); }

  function setStage(id, st, tip) {
    var n = ui.stages && ui.stages[id];
    if (!n) return;
    n.className = "oe-lv-stg" + ((st === "active" || st === "pass" || st === "blocked") ? " " + st : "");
    if (tip) n.title = String(tip);
  }
  function resetStages() {
    for (var i = 0; i < STAGES.length; i++) {
      if (STAGES[i][0] !== "quine") setStage(STAGES[i][0], "idle", "");
    }
  }
  function setStory(t, tone) {
    if (!ui.story) return;
    ui.story.textContent = String(t || "");
    ui.story.title = ui.story.textContent;
    ui.story.className = "oe-lv-story" + ((tone === "ok" || tone === "warn" || tone === "err") ? " " + tone : "");
  }
  function updateLat(a, p) {
    if (ui.latSplit) ui.latSplit.textContent = "API:" + Math.max(0, Math.round(a || 0)) + "ms \u00b7 Proof:" + Math.max(0, Math.round(p || 0)) + "ms";
  }
  function updateShield(snap) {
    if (!ui.shield) return;
    var blk = Math.max(unsafeTotal, snap ? (snap.unsafeBlocked || snap.sig0Rejects || 0) : 0);
    var exe = Math.max(unsafeExec, snap ? (snap.unsafeExecuted || 0) : 0);
    ui.shield.textContent = "Unsafe Exec: " + exe + "/" + blk;
    ui.shield.className = exe > 0 ? "oe-lv-shield err" : "oe-lv-shield";
  }

  function explainWit(wit) {
    if (cs && typeof cs.explainBswWitness === "function") {
      try {
        var r = cs.explainBswWitness(wit);
        if (r && r.plainEnglish) return (r.title ? r.title + ": " : "") + r.plainEnglish;
        if (typeof r === "string" && r.trim()) return r.trim();
      } catch (_e) {}
    }
    var code = (wit && (wit.bsv !== undefined ? wit.bsv : wit.code)) || 0;
    return "\u03a3\u2080 rejected unsafe kernel (0x" + (Number(code) & 0xff).toString(16) + ") before boot.";
  }

  function summarizeSpec(bkir, overrideObj, nat64Hint) {
    var s = overrideObj || null;
    if (!s && cs && typeof cs.summarizeKernelSpec === "function") {
      try { s = cs.summarizeKernelSpec(String(bkir || "")); } catch (_e) {}
    }
    var topo = (s && s.topology && s.topology !== "unknown") ? String(s.topology).toLowerCase() : "ring";
    if (topo !== "ring" && topo !== "star" && topo !== "mesh" && topo !== "chain") topo = "ring";
    var n = (s && s.nodeCount >= 2) ? Math.min(16, Math.round(s.nodeCount)) : 4;
    var cluN = (s && Array.isArray(s.clus) && s.clus.length) ? s.clus.length : 1;
    var airgap = s ? Boolean(s.airgap) : true;
    var nh = (typeof nat64Hint === "string") ? nat64Hint.trim() : "";
    if (nh && nh !== "--") airgap = (nh === "0.0.0.0" || nh.indexOf("0.0.0.0") === 0);
    var rate = (s && s.rateLabel) ? String(s.rateLabel).replace("->", "\u2192") : "2M\u2192100M@100u";
    var buf = (s && s.bufLabel) ? " \u00b7 " + s.bufLabel : "";
    var cfl = (s && s.cflEnabled) ? " \u00b7 CFL" : "";
    return {
      topology: topo, nodeCount: n, cluCount: cluN, airgap: airgap,
      caption: topo + "(" + n + ") \u00b7 clu=" + cluN + " \u00b7 " + rate + buf + cfl,
      summary: n + "-node " + topo + " \u00b7 " + (airgap ? "Strict Airgap" : "NAT64") + " \u00b7 " + rate
    };
  }

  function applyNat64(spec) {
    if (api && typeof api.setNat64Label === "function") {
      api.setNat64Label(spec && spec.airgap ? "0.0.0.0 (airgap)" : "");
    }
  }

  function nodeCoords(topo, n, w, h) {
    var pts = [], cx = w / 2, cy = h / 2, i, a;
    if (topo === "chain") {
      var span = Math.max(1, w - 48);
      for (i = 0; i < n; i++) {
        pts.push([Math.round((24 + span * i / (n - 1)) * 10) / 10, n > 8 ? cy + (i % 2 ? 9 : -9) : cy]);
      }
      return pts;
    }
    var rx = Math.min(topo === "star" ? 118 : 112, cx - 22), ry = Math.min(topo === "star" ? 17 : 20, cy - 8);
    if (topo === "star") {
      var sc = Math.max(1, n - 1);
      var off = sc === 2 ? 0 : (sc % 4 === 0 ? -Math.PI / 4 : -Math.PI / 2);
      pts.push([cx, cy]);
      for (i = 0; i < n - 1; i++) {
        a = off + 2 * Math.PI * i / sc;
        pts.push([Math.round((cx + Math.cos(a) * rx) * 10) / 10, Math.round((cy + Math.sin(a) * ry) * 10) / 10]);
      }
      return pts;
    }
    for (i = 0; i < n; i++) {
      a = -Math.PI / 2 + 2 * Math.PI * i / n;
      pts.push([Math.round((cx + Math.cos(a) * rx) * 10) / 10, Math.round((cy + Math.sin(a) * ry) * 10) / 10]);
    }
    return pts;
  }

  function renderTopo(bkir, specObj, nat64Hint) {
    if (bkir && String(bkir).indexOf("@D1 ") !== 0) activeBkir = String(bkir);
    var spec = summarizeSpec(activeBkir, specObj, nat64Hint);
    activeSpec = spec;
    applyNat64(spec);
    if (!ui.topoSvg) return spec;
    while (ui.topoSvg.firstChild) ui.topoSvg.removeChild(ui.topoSvg.firstChild);

    var n = spec.nodeCount, topo = spec.topology, pts = nodeCoords(topo, n, 328, 52), edges = [], i, j;
    ui.topoSvg.setAttribute("aria-label", spec.summary);
    ui.topoSvg.appendChild(svgEl("title", null, spec.summary));

    if (topo === "chain") for (i = 0; i < n - 1; i++) edges.push([i, i + 1]);
    else if (topo === "star") for (i = 1; i < n; i++) edges.push([0, i]);
    else if (topo === "mesh" && n <= 8) {
      for (i = 0; i < n; i++) for (j = i + 1; j < n; j++) edges.push([i, j]);
    } else if (topo === "mesh") {
      for (i = 0; i < n; i++) {
        edges.push([i, (i + 1) % n], [i, (i + 2) % n]);
        if (i < (n >> 1)) edges.push([i, i + (n >> 1)]);
      }
    } else for (i = 0; i < n; i++) edges.push([i, (i + 1) % n]);

    var eCls = spec.airgap ? "oe-topo-edge" : "oe-topo-edge nat";
    for (i = 0; i < edges.length; i++) {
      ui.topoSvg.appendChild(svgEl("line", {
        x1: pts[edges[i][0]][0], y1: pts[edges[i][0]][1],
        x2: pts[edges[i][1]][0], y2: pts[edges[i][1]][1], class: eCls
      }));
    }
    var rad = n <= 6 ? 7.5 : (n <= 10 ? 5.5 : 4);
    for (i = 0; i < n; i++) {
      ui.topoSvg.appendChild(svgEl("circle", {
        cx: pts[i][0], cy: pts[i][1], r: i === 0 ? rad + 1 : rad,
        class: i === 0 ? "oe-topo-node hub" : "oe-topo-node"
      }));
      if (n <= 8) ui.topoSvg.appendChild(svgEl("text", { x: pts[i][0], y: pts[i][1] + 2.8, "text-anchor": "middle", class: "oe-topo-lbl" }, i));
    }
    if (ui.topoBadge) {
      ui.topoBadge.textContent = spec.airgap ? "AIRGAP" : "NAT64";
      ui.topoBadge.className = "oe-topo-badge " + (spec.airgap ? "airgap" : "nat");
    }
    if (ui.topoCap) { ui.topoCap.textContent = spec.caption; ui.topoCap.title = spec.summary; }
    return spec;
  }

  function updateProv(badge) {
    var b = String(badge || "OFFLINE_SEED");
    if (b !== "LIVE_GEMINI" && b !== "CACHE_HIT" && b !== "OFFLINE_SEED" && b !== "LOCAL_OFFLINE") b = "OFFLINE_SEED";
    lastProv = b;
    if (ui.provPill) {
      ui.provPill.textContent = b;
      ui.provPill.className = "oe-lv-pill " + (b === "LIVE_GEMINI" ? "live" : b === "CACHE_HIT" ? "cache" : b === "LOCAL_OFFLINE" ? "local" : "seed");
    }
    if (api && api.setProvenance) api.setProvenance(b);
  }

  function updateLedgerUi() {
    if (!ledger || !ui.tokDec) return;
    var s = ledger.snapshot();
    ui.tokDec.textContent = String(s.decisionQuestions);
    ui.tokOut.textContent = String(s.outputTokens);
    ui.tokSaved.textContent = s.tokensSaved + " (" + (s.outputTokens > 0 ? s.compressionRatio + "x" : (s.tokensSaved > 0 ? "inf" : "1x")) + ")";
    ui.tokRej.textContent = String(s.sig0Rejects);
    ui.tokFix.textContent = String(s.cegarRepairs);
    updateShield(s);
    updateLat(runApiMs || s.apiMs || lastApiMs, runProofMs || s.wasmProofMs || lastProofMs);
  }

  function setBusy(flag) {
    busy = Boolean(flag);
    var btns = ui.chordBtns || [];
    for (var i = 0; i < btns.length; i++) btns[i].disabled = busy;
    if (ui.exportBtn) ui.exportBtn.disabled = busy;
  }
  function syncModeBtns() {
    var ms = ["edge", "byok", "offline"];
    for (var i = 0; i < ms.length; i++) {
      var b = ui.modeBtns && ui.modeBtns[ms[i]];
      if (!b) continue;
      b.className = "oe-lv-mbtn" + (currentMode === ms[i] ? " active" : "");
      b.setAttribute("aria-pressed", currentMode === ms[i] ? "true" : "false");
    }
    if (ui.byokPanel) ui.byokPanel.style.display = currentMode === "byok" ? "flex" : "none";
  }

  function makeClient(mode, w) {
    var o = { mode: mode, edgeUrl: edgeOrigin() };
    if (w) o.worker = w;
    return cs.createOracleClient(o);
  }
  async function destroyByok() {
    var oc = client, ou = byokBlobUrl, ow = byokWorker;
    byokBlobUrl = null; byokWorker = null;
    if (oc && ow && oc.wipeKey) try { await oc.wipeKey(); } catch (_e) {}
    if (oc && ow && oc.terminate) try { await oc.terminate(); } catch (_e) {}
    else if (ow && ow.terminate) try { ow.terminate(); } catch (_e) {}
    if (ou && globalThis.URL && URL.revokeObjectURL) try { URL.revokeObjectURL(ou); } catch (_e) {}
    client = makeClient(currentMode, null);
  }
  async function ensureByok() {
    if (byokWorker) return byokWorker;
    var hal = globalThis.OEHAL, b64 = globalThis.__OE_BYOK_B64__;
    if (!hal || !b64) throw new Error("BYOK worker payload unavailable");
    var raw = await hal.inflateCapped(hal.b64ToBytes(b64), MAX_BYOK_BYTES);
    byokBlobUrl = URL.createObjectURL(new Blob([raw], { type: "text/javascript" }));
    byokWorker = new Worker(byokBlobUrl);
    client = makeClient("byok", byokWorker);
    return byokWorker;
  }
  async function setMode(next) {
    if (next !== "edge" && next !== "byok" && next !== "offline") { logLine("oracle mode: expected edge | byok | offline", "err"); return; }
    var prev = currentMode; currentMode = next;
    if (prev === "byok" && next !== "byok" && byokWorker) {
      await destroyByok();
      if (ui.keyInput) ui.keyInput.value = "";
      if (ui.keyStat) ui.keyStat.textContent = "RAM: empty";
    } else client.setMode(next);
    syncModeBtns();
    if (next === "offline") { updateProv("LOCAL_OFFLINE"); setStory("Airgap offline mode: zero network egress.", "ok"); logLine("[ORACLE] mode=offline"); }
    else if (next === "byok") { updateProv("OFFLINE_SEED"); setStory("BYOK RAM mode: key stays inside isolated Blob Worker.", ""); logLine("[ORACLE] mode=byok"); }
    else { updateProv("OFFLINE_SEED"); setStory("Edge Proxy active: every proposal still gated by \u03a3\u2080.", ""); logLine("[ORACLE] mode=edge proxy=" + (edgeOrigin() || "unavailable")); }
  }
  async function handleSetKey() {
    if (!ui.keyInput) return;
    var v = String(ui.keyInput.value || "").trim();
    ui.keyInput.value = "";
    if (!v) { logLine("[BYOK] empty key ignored", "err"); return; }
    try {
      if (currentMode !== "byok") await setMode("byok");
      await ensureByok();
      var r = await client.setKey(v); v = "";
      if (r && r.ok && r.hasKey) {
        if (ui.keyStat) ui.keyStat.textContent = "RAM: armed";
        setStory("BYOK key armed in RAM-only Worker.", "ok");
        logLine("[BYOK] key armed in RAM-only Blob Worker");
      } else {
        if (ui.keyStat) ui.keyStat.textContent = "RAM: error";
        logLine("[BYOK] key rejected: " + ((r && r.error) || "unknown"), "err");
      }
    } catch (err) {
      v = "";
      if (ui.keyStat) ui.keyStat.textContent = "RAM: error";
      logLine("[BYOK] worker init failed: " + errMsg(err), "err");
    }
  }
  async function handleWipeKey() {
    if (ui.keyInput) ui.keyInput.value = "";
    await destroyByok();
    if (ui.keyStat) ui.keyStat.textContent = "RAM: wiped";
    updateProv(currentMode === "offline" ? "LOCAL_OFFLINE" : "OFFLINE_SEED");
    setStory("BYOK RAM key wiped and Worker terminated.", "");
    logLine("[BYOK] RAM key zeroed");
  }

  function logGenesis(tag, r) {
    if (!r || r.ok !== 1) return;
    logLine("[B0..B6] " + tag + " root=" + String(r.root || "--").slice(0, 16) + " pcr0=" + String(r.pcr0 || "--").slice(0, 16) + " cga=" + (r.cga || "--") + " ep=" + (r.epoch !== undefined ? r.epoch : "?"));
    if (r.lineage !== undefined) logLine("[BLN1] records=" + r.lineage);
  }
  function beginRun() {
    runApiMs = 0; runProofMs = 0; stepMark = nowMs();
    resetStages(); setStage("intent", "active", "Running");
  }
  function markTime(kind) {
    var t = nowMs(), dt = Math.max(0, t - stepMark); stepMark = t;
    if (kind === "api") runApiMs += dt; else if (kind === "proof") runProofMs += dt;
  }
  function finishRun(res) {
    if (res && res.timings) {
      lastApiMs = Number(res.timings.apiMs) || runApiMs;
      lastProofMs = (Number(res.timings.wasmProofMs) || 0) + (Number(res.timings.bootMs) || 0) || runProofMs;
    } else { lastApiMs = runApiMs; lastProofMs = runProofMs; }
    runApiMs = 0; runProofMs = 0;
    updateLat(lastApiMs, lastProofMs);
  }

  function formatStep(ev) {
    if (!ev) return;
    var st = ev.stage || "", dt = ev.detail || "", d = ev.data || null;
    if (st === "decide" || st === "tournament_decide" || st === "morph_decide" || st === "emit") markTime("api");
    else if (st === "compile" || st === "prove" || st === "probe" || st === "reject" || st === "cegar_apply" || st === "repair_apply" || st === "boot") markTime("proof");

    if (st === "decide" || st === "morph_decide") {
      setStage("intent", "pass", "Intent classified");
      setStage("gemini", "pass", "0-token decision");
      setStage("sig0", "active", "Verifying in \u03a3\u2080");
      setStory("Classified in 0 output tokens via " + ((d && d.provenance) || lastProv) + ".", "");
      logLine("[S1 DECIDE 0 tok] " + dt + " prov=" + ((d && d.provenance) || lastProv));
      if (d && d.provenance) updateProv(d.provenance);
    } else if (st === "project") {
      if (d && d.bkir) renderTopo(d.bkir);
      setStage("gemini", "pass", "0-tok projection");
      setStage("sig0", "active", "Checking \u03a3\u2080");
      logLine("[S1 PROJECT 0 tok] " + dt);
    } else if (st === "emit") {
      if (d && d.bkir) renderTopo(d.bkir);
      setStage("gemini", "pass", "Schema-locked BK-IR");
      setStage("sig0", "active", "Checking \u03a3\u2080");
      logLine("[S2 EMIT] " + dt + " prov=" + ((d && d.provenance) || lastProv));
      if (d && d.provenance) updateProv(d.provenance);
    } else if (st === "compile") {
      var okC = Boolean(d && d.ok === 1);
      setStage("sig0", okC ? "pass" : "blocked", okC ? "BSV_OK" : explainWit(d));
      if (okC) { setStage("bios", "pass", "Sealed"); logGenesis("C:", d); }
      else { unsafeTotal++; setStory("Blocked: " + explainWit(d), "warn"); }
      logLine("[\u03a3\u2080 GATE] " + dt + (d && d.bsv ? " bsv=0x" + (d.bsv >>> 0).toString(16) : ""));
    } else if (st === "prove") {
      setStage("sig0", "active", "Dry-run proof");
      logLine("[\u03a3\u2080 P:] " + dt + " brom=" + (d ? d.brom : 0) + "B tok=" + (d ? d.tok : 0));
    } else if (st === "tournament_decide") {
      setStage("sig0", "pass", "Candidates checked");
      setStage("gemini", "pass", "Winner selected (0 tok)");
      logLine("[TOURN DECIDE] " + dt + " prov=" + ((d && d.provenance) || lastProv));
      if (d && d.provenance) updateProv(d.provenance);
    } else if (st === "boot") {
      var br = (d && d.bootResult) ? d.bootResult : d;
      if (d && d.specSummary) renderTopo(null, d.specSummary, (br && (br.nat64V4 || br.nat64_v4 || br.nat64)) || "");
      setStage("sig0", "pass", "BSV_OK");
      setStage("bios", "pass", "B0..B6 sealed");
      logGenesis("BOOT:", br);
    } else if (st === "probe") {
      setStage("intent", "pass", "Probe built");
      setStage("sig0", "active", "Testing probe");
      logLine("[PROBE] " + dt);
    } else if (st === "reject") {
      var bof = d && d.bootOnFail !== undefined ? Number(d.bootOnFail) : 0;
      unsafeTotal++; if (bof > 0) unsafeExec += bof;
      var why = (d && d.explanation && d.explanation.plainEnglish) ? (d.explanation.title + ": " + d.explanation.plainEnglish) : explainWit((d && d.rejectWitness) || d);
      setStage("sig0", "blocked", why);
      setStage("gemini", "active", "Preparing safe recovery");
      setStory("Blocked (0 exec): " + why, "warn");
      logLine("[\u03a3\u2080 BLOCK] " + dt + " boot_on_fail=" + bof);
      if (d && d.rejectWitness && d.rejectWitness.dsl) logLine("[BSW1] witness=" + d.rejectWitness.dsl);
    } else if (st === "cegar_prompt") {
      setStage("gemini", "active", "Repairing");
      logLine("[CEGAR] " + dt);
    } else if (st === "cegar_apply" || st === "repair_apply") {
      var wr = d && (d.wasmResult || d.finalResult || d.bootResult);
      var okR = Boolean(wr && wr.ok === 1);
      setStage("gemini", "pass", "Patch emitted");
      setStage("sig0", okR ? "pass" : "blocked", okR ? "Verified" : "Rejected");
      if (okR) { setStage("bios", "pass", "Sealed"); logGenesis("D:", wr); }
      logLine("[CEGAR D:] " + dt + (d && (d.patch || d.repairPatch) ? " patch=" + String(d.patch || d.repairPatch).replace(/\n/g, " | ") : ""));
    } else if (st === "cegar_empty" || st === "repair_empty") {
      setStage("gemini", "blocked", "Empty patch");
      setStory("No repair patch returned; unsafe kernel stays blocked.", "err");
      logLine("[CEGAR] " + dt, "err");
    } else if (st === "field_step") {
      logLine("[FIELD] " + dt);
    }
    updateLedgerUi();
  }

  function readyOrWarn() {
    if (busy) { logLine("[busy] wait for active run to finish", "err"); return null; }
    var oe = api.getOE();
    if (!oe) { logLine("runtime still booting", "err"); return null; }
    if (currentMode === "offline") {
      logLine("offline mode: switch to Edge Proxy or BYOK RAM", "err");
      setStory("Offline mode active: switch to Edge Proxy or BYOK RAM for live synthesis.", "warn");
      return null;
    }
    return oe;
  }
  function refreshAfter(wasmRes, spec) {
    var pay = (wasmRes && typeof wasmRes === "object") ? Object.assign({}, wasmRes) : {};
    if (spec && pay.airgap === undefined) pay.airgap = spec.airgap;
    api.refreshLiveState(pay);
    if (spec) applyNat64(spec);
  }

  async function runSynth(goal, forceGen) {
    var oe = readyOrWarn(); if (!oe) return false;
    var g = stripQuotes(goal) || DEFAULT_SYNTH_GOAL;
    bumpCmd(); setBusy(true); beginRun();
    setStory("Synthesizing \"" + g + "\" (0-token classification first).", "");
    try {
      logLine("[CO-DESIGN] synth goal=\"" + g + "\" mode=" + currentMode + (forceGen ? " gen=1" : ""));
      var res = await cs.runTwoStrokeSynth(oe, client, g, { forceGenerative: Boolean(forceGen), ledger: ledger, onStep: formatStep });
      finishRun(res);
      var sNat = (res && res.wasmResult && (res.wasmResult.nat64V4 || res.wasmResult.nat64_v4 || res.wasmResult.nat64)) || "";
      var spec = res.bkir ? renderTopo(res.bkir, null, sNat) : activeSpec;
      updateProv(res.provenance); updateLedgerUi(); refreshAfter(res.wasmResult, spec);
      if (res.ok) { setStage("bios", "pass", "Live"); setStory("Live: " + spec.summary + " (" + res.path + ", repairs=" + res.repairRounds + ").", "ok"); }
      else { setStage("sig0", "blocked", "Rejected"); setStory("Blocked: synthesis failed \u03a3\u2080 checks.", "err"); }
      logLine("[DONE] synth ok=" + (res.ok ? 1 : 0) + " path=" + res.path + " repairs=" + res.repairRounds + " prov=" + res.provenance);
      return true;
    } catch (err) {
      finishRun(); setStage("sig0", "blocked", "Error"); setStory("Synth error: " + errMsg(err), "err");
      logLine("[ERR] synth failed: " + errMsg(err), "err"); return false;
    } finally { setBusy(false); }
  }

  async function runCegar(fk, goal) {
    var oe = readyOrWarn(); if (!oe) return false;
    var f = FAULT_KINDS[String(fk || "bnc").toLowerCase()] ? String(fk).toLowerCase() : "bnc";
    var g = stripQuotes(goal) || DEFAULT_CEGAR_GOAL;
    bumpCmd(); setBusy(true); beginRun();
    setStory("Injecting " + f.toUpperCase() + " fault: \u03a3\u2080 must block before boot, then repair.", "");
    try {
      logLine("[CO-DESIGN] cegar fault=" + f + " goal=\"" + g + "\" mode=" + currentMode);
      var res = await cs.runLiveCegarDemo(oe, client, g, { faultKind: f, ledger: ledger, onStep: formatStep });
      finishRun(res);
      var cNat = (res && res.finalResult && (res.finalResult.nat64V4 || res.finalResult.nat64_v4 || res.finalResult.nat64)) || "";
      var cSpec = renderTopo((res && res.unsafeBkir) || activeBkir, null, cNat);
      updateProv(res.provenance); updateLedgerUi(); refreshAfter(res.finalResult, cSpec);
      var why = explainWit(res.rejectWitness);
      if (res.ok) { setStage("sig0", "pass", "Blocked + repaired"); setStage("bios", "pass", "Sealed"); setStory("Blocked & repaired: " + why + " (boot_on_fail=" + res.bootOnFail + ").", "ok"); }
      else { setStage("sig0", "blocked", why); setStory("CEGAR incomplete: " + why, "err"); }
      logLine("[DONE] cegar ok=" + (res.ok ? 1 : 0) + " fault=" + res.faultKind + " boot_on_fail=" + res.bootOnFail + " prov=" + res.provenance);
      return true;
    } catch (err) {
      finishRun(); setStage("sig0", "blocked", "Error"); setStory("CEGAR error: " + errMsg(err), "err");
      logLine("[ERR] cegar failed: " + errMsg(err), "err"); return false;
    } finally { setBusy(false); }
  }

  async function runTournament(goal) {
    var oe = readyOrWarn(); if (!oe) return false;
    var g = stripQuotes(goal) || DEFAULT_TOURN_GOAL;
    bumpCmd(); setBusy(true); beginRun();
    setStory("3-way tournament for \"" + g + "\": proving all candidates before choosing.", "");
    try {
      logLine("[CO-DESIGN] tournament goal=\"" + g + "\" mode=" + currentMode);
      var res = await cs.runSpeculativeTournament(oe, client, g, { ledger: ledger, onStep: formatStep });
      finishRun(res);
      var tNat = (res && res.bootResult && (res.bootResult.nat64V4 || res.bootResult.nat64_v4 || res.bootResult.nat64)) || "";
      var spec = renderTopo((res.winner && res.winner.bkir) || activeBkir, null, tNat);
      updateProv(res.provenance); updateLedgerUi(); refreshAfter(res.bootResult, spec);
      var winId = res.winner ? res.winner.id : "none";
      if (res.ok) { setStage("bios", "pass", winId); setStory("Winner " + winId + " live: " + spec.summary + ".", "ok"); }
      else { setStage("sig0", "blocked", "No winner"); setStory("No proof-passing candidate to boot.", "err"); }
      logLine("[DONE] tournament ok=" + (res.ok ? 1 : 0) + " winner=" + winId + " prov=" + res.provenance);
      return true;
    } catch (err) {
      finishRun(); setStage("sig0", "blocked", "Error"); setStory("Tournament error: " + errMsg(err), "err");
      logLine("[ERR] tournament failed: " + errMsg(err), "err"); return false;
    } finally { setBusy(false); }
  }

  async function runMorph(scenario, priority) {
    var oe = readyOrWarn(); if (!oe) return false;
    var sc = MORPH_KINDS[String(scenario || "spike").toLowerCase()] ? String(scenario).toLowerCase() : "spike";
    var prio = stripQuotes(priority) || (sc === "flood" ? DEFAULT_FLOOD_PRIO : (sc === "breach" ? "contain egress" : DEFAULT_SPIKE_PRIO));
    var lbl = sc === "spike" ? "10x Spike" : (sc === "flood" ? "Flood Surge" : "Breach Probe");
    bumpCmd(); setBusy(true); beginRun();
    setStory("Autonomic morph [" + lbl + "]: priority=\"" + prio + "\" under \u03a3\u2080 gate.", "");
    try {
      logLine("[CO-DESIGN] morph scenario=" + sc + " priority=\"" + prio + "\" mode=" + currentMode);
      var res = await cs.runAutonomicMorph(oe, client, sc, prio, { ledger: ledger, onStep: formatStep });
      if (res && res.unsafeExecuted) unsafeExec += Number(res.unsafeExecuted);
      finishRun(res);
      var nextBkir = (res && res.winner && res.winner.bkir) || activeBkir;
      var mNat = (res && res.bootResult && (res.bootResult.nat64V4 || res.bootResult.nat64_v4 || res.bootResult.nat64)) || "";
      var spec = renderTopo(nextBkir, res && res.specSummary, mNat);
      if (res && res.provenance) updateProv(res.provenance);
      updateLedgerUi();
      refreshAfter(res && res.bootResult, spec);
      var okM = Boolean(res && res.ok);
      var why = res && res.explanation && res.explanation.plainEnglish ? res.explanation.plainEnglish : "";
      if (okM) {
        setStage("sig0", "pass", "Morph verified"); setStage("bios", "pass", "Sealed");
        setStory((why ? why + " -> " : "") + lbl + " resolved: " + spec.summary + (res.winner ? " (" + res.winner.id + ")" : "") + ".", "ok");
      } else {
        setStage("sig0", "blocked", "Morph rejected");
        setStory(lbl + " morph incomplete" + (why ? ": " + why : "."), "err");
      }
      logLine("[DONE] morph ok=" + (okM ? 1 : 0) + " scenario=" + sc + " winner=" + ((res && res.winner && res.winner.id) || "none") + " prov=" + ((res && res.provenance) || lastProv));
      return true;
    } catch (err) {
      finishRun(); setStage("sig0", "blocked", "Error"); setStory("Morph error: " + errMsg(err), "err");
      logLine("[ERR] morph failed: " + errMsg(err), "err"); return false;
    } finally { setBusy(false); }
  }

  async function handleExportQuine() {
    if (busy) return;
    var oe = api.getOE();
    if (!oe || !oe.exportBoe) { logLine("export quine unavailable: not booted", "err"); return; }
    setBusy(true); setStage("quine", "active", "Exporting offline HTML");
    try {
      var info = await api.exportOfflineHtml(oe.exportBoe());
      if (info) {
        setStage("quine", "pass", info.filename + " (" + info.bytes + " B)");
        setStory("Offline Quine exported: " + info.filename + " (" + info.bytes + " B, connect-src='none').", "ok");
        logLine("[QUINE] exported " + info.filename + " (" + info.bytes + " B, live scripts stripped)");
      } else setStage("quine", "blocked", "Export empty");
    } catch (err) {
      setStage("quine", "blocked", "Export error");
      logLine("[ERR] export quine failed: " + errMsg(err), "err");
    } finally { setBusy(false); }
  }

  async function intercept(raw) {
    var cmd = String(raw || "").trim(); if (!cmd) return false;
    var lo = cmd.toLowerCase();
    if (lo === "oracle" || lo === "oracle status") {
      bumpCmd();
      var st = await client.status(), sn = ledger.snapshot();
      logLine("[ORACLE] mode=" + currentMode + " has_key=" + (st.hasKey ? 1 : 0) + " prov=" + lastProv + " dec_q=" + sn.decisionQuestions + " out_tok=" + sn.outputTokens + " saved=" + sn.tokensSaved + " rej=" + sn.sig0Rejects + " fix=" + sn.cegarRepairs);
      return true;
    }
    if (lo === "oracle mode edge" || lo === "oracle mode byok" || lo === "oracle mode offline") { bumpCmd(); await setMode(lo.slice(12)); return true; }
    if (lo === "oracle wipe") { bumpCmd(); await handleWipeKey(); return true; }
    if (lo === "synth" || lo.indexOf("synth ") === 0) {
      var sr = cmd.slice(5).trim();
      if (sr === "--gen" || sr.indexOf("--gen ") === 0) { await runSynth(sr.slice(5), true); return true; }
      if (sr === "--cegar" || sr.indexOf("--cegar ") === 0) { await runCegar("bnc", sr.slice(7)); return true; }
      await runSynth(sr, false); return true;
    }
    if (lo === "cegar" || lo.indexOf("cegar ") === 0) {
      var cr = cmd.slice(5).trim(), sp = cr.indexOf(" "), fk = (sp >= 0 ? cr.slice(0, sp) : cr).toLowerCase();
      if (FAULT_KINDS[fk]) await runCegar(fk, sp >= 0 ? cr.slice(sp + 1) : "");
      else await runCegar("bnc", cr);
      return true;
    }
    if (lo === "tournament" || lo.indexOf("tournament ") === 0) { await runTournament(cmd.slice(10)); return true; }
    if (lo === "morph" || lo.indexOf("morph ") === 0) {
      var mr = cmd.slice(5).trim(), ms = mr.indexOf(" "), sc = (ms >= 0 ? mr.slice(0, ms) : mr).toLowerCase();
      if (MORPH_KINDS[sc]) await runMorph(sc, ms >= 0 ? mr.slice(ms + 1) : "");
      else await runMorph("spike", mr);
      return true;
    }
    return false;
  }

  function injectStyle() {
    if (document.getElementById("oe-live-style")) return;
    var st = document.createElement("style");
    st.id = "oe-live-style";
    st.textContent =
      "#oe-root{grid-template-rows:34px auto auto minmax(0,1fr) 28px;}" +
      "@media (min-width:861px){.oe-grid{grid-template-columns:minmax(0,1fr) 368px;}}" +
      ".oe-kv{grid-template-columns:66px minmax(0,1fr);}" +
      "#oe-live-bar{display:flex;flex-wrap:wrap;align-items:center;gap:4px 8px;padding:3px 10px;background:#111520;border-bottom:1px solid var(--border);font-size:10px;line-height:1.25;}" +
      ".oe-lv-grp,.oe-lv-pipe{display:flex;align-items:center;gap:3px;}" +
      ".oe-lv-lbl{color:var(--dim);margin-right:2px;user-select:none;}" +
      ".oe-lv-mbtn,.oe-lv-btn{appearance:none;font:inherit;font-size:10px;padding:1px 6px;border:1px solid var(--border-hi);background:var(--surface);color:var(--muted);border-radius:2px;cursor:pointer;white-space:nowrap;}" +
      ".oe-lv-mbtn:hover,.oe-lv-btn:hover{color:var(--orange);border-color:var(--orange);}" +
      ".oe-lv-mbtn.active{color:#0d1016;background:var(--orange);border-color:var(--orange);font-weight:600;}" +
      ".oe-lv-btn{color:var(--purple);}.oe-lv-btn.warn{color:var(--err);}.oe-lv-btn:disabled,.oe-chord:disabled{opacity:.45;cursor:wait;}" +
      ".oe-lv-stg{padding:1px 5px;border:1px solid var(--border);border-radius:2px;background:#0e121a;color:var(--dim);white-space:nowrap;}" +
      ".oe-lv-stg.active{color:#f5ad65;border-color:#7c4d24;background:#241910;}" +
      ".oe-lv-stg.pass{color:#56d364;border-color:#264830;background:#101c15;}" +
      ".oe-lv-stg.blocked{color:#ff7b72;border-color:#6b2f30;background:#241214;}" +
      ".oe-lv-arr{color:var(--dim);font-size:9px;}" +
      ".oe-lv-byok{display:none;align-items:center;gap:4px;}" +
      ".oe-lv-key{width:164px;font:inherit;font-size:10px;padding:1px 5px;background:var(--bg);color:var(--ink-hi);border:1px solid var(--border-hi);border-radius:2px;outline:0;}" +
      ".oe-lv-pill{padding:1px 6px;border:1px solid var(--border-hi);font-size:10px;}" +
      ".oe-lv-pill.live{color:var(--ok);border-color:#264830;background:#101c15;}" +
      ".oe-lv-pill.cache{color:var(--purple);border-color:#443463;background:#181326;}" +
      ".oe-lv-pill.seed{color:var(--orange);border-color:#563820;background:#1e1610;}" +
      ".oe-lv-pill.local{color:var(--muted);background:var(--surface);}" +
      ".oe-lv-toks{display:flex;align-items:center;gap:7px;color:var(--muted);flex-wrap:wrap;}.oe-lv-toks b{color:var(--ink-hi);}" +
      ".oe-lv-shield{padding:0 5px;border:1px solid #264830;background:#101c15;color:#56d364;font-weight:600;border-radius:2px;white-space:nowrap;}" +
      ".oe-lv-shield.err{border-color:#6b2f30;background:#241214;color:#ff7b72;}" +
      ".oe-lv-lat{color:var(--purple);white-space:nowrap;}.oe-lv-sp{flex:1 1 auto;}" +
      "#oe-story-banner{display:flex;align-items:center;padding:2px 10px;background:#0f141e;border-bottom:1px solid var(--border);font-size:10.5px;min-height:22px;}" +
      ".oe-lv-story{color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}" +
      ".oe-lv-story.ok{color:#8be596;}.oe-lv-story.warn{color:#f5ad65;}.oe-lv-story.err{color:#ff9b94;}" +
      "#oe-topo-box{border-bottom:1px solid var(--border);background:var(--bg);flex:0 0 auto;}" +
      ".oe-topo-body{padding:2px 8px 4px;display:flex;flex-direction:column;gap:2px;}" +
      ".oe-topo-svg{display:block;width:100%;height:52px;background:#090c12;border:1px solid var(--border);border-radius:2px;}" +
      ".oe-topo-edge{stroke:#6e56a3;stroke-width:1.35;}.oe-topo-edge.nat{stroke:#d98c4a;stroke-dasharray:3 2;}" +
      ".oe-topo-node{fill:#1a2130;stroke:#b88cff;stroke-width:1.4;}.oe-topo-node.hub{fill:#261a11;stroke:#f0944d;stroke-width:1.7;}" +
      ".oe-topo-lbl{fill:#e8edf5;font-size:8px;font-family:var(--mono);}" +
      ".oe-topo-cap{font-size:9.5px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}" +
      ".oe-topo-badge{font-size:9px;padding:0 4px;border-radius:2px;border:1px solid var(--border-hi);}" +
      ".oe-topo-badge.airgap{color:#56d364;border-color:#264830;background:#101c15;}" +
      ".oe-topo-badge.nat{color:#f5ad65;border-color:#7c4d24;background:#241910;}" +
      ".oe-fb-wrap{padding:4px 8px 5px;}.oe-sec-body{padding:5px 9px 6px;}" +
      ".oe-chord.live b{color:var(--purple);}.oe-chord.morph b{color:#56d364;}";
    document.head.appendChild(st);
  }

  function addTok(p, lbl) {
    var s = el("span", ""); s.appendChild(document.createTextNode(lbl + ":"));
    var b = el("b", "", "0"); s.appendChild(b); p.appendChild(s); return b;
  }

  function mountTopo(dom) {
    var insp = dom.root.querySelector ? dom.root.querySelector(".oe-insp") : null;
    if (!insp || document.getElementById("oe-topo-box")) return;
    var box = el("div", ""); box.id = "oe-topo-box";
    var hdr = el("div", "oe-pane-hdr");
    hdr.appendChild(el("span", "p-path", "/net/topo \u00b7 live SVG"));
    ui.topoBadge = el("span", "oe-topo-badge airgap", "AIRGAP");
    hdr.appendChild(ui.topoBadge);
    box.appendChild(hdr);
    var body = el("div", "oe-topo-body");
    ui.topoSvg = svgEl("svg", { viewBox: "0 0 328 52", width: "100%", height: "52", role: "img", class: "oe-topo-svg" });
    body.appendChild(ui.topoSvg);
    ui.topoCap = el("div", "oe-topo-cap", "ring(4) \u00b7 clu=1");
    body.appendChild(ui.topoCap);
    box.appendChild(body);
    var secs = insp.querySelectorAll ? insp.querySelectorAll(".oe-sec") : null;
    if (secs && secs.length >= 2 && secs[1].parentNode === insp) insp.insertBefore(box, secs[1]);
    else insp.appendChild(box);
  }

  function buildUi(dom) {
    injectStyle();
    var bar = el("section", ""); bar.id = "oe-live-bar";
    bar.setAttribute("aria-label", "Co-Design Oracle Controls");

    var mg = el("div", "oe-lv-grp"); mg.appendChild(el("span", "oe-lv-lbl", "oracle"));
    ui.modeBtns = {};
    [["edge", "Edge Proxy"], ["byok", "BYOK RAM"], ["offline", "Airgap Offline"]].forEach(function (d) {
      var b = el("button", "oe-lv-mbtn", d[1]); b.type = "button";
      b.addEventListener("click", function () { setMode(d[0]); });
      mg.appendChild(b); ui.modeBtns[d[0]] = b;
    });
    bar.appendChild(mg);

    var bp = el("form", "oe-lv-byok");
    bp.autocomplete = "off";
    bp.addEventListener("submit", function (ev) { ev.preventDefault(); handleSetKey(); });
    var ki = el("input", "oe-lv-key");
    ki.id = "oe-byok-key"; ki.name = "oe_byok_key"; ki.type = "password";
    ki.autocomplete = "off"; ki.spellcheck = false; ki.placeholder = "Gemini API key (RAM only)";
    ki.setAttribute("aria-label", "Gemini API key (RAM only)");
    var sb = el("button", "oe-lv-btn", "SET KEY"); sb.type = "submit";
    var wb = el("button", "oe-lv-btn warn", "WIPE RAM"); wb.type = "button"; wb.addEventListener("click", handleWipeKey);
    var ks = el("span", "oe-lv-lbl", "RAM: empty");
    bp.appendChild(ki); bp.appendChild(sb); bp.appendChild(wb); bp.appendChild(ks);
    bar.appendChild(bp);
    ui.byokPanel = bp; ui.keyInput = ki; ui.keyStat = ks;

    var pipe = el("div", "oe-lv-pipe"); pipe.setAttribute("aria-label", "Proof pipeline stages");
    ui.stages = {};
    for (var i = 0; i < STAGES.length; i++) {
      if (i > 0) pipe.appendChild(el("span", "oe-lv-arr", "\u2192"));
      var sg = el("span", "oe-lv-stg", STAGES[i][1]); pipe.appendChild(sg); ui.stages[STAGES[i][0]] = sg;
    }
    bar.appendChild(pipe);

    ui.provPill = el("span", "oe-lv-pill local", "LOCAL_OFFLINE"); bar.appendChild(ui.provPill);

    var tk = el("div", "oe-lv-toks");
    ui.tokDec = addTok(tk, "0-Tok Dec"); ui.tokOut = addTok(tk, "Out Tok");
    ui.tokSaved = addTok(tk, "Saved"); ui.tokRej = addTok(tk, "\u03a3\u2080 Rej"); ui.tokFix = addTok(tk, "Fix");
    ui.shield = el("span", "oe-lv-shield", "Unsafe Exec: 0/0"); tk.appendChild(ui.shield);
    ui.latSplit = el("span", "oe-lv-lat", "API:0ms \u00b7 Proof:0ms"); tk.appendChild(ui.latSplit);
    bar.appendChild(tk);
    bar.appendChild(el("span", "oe-lv-sp"));

    ui.exportBtn = el("button", "oe-lv-btn", "Export Offline Quine (.html)");
    ui.exportBtn.type = "button"; ui.exportBtn.addEventListener("click", handleExportQuine);
    bar.appendChild(ui.exportBtn);

    var story = el("div", ""); story.id = "oe-story-banner";
    story.setAttribute("role", "status"); story.setAttribute("aria-live", "polite");
    ui.story = el("span", "oe-lv-story", ""); story.appendChild(ui.story);

    if (dom.header && dom.header.nextSibling) {
      dom.root.insertBefore(bar, dom.header.nextSibling);
      dom.root.insertBefore(story, bar.nextSibling);
    } else { dom.root.appendChild(bar); dom.root.appendChild(story); }

    mountTopo(dom);

    ui.chordBtns = [];
    if (dom.chords) {
      var sp = dom.chords.querySelector(".oe-chord-sp"), sep = el("span", "oe-sep", "|");
      if (sp) dom.chords.insertBefore(sep, sp); else dom.chords.appendChild(sep);
      [
        ["6", "Synth 0-Tok", "oe-chord live", function () { runSynth(DEFAULT_SYNTH_GOAL, false); }],
        ["7", "Live CEGAR", "oe-chord live", function () { runCegar("bnc", DEFAULT_CEGAR_GOAL); }],
        ["8", "3-Way Tournament", "oe-chord live", function () { runTournament(DEFAULT_TOURN_GOAL); }],
        ["9", "\u26a1 10\u00d7 Spike", "oe-chord morph", function () { runMorph("spike", DEFAULT_SPIKE_PRIO); }],
        ["0", "\ud83c\udf0a Flood Surge", "oe-chord morph", function () { runMorph("flood", DEFAULT_FLOOD_PRIO); }]
      ].forEach(function (ch) {
        var b = el("button", ch[2]); b.type = "button";
        b.appendChild(el("b", "", "[" + ch[0] + "]"));
        b.appendChild(document.createTextNode(" " + ch[1]));
        b.addEventListener("click", ch[3]);
        if (sp) dom.chords.insertBefore(b, sp); else dom.chords.appendChild(b);
        ui.chordBtns.push(b);
      });
    }
    syncModeBtns(); updateLedgerUi();
    updateProv(currentMode === "offline" ? "LOCAL_OFFLINE" : "OFFLINE_SEED");
    var s0 = renderTopo(activeBkir);
    setStory("Active: " + s0.summary + " \u00b7 Try [6]-[0] for synthesis, CEGAR, tournament, or stress morphs.", "");
  }

  function onKey(ev) {
    if (ev.ctrlKey || ev.metaKey) return;
    var a = document.activeElement, tag = a && a.tagName ? a.tagName.toUpperCase() : "";
    if ((tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") && !ev.altKey) return;
    if (ev.key === "6") { ev.preventDefault(); runSynth(DEFAULT_SYNTH_GOAL, false); }
    else if (ev.key === "7") { ev.preventDefault(); runCegar("bnc", DEFAULT_CEGAR_GOAL); }
    else if (ev.key === "8") { ev.preventDefault(); runTournament(DEFAULT_TOURN_GOAL); }
    else if (ev.key === "9") { ev.preventDefault(); runMorph("spike", DEFAULT_SPIKE_PRIO); }
    else if (ev.key === "0") { ev.preventDefault(); runMorph("flood", DEFAULT_FLOOD_PRIO); }
  }

  function syncBoot() {
    var bi = (api && api.getBootInfo) ? api.getBootInfo() : null;
    if (bootSynced || !bi) return;
    bootSynced = true;
    var n64 = (bi.nat64V4 || bi.nat64_v4 || bi.nat64) || "";
    var s0 = renderTopo(activeBkir, null, n64);
    setStory("Active: " + s0.summary + " \u00b7 Try [6]-[0] for synthesis, CEGAR, tournament, or stress morphs.", "");
  }

  function attach() {
    api = globalThis.__OE_RDC1__; cs = globalThis.__OE_CODESIGN__;
    if (!api || !cs) return false;
    var dom = api.getDom(); if (!dom || !dom.root) return false;
    if (api.setVersion) api.setVersion("v0.3");
    ledger = cs.createTokenLedger();
    currentMode = detectMode();
    client = makeClient(currentMode, null);
    buildUi(dom);
    api.registerInterceptor(intercept);
    document.addEventListener("keydown", onKey);
    globalThis.addEventListener("pagehide", function () { if (byokWorker) destroyByok(); });
    syncBoot();
    if (!bootSynced) {
      var bt = 0, iv = setInterval(function () { bt += 100; syncBoot(); if (bootSynced || bt >= MAX_POLL_MS) clearInterval(iv); }, 100);
    }
    logLine("[LIVE] v0.3 proof-first oracle ready mode=" + currentMode + " \u00b7 [6] Synth | [7] CEGAR | [8] Tournament | [9] 10x Spike | [0] Flood Surge");
    return true;
  }

  function waitAttach() {
    if (attach()) return;
    var elapsed = 0, t = setInterval(function () { elapsed += POLL_STEP_MS; if (attach() || elapsed >= MAX_POLL_MS) clearInterval(t); }, POLL_STEP_MS);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", waitAttach);
  else waitAttach();
})();
