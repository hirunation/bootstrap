/* bootstrap v0.2 — Live Co-Design Oracle Bridge (zero storage persistence, zero external deps) */
(function () {
  "use strict";

  var MAX_POLL_MS = 10000;
  var POLL_STEP_MS = 25;
  var MAX_BYOK_BYTES = 262144;
  var DEFAULT_SYNTH_GOAL = "4-node low-latency ring";
  var DEFAULT_CEGAR_GOAL = "repair unsafe network bound";
  var DEFAULT_TOURN_GOAL = "fast airgap mesh";
  var FAULT_KINDS = { bnc: 1, cap: 1, cfl: 1, clu: 1 };

  var api = null;
  var cs = null;
  var ledger = null;
  var client = null;
  var byokBlobUrl = null;
  var byokWorker = null;
  var busy = false;
  var ui = {};
  var currentMode = "offline";
  var lastProv = "LOCAL_OFFLINE";

  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }

  function detectDefaultMode() {
    var p = globalThis.location ? String(globalThis.location.protocol || "") : "";
    return (p === "http:" || p === "https:") ? "edge" : "offline";
  }

  function getEdgeOrigin() {
    if (!globalThis.location) return "";
    var p = String(globalThis.location.protocol || "");
    if (p === "http:" || p === "https:") {
      return String(globalThis.location.origin || "").replace(/\/+$/, "");
    }
    return "";
  }

  function logLine(text, cls) {
    if (api && typeof api.appendLine === "function") {
      api.appendLine(String(text), cls || "");
    }
  }

  function updateProv(badge) {
    var b = String(badge || "OFFLINE_SEED");
    if (b !== "LIVE_GEMINI" && b !== "CACHE_HIT" && b !== "OFFLINE_SEED" && b !== "LOCAL_OFFLINE") {
      b = "OFFLINE_SEED";
    }
    lastProv = b;
    if (ui.provPill) {
      ui.provPill.textContent = b;
      var cls = "oe-lv-pill";
      if (b === "LIVE_GEMINI") cls += " live";
      else if (b === "CACHE_HIT") cls += " cache";
      else if (b === "LOCAL_OFFLINE") cls += " local";
      else cls += " seed";
      ui.provPill.className = cls;
    }
    if (api && typeof api.setProvenance === "function") {
      api.setProvenance(b);
    }
  }

  function updateLedgerUi() {
    if (!ledger || !ui.tokDec) return;
    var snap = ledger.snapshot();
    ui.tokDec.textContent = String(snap.decisionQuestions);
    ui.tokOut.textContent = String(snap.outputTokens);
    var ratio = snap.outputTokens > 0 ? (snap.compressionRatio + "x") : (snap.tokensSaved > 0 ? "inf" : "1x");
    ui.tokSaved.textContent = snap.tokensSaved + " (" + ratio + ")";
    ui.tokRej.textContent = String(snap.sig0Rejects);
    ui.tokFix.textContent = String(snap.cegarRepairs);
  }

  function setBusy(flag) {
    busy = Boolean(flag);
    var btns = ui.chordBtns || [];
    for (var i = 0; i < btns.length; i++) {
      btns[i].disabled = busy;
    }
    if (ui.exportBtn) ui.exportBtn.disabled = busy;
  }

  function syncModeButtons() {
    var modes = ["edge", "byok", "offline"];
    for (var i = 0; i < modes.length; i++) {
      var m = modes[i];
      var btn = ui.modeBtns && ui.modeBtns[m];
      if (!btn) continue;
      btn.className = "oe-lv-mbtn" + (currentMode === m ? " active" : "");
      btn.setAttribute("aria-pressed", currentMode === m ? "true" : "false");
    }
    if (ui.byokPanel) {
      ui.byokPanel.style.display = currentMode === "byok" ? "flex" : "none";
    }
  }

  function makeClient(mode, workerInst) {
    var opts = {
      mode: mode,
      edgeUrl: getEdgeOrigin(),
    };
    if (workerInst) opts.worker = workerInst;
    return cs.createOracleClient(opts);
  }

  async function destroyByokWorker() {
    var oldClient = client;
    var oldUrl = byokBlobUrl;
    var oldWorker = byokWorker;
    byokBlobUrl = null;
    byokWorker = null;
    if (oldClient && typeof oldClient.wipeKey === "function" && oldWorker) {
      try { await oldClient.wipeKey(); } catch (_e) {}
    }
    if (oldClient && typeof oldClient.terminate === "function" && oldWorker) {
      try { await oldClient.terminate(); } catch (_e) {}
    } else if (oldWorker && typeof oldWorker.terminate === "function") {
      try { oldWorker.terminate(); } catch (_e) {}
    }
    if (oldUrl && typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      try { URL.revokeObjectURL(oldUrl); } catch (_e) {}
    }
    client = makeClient(currentMode, null);
  }

  async function ensureByokWorker() {
    if (byokWorker) return byokWorker;
    var hal = globalThis.OEHAL;
    var b64 = globalThis.__OE_BYOK_B64__;
    if (!hal || !b64) {
      throw new Error("BYOK worker payload unavailable");
    }
    var comp = hal.b64ToBytes(b64);
    var raw = await hal.inflateCapped(comp, MAX_BYOK_BYTES);
    var blob = new Blob([raw], { type: "text/javascript" });
    byokBlobUrl = URL.createObjectURL(blob);
    byokWorker = new Worker(byokBlobUrl);
    client = makeClient("byok", byokWorker);
    return byokWorker;
  }

  async function setMode(nextMode) {
    if (nextMode !== "edge" && nextMode !== "byok" && nextMode !== "offline") {
      logLine("oracle mode: expected edge | byok | offline", "err");
      return;
    }
    var prev = currentMode;
    currentMode = nextMode;
    if (prev === "byok" && nextMode !== "byok" && byokWorker) {
      await destroyByokWorker();
      if (ui.keyInput) ui.keyInput.value = "";
      if (ui.keyStat) ui.keyStat.textContent = "RAM: empty";
    } else {
      client.setMode(nextMode);
    }
    syncModeButtons();
    if (nextMode === "offline") {
      updateProv("LOCAL_OFFLINE");
      logLine("[ORACLE] mode=offline (airgap; zero network egress)");
    } else if (nextMode === "byok") {
      updateProv("OFFLINE_SEED");
      logLine("[ORACLE] mode=byok (RAM-only Blob Worker, store:false, 0 browser storage)");
    } else {
      updateProv("OFFLINE_SEED");
      var origin = getEdgeOrigin();
      logLine("[ORACLE] mode=edge proxy=" + (origin || "unavailable"));
    }
  }

  async function handleSetKey() {
    if (!ui.keyInput) return;
    var val = String(ui.keyInput.value || "").trim();
    ui.keyInput.value = "";
    if (!val) {
      logLine("[BYOK] empty key ignored", "err");
      return;
    }
    try {
      if (currentMode !== "byok") await setMode("byok");
      await ensureByokWorker();
      var res = await client.setKey(val);
      val = "";
      if (res && res.ok && res.hasKey) {
        if (ui.keyStat) ui.keyStat.textContent = "RAM: armed";
        logLine("[BYOK] key armed in isolated RAM-only Blob Worker (0 storage persistence)");
      } else {
        if (ui.keyStat) ui.keyStat.textContent = "RAM: error";
        logLine("[BYOK] key rejected: " + (res && res.error ? res.error : "unknown"), "err");
      }
    } catch (err) {
      val = "";
      if (ui.keyStat) ui.keyStat.textContent = "RAM: error";
      logLine("[BYOK] worker init failed: " + (err && err.message ? err.message : String(err)), "err");
    }
  }

  async function handleWipeKey() {
    if (ui.keyInput) ui.keyInput.value = "";
    await destroyByokWorker();
    if (ui.keyStat) ui.keyStat.textContent = "RAM: wiped";
    updateProv(currentMode === "offline" ? "LOCAL_OFFLINE" : "OFFLINE_SEED");
    logLine("[BYOK] RAM key zeroed and Blob Worker terminated");
  }

  function formatGenesisLines(tag, res) {
    if (!res || typeof res !== "object") return;
    if (res.ok === 1) {
      var r = res.root ? String(res.root).slice(0, 16) : "--";
      var p0 = res.pcr0 ? String(res.pcr0).slice(0, 16) : "--";
      var cga = res.cga || "--";
      var ep = res.epoch !== undefined ? res.epoch : "?";
      logLine("[B0..B6 GENESIS] " + tag + " root=" + r + " pcr0=" + p0 + " cga=" + cga + " epoch=" + ep);
      if (res.lineage !== undefined) {
        logLine("[BLN1 LINEAGE] records=" + res.lineage);
      }
    }
  }

  function formatStep(ev) {
    if (!ev) return;
    var st = ev.stage || "";
    var dt = ev.detail || "";
    var d = ev.data || null;
    if (st === "decide") {
      var prov = d && d.provenance ? d.provenance : lastProv;
      var mdl = d && d.model ? (" model=" + d.model) : "";
      logLine("[S1 DECIDE 0 tok] " + dt + " prov=" + prov + mdl);
      if (d && d.provenance) updateProv(d.provenance);
    } else if (st === "project") {
      logLine("[S1 PROJECT 0 tok] " + dt);
    } else if (st === "emit") {
      var ep = d && d.provenance ? d.provenance : lastProv;
      var em = d && d.model ? (" model=" + d.model) : "";
      logLine("[S2 EMIT schema-locked] " + dt + " prov=" + ep + em);
      if (d && d.provenance) updateProv(d.provenance);
    } else if (st === "compile") {
      logLine("[Σ₀ BSV GATE] " + dt + (d && d.bsv ? (" bsv=0x" + (d.bsv >>> 0).toString(16)) : ""));
      if (d && d.ok === 1) formatGenesisLines("C:", d);
    } else if (st === "prove") {
      logLine("[Σ₀ BSV GATE] " + dt + " brom=" + (d ? d.brom : 0) + "B tok=" + (d ? d.tok : 0) + " d_ns=" + (d ? d.d_ns : 0));
    } else if (st === "tournament_decide") {
      logLine("[S1 DECIDE 0 tok] " + dt + " prov=" + (d && d.provenance ? d.provenance : lastProv));
      if (d && d.provenance) updateProv(d.provenance);
    } else if (st === "boot") {
      formatGenesisLines("TOURN:", d);
    } else if (st === "probe") {
      logLine("[Σ₀ BSV GATE] " + dt);
    } else if (st === "reject") {
      var bof = d && d.bootOnFail !== undefined ? d.bootOnFail : 0;
      logLine("[Σ₀ BSV GATE] " + dt + " boot_on_fail=" + bof);
      if (d && d.rejectWitness && d.rejectWitness.dsl) {
        logLine("[BSW1 -> CEGAR PATCH] witness=" + d.rejectWitness.dsl);
      }
    } else if (st === "cegar_prompt") {
      logLine("[BSW1 -> CEGAR PATCH] " + dt);
    } else if (st === "cegar_apply" || st === "repair_apply") {
      var patchTxt = d && (d.patch || d.repairPatch) ? (" patch=" + String(d.patch || d.repairPatch).replace(/\n/g, " | ")) : "";
      logLine("[BSW1 -> CEGAR PATCH] " + dt + patchTxt);
      var wr = d && (d.wasmResult || d.finalResult);
      if (wr && wr.ok === 1) formatGenesisLines("D:", wr);
    } else if (st === "cegar_empty" || st === "repair_empty") {
      logLine("[BSW1 -> CEGAR PATCH] " + dt, "err");
    }
    updateLedgerUi();
  }

  function readyOrWarn() {
    if (busy) {
      logLine("[busy] wait for active co-design run to finish", "err");
      return null;
    }
    var oe = api.getOE();
    if (!oe) {
      logLine("runtime still booting — retry in a moment", "err");
      return null;
    }
    if (currentMode === "offline") {
      logLine("offline mode: switch to Edge Proxy or BYOK RAM for live/proxy synthesis", "err");
      return null;
    }
    return oe;
  }

  async function runSynth(goal, forceGenerative) {
    var oe = readyOrWarn();
    if (!oe) return false;
    var g = String(goal || "").trim() || DEFAULT_SYNTH_GOAL;
    setBusy(true);
    try {
      logLine("[CO-DESIGN] synth goal=\"" + g + "\" mode=" + currentMode + (forceGenerative ? " gen=1" : " 0-tok-first"));
      var res = await cs.runTwoStrokeSynth(oe, client, g, {
        forceGenerative: Boolean(forceGenerative),
        ledger: ledger,
        onStep: formatStep,
      });
      updateProv(res.provenance);
      updateLedgerUi();
      api.refreshLiveState(res.wasmResult || undefined);
      logLine("[DONE] synth ok=" + (res.ok ? 1 : 0) + " path=" + res.path + " repairs=" + res.repairRounds + " prov=" + res.provenance);
      return true;
    } catch (err) {
      logLine("[ERR] synth failed: " + (err && err.message ? err.message : String(err)), "err");
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function runCegar(faultKind, goal) {
    var oe = readyOrWarn();
    if (!oe) return false;
    var fk = String(faultKind || "bnc").toLowerCase();
    if (!FAULT_KINDS[fk]) fk = "bnc";
    var g = String(goal || "").trim() || DEFAULT_CEGAR_GOAL;
    setBusy(true);
    try {
      logLine("[CO-DESIGN] cegar fault=" + fk + " goal=\"" + g + "\" mode=" + currentMode);
      var res = await cs.runLiveCegarDemo(oe, client, g, {
        faultKind: fk,
        ledger: ledger,
        onStep: formatStep,
      });
      updateProv(res.provenance);
      updateLedgerUi();
      api.refreshLiveState(res.finalResult || undefined);
      logLine(
        "[DONE] cegar ok=" + (res.ok ? 1 : 0) +
        " fault=" + res.faultKind +
        " boot_on_fail=" + res.bootOnFail +
        " lineage_inc=" + (res.lineageIncremented ? 1 : 0) +
        " prov=" + res.provenance
      );
      return true;
    } catch (err) {
      logLine("[ERR] cegar failed: " + (err && err.message ? err.message : String(err)), "err");
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function runTournament(goal) {
    var oe = readyOrWarn();
    if (!oe) return false;
    var g = String(goal || "").trim() || DEFAULT_TOURN_GOAL;
    setBusy(true);
    try {
      logLine("[CO-DESIGN] tournament goal=\"" + g + "\" mode=" + currentMode);
      var res = await cs.runSpeculativeTournament(oe, client, g, {
        ledger: ledger,
        onStep: formatStep,
      });
      updateProv(res.provenance);
      updateLedgerUi();
      api.refreshLiveState(res.bootResult || undefined);
      var winId = res.winner ? res.winner.id : "none";
      logLine("[DONE] tournament ok=" + (res.ok ? 1 : 0) + " winner=" + winId + " prov=" + res.provenance);
      return true;
    } catch (err) {
      logLine("[ERR] tournament failed: " + (err && err.message ? err.message : String(err)), "err");
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function handleExportQuine() {
    if (busy) return;
    var oe = api.getOE();
    if (!oe || typeof oe.exportBoe !== "function") {
      logLine("export quine unavailable: runtime not booted", "err");
      return;
    }
    setBusy(true);
    try {
      var boe = oe.exportBoe();
      var info = await api.exportOfflineHtml(boe);
      if (info) {
        logLine("[QUINE] exported offline connect-src='none' " + info.filename + " (" + info.bytes + " B, live scripts stripped)");
      }
    } catch (err) {
      logLine("[ERR] export quine failed: " + (err && err.message ? err.message : String(err)), "err");
    } finally {
      setBusy(false);
    }
  }

  async function interceptCommand(rawCmd) {
    var cmd = String(rawCmd || "").trim();
    if (!cmd) return false;
    var lower = cmd.toLowerCase();

    if (lower === "oracle" || lower === "oracle status") {
      var st = await client.status();
      var snap = ledger.snapshot();
      logLine(
        "[ORACLE] mode=" + currentMode +
        " has_key=" + (st.hasKey ? 1 : 0) +
        " prov=" + lastProv +
        " dec_q=" + snap.decisionQuestions +
        " out_tok=" + snap.outputTokens +
        " saved=" + snap.tokensSaved +
        " rej=" + snap.sig0Rejects +
        " fix=" + snap.cegarRepairs
      );
      return true;
    }
    if (lower === "oracle mode edge") { await setMode("edge"); return true; }
    if (lower === "oracle mode byok") { await setMode("byok"); return true; }
    if (lower === "oracle mode offline") { await setMode("offline"); return true; }
    if (lower === "oracle wipe") { await handleWipeKey(); return true; }

    if (lower === "synth" || lower.indexOf("synth ") === 0) {
      var rest = cmd.slice(5).trim();
      if (rest === "--gen" || rest.indexOf("--gen ") === 0) {
        await runSynth(rest.slice(5).trim(), true);
        return true;
      }
      if (rest === "--cegar" || rest.indexOf("--cegar ") === 0) {
        await runCegar("bnc", rest.slice(7).trim());
        return true;
      }
      await runSynth(rest, false);
      return true;
    }

    if (lower === "cegar" || lower.indexOf("cegar ") === 0) {
      var cRest = cmd.slice(5).trim();
      var fk = "bnc";
      var goal = cRest;
      if (cRest) {
        var sp = cRest.indexOf(" ");
        var first = (sp >= 0 ? cRest.slice(0, sp) : cRest).toLowerCase();
        if (FAULT_KINDS[first]) {
          fk = first;
          goal = sp >= 0 ? cRest.slice(sp + 1).trim() : "";
        }
      }
      await runCegar(fk, goal);
      return true;
    }

    if (lower === "tournament" || lower.indexOf("tournament ") === 0) {
      await runTournament(cmd.slice(10).trim());
      return true;
    }

    return false;
  }

  function injectLiveStyle() {
    if (document.getElementById("oe-live-style")) return;
    var st = document.createElement("style");
    st.id = "oe-live-style";
    st.textContent =
      "#oe-root{grid-template-rows:34px auto minmax(0,1fr) 28px;}" +
      "#oe-live-bar{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;padding:4px 10px;" +
      "background:#111520;border-bottom:1px solid var(--border);font-size:10.5px;line-height:1.3;}" +
      ".oe-lv-grp{display:flex;align-items:center;gap:4px;min-width:0;}" +
      ".oe-lv-lbl{color:var(--dim);margin-right:2px;user-select:none;}" +
      ".oe-lv-mbtn{appearance:none;font:inherit;font-size:10px;padding:1px 6px;border:1px solid var(--border-hi);" +
      "background:var(--surface);color:var(--muted);border-radius:2px;cursor:pointer;}" +
      ".oe-lv-mbtn:hover{color:var(--ink-hi);border-color:var(--purple);}" +
      ".oe-lv-mbtn.active{color:#0d1016;background:var(--orange);border-color:var(--orange);font-weight:600;}" +
      ".oe-lv-byok{display:none;align-items:center;gap:4px;}" +
      ".oe-lv-key{width:172px;font:inherit;font-size:10px;padding:1px 5px;background:var(--bg);" +
      "color:var(--ink-hi);border:1px solid var(--border-hi);border-radius:2px;outline:0;}" +
      ".oe-lv-key:focus{border-color:var(--orange);}" +
      ".oe-lv-pill{padding:1px 6px;border:1px solid var(--border-hi);font-size:10px;letter-spacing:.02em;}" +
      ".oe-lv-pill.live{color:var(--ok);border-color:#264830;background:#101c15;}" +
      ".oe-lv-pill.cache{color:var(--purple);border-color:#443463;background:#181326;}" +
      ".oe-lv-pill.seed{color:var(--orange);border-color:#563820;background:#1e1610;}" +
      ".oe-lv-pill.local{color:var(--muted);border-color:var(--border-hi);background:var(--surface);}" +
      ".oe-lv-toks{display:flex;align-items:center;gap:8px;color:var(--muted);flex-wrap:wrap;}" +
      ".oe-lv-toks b{color:var(--ink-hi);font-weight:600;}" +
      ".oe-lv-sp{flex:1 1 auto;}" +
      ".oe-lv-btn{appearance:none;font:inherit;font-size:10px;padding:1px 6px;border:1px solid var(--border-hi);" +
      "background:var(--surface);color:var(--purple);border-radius:2px;cursor:pointer;white-space:nowrap;}" +
      ".oe-lv-btn:hover{color:var(--orange);border-color:var(--orange);}" +
      ".oe-lv-btn:disabled{opacity:.5;cursor:wait;}" +
      ".oe-lv-btn.warn{color:var(--err);}" +
      ".oe-chord:disabled{opacity:.45;cursor:wait;}" +
      ".oe-chord.live b{color:var(--purple);}";
    document.head.appendChild(st);
  }

  function addTokChip(parent, label) {
    var s = el("span", "");
    s.appendChild(document.createTextNode(label + ":"));
    var b = el("b", "", "0");
    s.appendChild(b);
    parent.appendChild(s);
    return b;
  }

  function buildOracleBar(dom) {
    injectLiveStyle();

    var bar = el("section", "");
    bar.id = "oe-live-bar";
    bar.setAttribute("aria-label", "Co-Design Oracle Controls");

    var modeGrp = el("div", "oe-lv-grp");
    modeGrp.appendChild(el("span", "oe-lv-lbl", "oracle"));
    ui.modeBtns = {};
    var defs = [
      ["edge", "Edge Proxy"],
      ["byok", "BYOK RAM"],
      ["offline", "Airgap Offline"],
    ];
    for (var i = 0; i < defs.length; i++) {
      (function (id, label) {
        var b = el("button", "oe-lv-mbtn", label);
        b.type = "button";
        b.addEventListener("click", function () { setMode(id); });
        modeGrp.appendChild(b);
        ui.modeBtns[id] = b;
      })(defs[i][0], defs[i][1]);
    }
    bar.appendChild(modeGrp);

    var byokPanel = el("div", "oe-lv-byok");
    var keyInput = el("input", "oe-lv-key");
    keyInput.type = "password";
    keyInput.autocomplete = "off";
    keyInput.spellcheck = false;
    keyInput.placeholder = "Gemini API key (RAM only)";
    keyInput.setAttribute("aria-label", "Gemini API key (RAM only)");
    var setBtn = el("button", "oe-lv-btn", "SET KEY");
    setBtn.type = "button";
    setBtn.addEventListener("click", handleSetKey);
    var wipeBtn = el("button", "oe-lv-btn warn", "WIPE RAM");
    wipeBtn.type = "button";
    wipeBtn.addEventListener("click", handleWipeKey);
    var keyStat = el("span", "oe-lv-lbl", "RAM: empty");
    byokPanel.appendChild(keyInput);
    byokPanel.appendChild(setBtn);
    byokPanel.appendChild(wipeBtn);
    byokPanel.appendChild(keyStat);
    bar.appendChild(byokPanel);
    ui.byokPanel = byokPanel;
    ui.keyInput = keyInput;
    ui.keyStat = keyStat;

    var provPill = el("span", "oe-lv-pill local", "LOCAL_OFFLINE");
    bar.appendChild(provPill);
    ui.provPill = provPill;

    var toks = el("div", "oe-lv-toks");
    ui.tokDec = addTokChip(toks, "0-Tok Dec");
    ui.tokOut = addTokChip(toks, "Out Tok");
    ui.tokSaved = addTokChip(toks, "Saved vs JSON");
    ui.tokRej = addTokChip(toks, "Σ₀ Rejects");
    ui.tokFix = addTokChip(toks, "CEGAR Fix");
    bar.appendChild(toks);

    bar.appendChild(el("span", "oe-lv-sp"));

    var expBtn = el("button", "oe-lv-btn", "Export Offline Quine (.html)");
    expBtn.type = "button";
    expBtn.addEventListener("click", handleExportQuine);
    bar.appendChild(expBtn);
    ui.exportBtn = expBtn;

    if (dom.header && dom.header.nextSibling) {
      dom.root.insertBefore(bar, dom.header.nextSibling);
    } else {
      dom.root.appendChild(bar);
    }

    // Add live chords [6], [7], [8] to bottom chord strip matching [1]..[5]
    ui.chordBtns = [];
    if (dom.chords) {
      var spacer = dom.chords.querySelector(".oe-chord-sp");
      var sep = el("span", "oe-sep", "|");
      if (spacer) dom.chords.insertBefore(sep, spacer);
      else dom.chords.appendChild(sep);

      var chords = [
        ["6", "Synth 0-Tok", function () { runSynth(DEFAULT_SYNTH_GOAL, false); }],
        ["7", "Live CEGAR", function () { runCegar("bnc", DEFAULT_CEGAR_GOAL); }],
        ["8", "3-Way Tournament", function () { runTournament(DEFAULT_TOURN_GOAL); }],
      ];
      for (var c = 0; c < chords.length; c++) {
        (function (ch) {
          var b = el("button", "oe-chord live");
          b.type = "button";
          b.appendChild(el("b", "", "[" + ch[0] + "]"));
          b.appendChild(document.createTextNode(" " + ch[1]));
          b.addEventListener("click", ch[2]);
          if (spacer) dom.chords.insertBefore(b, spacer);
          else dom.chords.appendChild(b);
          ui.chordBtns.push(b);
        })(chords[c]);
      }
    }

    syncModeButtons();
    updateLedgerUi();
    updateProv(currentMode === "offline" ? "LOCAL_OFFLINE" : "OFFLINE_SEED");
  }

  function onKeyDown(ev) {
    if (ev.ctrlKey || ev.metaKey) return;
    var active = document.activeElement;
    var tag = active && active.tagName ? active.tagName.toUpperCase() : "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
      if (!ev.altKey) return;
    }
    if (ev.key === "6") { ev.preventDefault(); runSynth(DEFAULT_SYNTH_GOAL, false); }
    else if (ev.key === "7") { ev.preventDefault(); runCegar("bnc", DEFAULT_CEGAR_GOAL); }
    else if (ev.key === "8") { ev.preventDefault(); runTournament(DEFAULT_TOURN_GOAL); }
  }

  function attach() {
    api = globalThis.__OE_RDC1__;
    cs = globalThis.__OE_CODESIGN__;
    if (!api || !cs) return false;
    var dom = api.getDom();
    if (!dom || !dom.root) return false;

    ledger = cs.createTokenLedger();
    currentMode = detectDefaultMode();
    client = makeClient(currentMode, null);

    buildOracleBar(dom);
    api.registerInterceptor(interceptCommand);
    document.addEventListener("keydown", onKeyDown);
    globalThis.addEventListener("pagehide", function () {
      if (byokWorker) destroyByokWorker();
    });
    logLine("[LIVE] co-design oracle ready mode=" + currentMode + " · try [6] Synth 0-Tok | [7] Live CEGAR | [8] 3-Way Tournament | synth <goal>");
    return true;
  }

  function waitAndAttach() {
    if (attach()) return;
    var elapsed = 0;
    var timer = setInterval(function () {
      elapsed += POLL_STEP_MS;
      if (attach() || elapsed >= MAX_POLL_MS) {
        clearInterval(timer);
      }
    }, POLL_STEP_MS);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", waitAndAttach);
  } else {
    waitAndAttach();
  }
})();
