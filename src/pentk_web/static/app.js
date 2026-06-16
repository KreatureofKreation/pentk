// pentk minimal frontend.
const $ = (sel, root=document) => root.querySelector(sel);
const $$ = (sel, root=document) => Array.from(root.querySelectorAll(sel));

// Format an HTTP error Response into a human-readable string.
// Resolves to: a string suitable for alert() or text-content injection.
// NOT pre-escaped — callers writing to innerHTML must wrap in escapeHtml().
async function formatApiError(response) {
  let body;
  try { body = await response.json(); }
  catch { return `${response.status} ${response.statusText}`.trim(); }

  const d = body?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d)) {
    // Pydantic validation array: pick the first error and render its loc + msg.
    const first = d[0];
    if (first) {
      const loc = Array.isArray(first.loc) ? first.loc.filter(x => x !== "body").join(".") : "";
      const msg = first.msg;
      if (msg) return loc ? `${loc}: ${msg}` : msg;
    }
    // empty array or entry without msg — fall through to status fallback
  }
  return `${response.status} ${response.statusText}`.trim();
}

function setRunButtonsEnabled(enabled) {
  $$("form button[type=submit], form button:not([type])").forEach(btn => {
    // Skip the engagement-create button itself (it doesn't need an engagement).
    if (btn.closest("#new-eng")) return;
    btn.disabled = !enabled;
    btn.classList.toggle("opacity-50", !enabled);
    btn.classList.toggle("cursor-not-allowed", !enabled);
  });
}

// Initial state: disabled until loadEngagements resolves.
setRunButtonsEnabled(false);

// Listener WS + xterm references — disposed on tab change so browsing away
// from the listener pane doesn't leave a zombie websocket open.
let _activeListenerWS = null;
let _activeListenerTerm = null;

function disposeActiveListener() {
  if (_activeListenerWS) {
    try { _activeListenerWS.close(); } catch (e) { /* ignore */ }
    _activeListenerWS = null;
  }
  if (_activeListenerTerm) {
    try { _activeListenerTerm.dispose(); } catch (e) { /* ignore */ }
    _activeListenerTerm = null;
  }
}

// --- tabs ----------------------------------------------------------------
// Per-engagement cookie store (browser-local). The shared seam the future
// login-helper / mitmproxy features will also write to.
function saveEngagementCookie(eid, cookie) {
  if (eid == null) return;
  const key = `pentk_cookie_${eid}`;
  if (cookie) localStorage.setItem(key, cookie);
  else localStorage.removeItem(key);
}
function loadEngagementCookie(eid) {
  if (eid == null) return "";
  return localStorage.getItem(`pentk_cookie_${eid}`) || "";
}
// Fill an adversarial tab's cookie field from the saved cookie (if empty).
function autofillCookie(tool) {
  const eid = activeEngagementId();
  const ck = loadEngagementCookie(eid);
  if (!ck) return;
  const el = document.querySelector(`#${tool}-form [name="cookie"]`);
  if (el && !el.value.trim()) el.value = ck;
}

function showTab(name) {
  // Tear down the listener xterm + WS when leaving the listener pane.
  if (name !== "listener") disposeActiveListener();
  $$("[data-pane]").forEach(p => p.classList.toggle("hidden", p.dataset.pane !== name));
  $$(".tab-btn").forEach(b => {
    b.classList.toggle("bg-slate-200", b.dataset.tab === name);
  });
  if (name === "sqlmap" || name === "dalfox" || name === "hydra") { populateReconPicker(name); autofillCookie(name); }
}
$$(".tab-btn").forEach(b => b.addEventListener("click", () => showTab(b.dataset.tab)));
showTab("dashboard");

// --- egress check --------------------------------------------------------
$("#check-egress").addEventListener("click", async () => {
  const out = $("#egress-result");
  out.classList.remove("hidden");
  out.innerHTML = "Checking…";
  const r = await fetch("/api/egress/check");
  const data = await r.json();
  const cls = data.tunnel_leaks ? "bg-red-100 border-red-300"
            : !data.privado_ok ? "bg-red-100 border-red-300"
            : "bg-green-100 border-green-300";
  out.className = `mt-3 border rounded p-3 ${cls}`;
  out.innerHTML = `
    <div class="font-medium mb-1">${escapeHtml(data.banner)}</div>
    <div class="text-sm">Direct IP: <span class="font-mono">${escapeHtml(data.direct_ip ?? "—")}</span></div>
    <div class="text-sm">Proxy IP: <span class="font-mono">${escapeHtml(data.privado_ip ?? "—")}</span></div>
  `;
});

// --- engagements ---------------------------------------------------------
async function loadEngagements() {
  const r = await fetch("/api/engagements");
  const rows = await r.json();
  const ul = $("#eng-list");
  ul.innerHTML = rows.length === 0
    ? '<li class="p-3 text-slate-500 text-sm">No engagements yet.</li>'
    : rows.map(e => `<li class="p-3 flex justify-between items-center">
        <span>${escapeHtml(e.name)}</span>
        <span class="text-xs text-slate-500">${new Date(e.created_at).toLocaleString()}</span>
      </li>`).join("");
  // Populate the global active-engagement selector.
  const opts = rows.map(e => `<option value="${e.id}">${escapeHtml(e.name)}</option>`).join("");
  const sel = $("#active-engagement");
  sel.innerHTML = opts;
  const remembered = localStorage.getItem("pentk.activeEngagement");
  if (remembered && rows.some(e => String(e.id) === remembered)) {
    sel.value = remembered;
  } else {
    // Stale or missing — clear and fall through to default first option.
    if (remembered) localStorage.removeItem("pentk.activeEngagement");
    if (rows.length > 0) {
      sel.value = String(rows[0].id);
      localStorage.setItem("pentk.activeEngagement", sel.value);
    }
  }
  setRunButtonsEnabled(rows.length > 0);
}
$("#active-engagement").addEventListener("change", (ev) => {
  localStorage.setItem("pentk.activeEngagement", ev.target.value);
});

function activeEngagementId() {
  const v = $("#active-engagement").value;
  return v ? parseInt(v, 10) : null;
}

// Returns the active engagement id, or null after showing a friendly alert.
function requireEngagement() {
  const id = activeEngagementId();
  if (id === null) {
    alert("Pick an engagement in the header before running a tool.\n\nTip: open the Engagements tab to create one.");
    return null;
  }
  return id;
}

$("#new-eng").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = ev.target.name.value.trim();
  if (!name) return;
  const r = await fetch("/api/engagements", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({name}),
  });
  if (r.status === 409) { alert("Name already exists."); return; }
  ev.target.reset();
  loadEngagements();
});
loadEngagements();

// --- scan progress -------------------------------------------------------
// Format a millisecond duration as "M:SS".
function fmtElapsed(ms) {
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  return `${m}:${String(s % 60).padStart(2, "0")}`;
}

// Create (or reuse) a progress widget anchored right after `statusEl`.
// Cached on statusEl._progress so each tool has exactly one widget.
function getScanProgress(statusEl) {
  if (statusEl._progress) return statusEl._progress;
  const wrap = document.createElement("div");
  wrap.className = "scan-progress hidden";
  wrap.innerHTML = '<div class="track"><div class="bar"></div></div><div class="label"></div>'
    + '<button type="button" class="stop-btn hidden">■ Stop</button>';
  statusEl.insertAdjacentElement("afterend", wrap);
  const label = wrap.querySelector(".label");
  const stopBtn = wrap.querySelector(".stop-btn");
  let timer = null;
  let startedAt = 0;

  const stopTimer = () => { if (timer) { clearInterval(timer); timer = null; } };

  const api = {
    start() {
      stopTimer();
      wrap.classList.remove("hidden", "success", "error", "cancelled");
      wrap.classList.add("running");
      stopBtn.classList.add("hidden");
      startedAt = Date.now();
      label.textContent = "⏱ 0:00";
      timer = setInterval(() => {
        label.textContent = "⏱ " + fmtElapsed(Date.now() - startedAt);
      }, 1000);
    },
    setCancel(scanId) {
      stopBtn.classList.remove("hidden");
      stopBtn.disabled = false;
      stopBtn.onclick = () => {
        stopBtn.disabled = true;
        label.textContent = "■ stopping…";
        fetch(`/api/scans/${scanId}/cancel`, { method: "POST" }).catch(() => {});
      };
    },
    finish(success, cancelled = false) {
      stopTimer();
      stopBtn.classList.add("hidden");
      const elapsed = fmtElapsed(Date.now() - startedAt);
      wrap.classList.remove("running");
      if (cancelled) {
        wrap.classList.add("cancelled");
        label.textContent = "■ stopped after " + elapsed;
      } else {
        wrap.classList.add(success ? "success" : "error");
        label.textContent = (success ? "✓ done in " : "✗ failed in ") + elapsed;
      }
    },
    fail(reason) {
      stopTimer();
      stopBtn.classList.add("hidden");
      wrap.classList.remove("running");
      wrap.classList.add("error");
      label.textContent = "✗ " + reason;
    },
  };
  statusEl._progress = api;
  return api;
}

// --- scan run ------------------------------------------------------------
$("#scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const eid = requireEngagement();
  if (eid === null) return;
  const body = {
    engagement_id: eid,
    tool: "nmap",
    egress: f.egress.value,
    args: {
      target: f.target.value.trim(),
      ports: f.ports.value.trim() || null,
      timing: f.timing.value,
    },
  };
  const r = await fetch("/api/scans", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body),
  });
  if (!r.ok) { alert("Scan rejected: " + await formatApiError(r)); return; }
  const scan = await r.json();
  $("#cmd-preview").classList.remove("hidden");
  $("#cmd-preview").textContent = "$ " + scan.command;
  const statusEl = $("#scan-status");
  statusEl.classList.remove("hidden");
  statusEl.textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
  const out = $("#scan-output");
  $("#scan-output-details").classList.remove("hidden");
  out.textContent = "";
  out._findingsContainer = $("#scan-findings");
  out._findingsRenderer = renderNmapFindings;
  out._findingsContainer.dataset.scanId = String(scan.id);
  // Clear the previous run's table so stale findings don't linger.
  out._findingsContainer.innerHTML = "";
  out._findingsContainer.classList.add("hidden");
  out._findingsDetailsId = "scan-output-details";
  getScanProgress(statusEl).start();
  attachWS(scan.id, out, "scan-status");
});

// --- nmap port-scope toggle + ETA ----------------------------------------
// Count ports in a spec like "22,80,443" or "1-1000". Blank → 1000 (nmap's
// top-1000 default). Returns null if the spec can't be parsed.
function countPorts(spec) {
  if (!spec || !spec.trim()) return 1000;
  let total = 0;
  for (const part of spec.split(",")) {
    const p = part.trim();
    if (!p) continue;
    const m = p.match(/^(\d+)-(\d+)$/);
    if (m) {
      total += Math.max(0, (+m[2]) - (+m[1]) + 1);
    } else if (/^\d+$/.test(p)) {
      total += 1;
    } else {
      return null;
    }
  }
  return total || 1000;
}

// Range strings indexed [timing][bucket]; bucket = tiny/small/medium/large.
// Ranges tuned for a real internet host (latency + filtering), not a LAN box —
// a LAN target will usually beat the low end. Over-estimating is friendlier
// than under-estimating, so a scan never feels "stuck".
const _ETA_TABLE = {
  T0: ["2–6 min", "45+ min", "hours", "many hours"],
  T1: ["1–2 min", "20–60 min", "1–3 h", "hours"],
  T2: ["30–90 s", "1–4 min", "20–45 min", "1–2 h"],
  T3: ["10–30 s", "30 s–2 min", "5–20 min", "15–40 min"],
  T4: ["5–15 s", "15–45 s", "2–10 min", "5–15 min"],
  T5: ["3–10 s", "10–30 s", "1–6 min", "3–8 min"],
};

function _bucketIndex(count) {
  if (count <= 200) return 0;
  if (count <= 2000) return 1;
  if (count <= 15000) return 2;
  return 3;
}

// Human-readable estimate. egress !== "direct" means proxied (Tor).
function estimateScanTime(portCount, timing, egress) {
  if (portCount === null) return "Estimated: depends on your port list";
  const row = _ETA_TABLE[timing] || _ETA_TABLE.T3;
  const idx = _bucketIndex(portCount);
  const proxied = egress !== "direct";
  if (proxied && idx === 3) {
    return "⚠ hours over Tor — avoid; use Direct on your own lab";
  }
  const warn = proxied ? " · via Tor: several× slower" : "";
  return `⏱ Estimated: ~${row[idx]}${warn}`;
}

(function wireScanScope() {
  const portsInput = $('#scan-form input[name="ports"]');
  const timingSel = $('#scan-form select[name="timing"]');
  const egressSel = $('#scan-form select[name="egress"]');
  const etaEl = $("#scan-eta");
  const scopeBtns = $$("#scan-scope .scope-btn");
  if (!portsInput || !etaEl || scopeBtns.length === 0) return;

  let scope = "top"; // "top" | "all" | "custom"

  function updateEta() {
    const count = scope === "top" ? 1000
                : scope === "all" ? 65535
                : countPorts(portsInput.value);
    const timing = timingSel ? timingSel.value : "T2";
    const egress = egressSel ? egressSel.value : "privado";
    const scopeLabel = scope === "top" ? "top 1000" : scope === "all" ? "all ports" : "custom";
    const originLabel = egress === "direct" ? "direct" : "Tor";
    etaEl.textContent = `${estimateScanTime(count, timing, egress)} · ${scopeLabel}, ${timing}, ${originLabel}`;
  }

  function applyScope(next) {
    scope = next;
    scopeBtns.forEach(b => b.classList.toggle("bg-slate-200", b.dataset.scope === scope));
    if (scope === "top") {
      portsInput.value = "";
      portsInput.disabled = true;
      portsInput.classList.add("opacity-60", "bg-slate-100");
    } else if (scope === "all") {
      portsInput.value = "1-65535";
      portsInput.disabled = true;
      portsInput.classList.add("opacity-60", "bg-slate-100");
    } else {
      portsInput.disabled = false;
      portsInput.classList.remove("opacity-60", "bg-slate-100");
      portsInput.focus();
    }
    updateEta();
  }

  scopeBtns.forEach(b => b.addEventListener("click", () => applyScope(b.dataset.scope)));
  if (timingSel) timingSel.addEventListener("change", updateEta);
  if (egressSel) egressSel.addEventListener("change", updateEta);
  portsInput.addEventListener("input", () => { if (scope === "custom") updateEta(); });

  applyScope("top");
})();

function attachWS(scanId, outEl = null, statusElId = "scan-status") {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scanId}`);
  const out = outEl ?? $("#scan-output");
  const statusEl = $(`#${statusElId}`);
  const progress = statusEl ? statusEl._progress : null;
  if (progress) progress.setCancel(scanId);
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      // Resolve the real terminal status so we can color the bar and decide
      // whether to auto-expand the raw output. The WS 'done' frame fires for
      // done/error/cancelled alike; only the Scan row distinguishes them.
      fetch(`/api/scans/${scanId}`)
        .then(r => r.json())
        .then(scan => {
          const ok = scan.status === "done";
          const cancelled = scan.status === "cancelled";
          if (statusEl) statusEl.textContent += ok ? " — done" : ` — ${scan.status}`;
          if (progress) progress.finish(ok, cancelled);
          if (out._findingsContainer && out._findingsRenderer) {
            return fetch(`/api/scans/${scanId}/findings`)
              .then(r => r.json())
              .then(findings => {
                out._findingsContainer.classList.remove("hidden");
                out._findingsRenderer(findings, out._findingsContainer);
                // Auto-expand raw output when there's nothing to show or the
                // scan failed, so the user can see what the tool printed.
                if ((!findings.length || !ok) && out._findingsDetailsId) {
                  const det = document.getElementById(out._findingsDetailsId);
                  if (det) det.setAttribute("open", "");
                }
              });
          }
        })
        .catch(() => { if (progress) progress.finish(false); });
      return;
    }
    out.textContent += msg.chunk + "\n";
    out.scrollTop = out.scrollHeight;
  };
  ws.onerror = () => {
    out.textContent += "\n[ws error]\n";
    if (progress) progress.fail("connection lost");
  };
}

// --- generic tool submit -------------------------------------------------
function wireToolForm(toolName, formId, statusId, outputId, cmdPreviewId, buildBody, opts = {}) {
  $(`#${formId}`).addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const eid = requireEngagement();
    if (eid === null) return;
    const body = buildBody(f);
    body.engagement_id = eid;  // override whatever buildBody put there
    const r = await fetch("/api/scans", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    });
    if (!r.ok) { alert(`${toolName} rejected: ` + await formatApiError(r)); return; }
    const scan = await r.json();
    $(`#${cmdPreviewId}`).classList.remove("hidden");
    $(`#${cmdPreviewId}`).textContent = "$ " + scan.command;
    const statusEl = $(`#${statusId}`);
    statusEl.classList.remove("hidden");
    statusEl.textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
    const out = $(`#${outputId}`);
    if (opts.findingsContainerId && opts.findingsRenderer) {
      out._findingsContainer = $(`#${opts.findingsContainerId}`);
      out._findingsRenderer = opts.findingsRenderer;
      out._findingsContainer.dataset.scanId = String(scan.id);
      // Clear the previous run's findings so stale results don't linger.
      out._findingsContainer.innerHTML = "";
      out._findingsContainer.classList.add("hidden");
      if (opts.outputDetailsId) out._findingsDetailsId = opts.outputDetailsId;
    }
    if (opts.outputDetailsId) {
      $(`#${opts.outputDetailsId}`).classList.remove("hidden");
    } else {
      out.classList.remove("hidden");
    }
    out.textContent = "";
    getScanProgress(statusEl).start();
    attachWS(scan.id, out, statusId);
  });
}

wireToolForm("ffuf", "ffuf-form", "ffuf-status", "ffuf-output", "ffuf-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "ffuf",
  egress: f.egress.value,
  args: {
    target_url: f.target_url.value.trim(),
    wordlist: f.wordlist.value.trim(),
    extensions: f.extensions.value.trim() || null,
  },
}), {
  findingsContainerId: "ffuf-findings",
  findingsRenderer: renderFfufFindings,
  outputDetailsId: "ffuf-output-details",
});

wireToolForm("gobuster", "gobuster-form", "gobuster-status", "gobuster-output", "gobuster-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "gobuster",
  egress: f.egress.value,
  args: {
    mode: f.mode.value,
    target: f.target.value.trim(),
    wordlist: f.wordlist.value.trim(),
    extensions: f.extensions.value.trim() || null,
  },
}));

wireToolForm("whatweb", "whatweb-form", "whatweb-status", "whatweb-output", "whatweb-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "whatweb",
  egress: f.egress.value,
  args: {
    target_url: f.target_url.value.trim(),
    aggression: parseInt(f.aggression.value, 10),
  },
}));

wireToolForm("subfinder", "subfinder-form", "subfinder-status", "subfinder-output", "subfinder-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "subfinder",
  egress: "direct",  // always — wrapper enforces this server-side too
  args: {domain: f.domain.value.trim()},
}));

wireToolForm("searchsploit", "searchsploit-form", "searchsploit-status", "searchsploit-output", "searchsploit-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "searchsploit",
  egress: "direct",
  args: { query: f.query.value.trim() },
}), {
  findingsContainerId: "searchsploit-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "searchsploit-output-details",
});

wireToolForm("gau", "gau-form", "gau-status", "gau-output", "gau-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "gau",
  egress: "direct",  // passive — wrapper forces direct server-side too
  args: { domain: f.domain.value.trim() },
}), {
  findingsContainerId: "gau-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "gau-output-details",
});

wireToolForm("gowitness", "gowitness-form", "gowitness-status", "gowitness-output", "gowitness-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "gowitness",
  egress: f.egress.value,
  args: { target_url: f.target_url.value.trim() },  // engagement_id injected server-side
}), {
  findingsContainerId: "gowitness-findings",
  findingsRenderer: renderScreenshots,
  outputDetailsId: "gowitness-output-details",
});

wireToolForm("wafw00f", "wafw00f-form", "wafw00f-status", "wafw00f-output", "wafw00f-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "wafw00f",
  egress: f.egress.value,
  args: { target_url: f.target_url.value.trim() },
}), {
  findingsContainerId: "wafw00f-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "wafw00f-output-details",
});

wireToolForm("httpx", "httpx-form", "httpx-status", "httpx-output", "httpx-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "httpx",
  egress: f.egress.value,
  args: { target: f.target.value.trim() },
}), {
  findingsContainerId: "httpx-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "httpx-output-details",
});

wireToolForm("nikto", "nikto-form", "nikto-status", "nikto-output", "nikto-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "nikto",
  egress: f.egress.value,
  args: { target_url: f.target_url.value.trim() },
}), {
  findingsContainerId: "nikto-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "nikto-output-details",
});

wireToolForm("nuclei", "nuclei-form", "nuclei-status", "nuclei-output", "nuclei-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "nuclei",
  egress: f.egress.value,
  args: { target: f.target.value.trim(), severity: f.severity.value },
}), {
  findingsContainerId: "nuclei-findings",
  findingsRenderer: reconRenderFindings,
  outputDetailsId: "nuclei-output-details",
});

wireToolForm("revshell", "revshell-form", "revshell-status", "revshell-output", "revshell-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "revshell",
  egress: "direct",
  args: {
    language: f.language.value,
    lhost: f.lhost.value.trim(),
    lport: parseInt(f.lport.value, 10),
  },
}));

wireToolForm("msfvenom", "msfvenom-form", "msfvenom-status", "msfvenom-output", "msfvenom-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "msfvenom",
  egress: "direct",
  args: {
    payload_type: f.payload_type.value,
    format: f.format.value,
    lhost: f.lhost.value.trim(),
    lport: parseInt(f.lport.value, 10),
    out_filename: f.out_filename.value.trim(),
  },
}), {
  findingsContainerId: "msfvenom-findings",
  findingsRenderer: renderMsfvenomFindings,
  outputDetailsId: "msfvenom-output-details",
});

// LHOST auto-fill on tab activation.
async function maybeAutofillLhost() {
  try {
    const r = await fetch("/api/lhost/suggest");
    const d = await r.json();
    if (d.lhost) {
      $$("input[name=lhost]").forEach(inp => { if (!inp.value) inp.value = d.lhost; });
    }
  } catch (e) { /* no-op */ }
}
$$(".tab-btn").forEach(b => b.addEventListener("click", () => {
  if (["revshell", "msfvenom", "listener"].includes(b.dataset.tab)) maybeAutofillLhost();
}));

// --- listener (xterm.js) -------------------------------------------------
let _xtermLoaded = false;
async function loadXterm() {
  if (_xtermLoaded) return;
  await new Promise((res, rej) => {
    const s = document.createElement("script");
    s.src = "https://cdn.jsdelivr.net/npm/xterm@5.5.0/lib/xterm.js";
    s.onload = res; s.onerror = rej;
    document.head.appendChild(s);
  });
  _xtermLoaded = true;
}

$("#listener-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const eid = requireEngagement();
  if (eid === null) return;
  const lport = parseInt(f.lport.value, 10);
  const body = {
    engagement_id: eid,
    tool: "listener",
    egress: "direct",
    args: {lport},
  };
  const r = await fetch("/api/scans", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body),
  });
  if (!r.ok) { alert("Listener rejected: " + await formatApiError(r)); return; }
  const scan = await r.json();
  $("#listener-status").classList.remove("hidden");
  $("#listener-status").textContent = `Listener #${scan.id} on port ${lport} (waiting for callback)`;

  // Tear down any previous listener before starting a new one.
  disposeActiveListener();

  await loadXterm();
  const termEl = $("#listener-term");
  termEl.classList.remove("hidden");
  termEl.innerHTML = "";
  const term = new window.Terminal({ cursorBlink: true, fontSize: 13, theme: { background: "#000" } });
  term.open(termEl);
  _activeListenerTerm = term;

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/listener/${scan.id}`);
  _activeListenerWS = ws;
  ws.binaryType = "arraybuffer";

  ws.onmessage = (ev) => {
    if (typeof ev.data === "string") {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "error") { term.write(`\r\n[error] ${msg.message}\r\n`); return; }
      } catch (e) { /* fall through to write raw */ }
      term.write(ev.data);
    } else {
      term.write(new Uint8Array(ev.data));
    }
  };
  ws.onclose = () => term.write("\r\n[listener disconnected]\r\n");
  term.onData((data) => {
    if (ws.readyState === WebSocket.OPEN) ws.send(new TextEncoder().encode(data));
  });
});

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
}

// Render nmap open_port findings as a table inside `containerEl`.
function renderNmapFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No open ports found.</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data;
    const svc = [d.service_name, d.product, d.version].filter(Boolean).join(" ");
    return `<tr class="border-t">
      <td class="px-2 py-1 font-mono">${escapeHtml(d.port)}/${escapeHtml(d.protocol)}</td>
      <td class="px-2 py-1">${escapeHtml(d.state)}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(svc || "—")}</td>
    </tr>`;
  }).join("");
  containerEl.innerHTML = `
    <table class="w-full text-sm bg-white border rounded">
      <thead class="bg-slate-100 text-left text-xs uppercase tracking-wide">
        <tr><th class="px-2 py-1">Port</th><th class="px-2 py-1">State</th><th class="px-2 py-1">Service</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}

// Render dalfox xss findings.
function renderDalfoxFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No XSS found (or the right cookie/POST data is needed to reach the parameter).</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data || {};
    return `<div class="border rounded p-2 bg-white space-y-1">
      <div class="font-mono text-sm"><span class="text-red-700 font-semibold">XSS</span> [${escapeHtml(d.severity || "?")}] · param <b>${escapeHtml(d.param || "?")}</b> · ${escapeHtml(d.type || "")}</div>
      ${d.payload ? `<div class="text-xs text-slate-600 break-all">payload: <code>${escapeHtml(d.payload)}</code></div>` : ""}
      ${d.url ? `<div class="text-xs text-slate-500 break-all">${escapeHtml(d.url)}</div>` : ""}
    </div>`;
  }).join("");
  containerEl.innerHTML = rows;
}

// Render hydra credential findings.
function renderHydraFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No valid credentials found.</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data || {};
    return `<div class="border rounded p-2 bg-white font-mono text-sm">
      <span class="text-red-700 font-semibold">CRED</span> · ${escapeHtml(d.service || "?")} ${escapeHtml(d.host || "")}:${escapeHtml(String(d.port ?? ""))}
      · <b>${escapeHtml(d.username || "")}</b> : <b>${escapeHtml(d.password || "")}</b>
    </div>`;
  }).join("");
  containerEl.innerHTML = rows;
}

// Render sqlmap sql_injection findings.
function renderSqlmapFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No SQL injection found (or the right cookie/POST data is needed to reach the parameter).</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data || {};
    const types = (d.types || []).join(", ");
    const dbs = (d.dbs || []).join(", ");
    const dumped = (d.dumped || []).join(", ");
    return `<div class="border rounded p-2 bg-white space-y-1">
      <div class="font-mono text-sm"><span class="text-red-700 font-semibold">SQLi</span> · param <b>${escapeHtml(d.param || "?")}</b> (${escapeHtml(d.place || "?")})</div>
      <div class="text-xs text-slate-600">Types: ${escapeHtml(types)}</div>
      ${d.dbms ? `<div class="text-xs text-slate-600">DBMS: ${escapeHtml(d.dbms)}</div>` : ""}
      ${dbs ? `<div class="text-xs text-slate-600">Databases: ${escapeHtml(dbs)}</div>` : ""}
      ${dumped ? `<div class="text-xs text-red-700">Dumped: ${escapeHtml(dumped)}</div>` : ""}
    </div>`;
  }).join("");
  containerEl.innerHTML = rows;
}

// Prefill Auto-recon with a discovered host and jump there (no auto-run).
function handOffToRecon(ip) {
  const t = document.querySelector('#recon-form [name="target"]');
  if (t) t.value = ip;
  const eg = document.querySelector('#recon-form [name="egress"]');
  if (eg) eg.value = "direct";  // LAN target → direct
  showTab("recon");
  const form = document.getElementById("recon-form");
  if (form) form.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Render lansweep live_host findings as a table with a per-host Auto-recon hand-off.
function renderLansweepFindings(findings, containerEl) {
  const hosts = findings.filter(f => f.kind === "live_host");
  if (!hosts.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No live hosts (or the container can\'t reach this LAN).</div>';
    return;
  }
  const rows = hosts.map(f => {
    const d = f.data || {};
    const vend = d.vendor ? ` (${escapeHtml(d.vendor)})` : "";
    return `<tr class="border-t">
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.ip || "")}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.hostname || "")}</td>
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.mac || "")}${vend}</td>
      <td class="px-2 py-1"><button data-recon-ip="${escapeHtml(d.ip || "")}" class="text-xs border border-blue-300 text-blue-700 rounded px-2 py-1">→ Auto-recon</button></td></tr>`;
  }).join("");
  containerEl.innerHTML = `<table class="w-full text-sm"><tbody>
    <tr class="text-left text-xs text-slate-500"><th class="px-2">IP</th><th class="px-2">Hostname</th><th class="px-2">MAC / vendor</th><th class="px-2"></th></tr>
    ${rows}</tbody></table>`;
  containerEl.querySelectorAll("[data-recon-ip]").forEach(btn => {
    btn.addEventListener("click", () => handOffToRecon(btn.dataset.reconIp));
  });
}

// Render InternetDB findings (reused kinds) as a compact kind/detail table.
function renderInternetdbFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No Shodan data (private IP, or nothing indexed for it).</div>';
    return;
  }
  const detail = (f) => {
    const d = f.data || {};
    switch (f.kind) {
      case "open_port": return `port ${d.port}/tcp`;
      case "vulnerability": return d.name;
      case "subdomain": return d.name;
      case "web_technology": return d.plugin;
      case "web_finding": return d.message;
      default: return JSON.stringify(d);
    }
  };
  const rows = findings.map(f =>
    `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs">${escapeHtml(f.kind)}</td><td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(detail(f))}</td></tr>`
  ).join("");
  containerEl.innerHTML = `<table class="w-full text-sm"><tbody>${rows}</tbody></table>`;
}

// Render ffuf http_endpoint findings as a hit list inside `containerEl`.
function renderFfufFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No paths matched.</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data;
    return `<tr class="border-t">
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.url ?? d.path ?? "?")}</td>
      <td class="px-2 py-1">${escapeHtml(d.status ?? "—")}</td>
      <td class="px-2 py-1 text-xs">${escapeHtml(d.length ?? "—")}</td>
    </tr>`;
  }).join("");
  containerEl.innerHTML = `
    <table class="w-full text-sm bg-white border rounded">
      <thead class="bg-slate-100 text-left text-xs uppercase tracking-wide">
        <tr><th class="px-2 py-1">URL/Path</th><th class="px-2 py-1">Status</th><th class="px-2 py-1">Length</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}

// Render msfvenom payload_binary finding as an info card with a download link.
function renderMsfvenomFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No payload generated.</div>';
    return;
  }
  const f = findings.find(x => x.kind === "payload_binary");
  if (!f) { containerEl.innerHTML = ''; return; }
  const d = f.data;
  const sizeKb = (d.size_bytes / 1024).toFixed(1);
  const filename = d.path.split("/").pop();
  containerEl.innerHTML = `
    <div class="border rounded p-3 bg-green-50 border-green-200">
      <div class="font-medium mb-1">Payload generated</div>
      <div class="text-sm">Type: <span class="font-mono">${escapeHtml(d.payload_type)}</span></div>
      <div class="text-sm">Format: <span class="font-mono">${escapeHtml(d.format)}</span></div>
      <div class="text-sm">LHOST:LPORT → <span class="font-mono">${escapeHtml(d.lhost)}:${escapeHtml(d.lport)}</span></div>
      <div class="text-sm">Saved to: <span class="font-mono break-all">${escapeHtml(d.path)}</span></div>
      <div class="text-sm">Size: <span class="font-mono">${escapeHtml(sizeKb)} KB</span></div>
      <a class="inline-block mt-2 bg-green-600 text-white px-3 py-2 rounded"
         id="msfvenom-download-link">⬇ Download ${escapeHtml(filename)}</a>
    </div>`;
  // Hydrate the link with the real download URL (we have scanId from dataset).
  const a = $("#msfvenom-download-link");
  if (a) a.href = `/api/scans/${containerEl.dataset.scanId}/payload`;
}

// --- loot ----------------------------------------------------------------
async function loadLoot() {
  const eid = activeEngagementId();
  const ul = $("#loot-list");
  if (eid === null) {
    ul.innerHTML =
      '<li class="p-3 text-slate-500 text-sm">No engagements yet — create one first.</li>';
    return;
  }
  const r = await fetch(`/api/engagements/${eid}/loot`);
  if (!r.ok) {
    ul.innerHTML = `<li class="p-3 text-red-600 text-sm">Failed to load loot: ${escapeHtml(await formatApiError(r))}</li>`;
    return;
  }
  const rows = await r.json();
  ul.innerHTML = rows.length === 0
    ? '<li class="p-3 text-slate-500 text-sm">No loot yet.</li>'
    : rows.map(l => `<li class="p-3 flex justify-between items-start gap-3">
        <div>
          <div class="text-sm"><span class="font-mono bg-slate-200 px-1 rounded">${escapeHtml(l.kind)}</span> ${escapeHtml(l.label || "")}</div>
          <pre class="text-xs text-slate-600 font-mono whitespace-pre-wrap">${escapeHtml(JSON.stringify(l.data ?? {}, null, 2))}</pre>
        </div>
        <button data-loot-del="${l.id}" data-loot-eng="${eid}" class="text-red-600 text-sm">Delete</button>
      </li>`).join("");
}

$("#loot-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const eid = requireEngagement();
  if (eid === null) return;
  const f = ev.target;
  let data = null;
  if (f.data.value.trim()) {
    try { data = JSON.parse(f.data.value); }
    catch (e) { alert("Data must be valid JSON: " + e.message); return; }
  }
  const r = await fetch(`/api/engagements/${eid}/loot`, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({kind: f.kind.value, label: f.label.value || null, data}),
  });
  if (!r.ok) { alert("Failed: " + await formatApiError(r)); return; }
  f.reset();
  loadLoot();
});

$("#loot-list").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-loot-del]");
  if (!btn) return;
  if (!confirm("Delete this loot entry?")) return;
  const lid = btn.dataset.lootDel, eid = btn.dataset.lootEng;
  const r = await fetch(`/api/engagements/${eid}/loot/${lid}`, {method: "DELETE"});
  if (r.ok) loadLoot();
  else alert("Delete failed: " + await formatApiError(r));
});

// Refresh loot whenever the tab is shown.
$('[data-tab="loot"]').addEventListener("click", loadLoot);
// Refresh when the active engagement changes too.
$("#active-engagement").addEventListener("change", () => {
  if (!$('[data-pane="loot"]').classList.contains("hidden")) loadLoot();
});

// --- screenshots ---------------------------------------------------------
async function loadShots() {
  const eid = activeEngagementId();
  const gallery = $("#shot-gallery");
  if (eid === null) {
    gallery.innerHTML = '<div class="text-slate-500 text-sm col-span-full">No engagements yet — create one first.</div>';
    return;
  }
  const r = await fetch(`/api/engagements/${eid}/screenshots`);
  if (!r.ok) {
    gallery.innerHTML = `<div class="text-red-600 text-sm col-span-full">Failed to load screenshots: ${escapeHtml(await formatApiError(r))}</div>`;
    return;
  }
  const rows = await r.json();
  gallery.innerHTML = rows.length === 0
    ? '<div class="text-slate-500 text-sm col-span-full">No screenshots yet.</div>'
    : rows.map(s => `<figure class="bg-white border rounded p-1">
        <a href="/api/engagements/${eid}/screenshots/${s.id}/raw" target="_blank" rel="noopener">
          <img src="/api/engagements/${eid}/screenshots/${s.id}/raw" alt="${escapeHtml(s.caption || "screenshot")}" class="w-full h-32 object-cover rounded">
        </a>
        <figcaption class="text-xs p-1 truncate" title="${escapeHtml(s.caption || "")}">${escapeHtml(s.caption || "(no caption)")}</figcaption>
      </figure>`).join("");
}

$("#shot-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const eid = requireEngagement();
  if (eid === null) return;
  const f = ev.target;
  if (!f.file.files[0]) { alert("Pick an image first."); return; }
  const fd = new FormData();
  fd.append("file", f.file.files[0]);
  if (f.caption.value) fd.append("caption", f.caption.value);
  const r = await fetch(`/api/engagements/${eid}/screenshots`, {method: "POST", body: fd});
  if (!r.ok) { alert("Upload failed: " + await formatApiError(r)); return; }
  f.reset();
  loadShots();
});

// Refresh gallery whenever the tab is shown.
$('[data-tab="shots"]').addEventListener("click", loadShots);
// Refresh when the active engagement changes too.
$("#active-engagement").addEventListener("change", () => {
  if (!$('[data-pane="shots"]').classList.contains("hidden")) loadShots();
});

// --- learn drawer --------------------------------------------------------
// Per-tab default knowledge key. Plan 4 will fill in more entries.
const LEARN_KEY_FOR_TAB = {
  dashboard: "glossary",
  engagements: "glossary",
  scan: "nmap",
  ffuf: "glossary",
  gobuster: "glossary",
  whatweb: "glossary",
  loot: "glossary",
  shots: "glossary",
  glossary: "glossary",
};

const learnDrawer = $("#learn-drawer");
const learnContent = $("#learn-content");

async function showLearnFor(key) {
  learnContent.innerHTML = "Loading…";
  learnDrawer.classList.remove("hidden");
  const r = await fetch(`/api/knowledge/${encodeURIComponent(key)}`);
  if (!r.ok) {
    learnContent.innerHTML = `<p>No content yet for <code>${escapeHtml(key)}</code>.</p>`;
    return;
  }
  const data = await r.json();
  // Server already sanitizes HTML via bleach; safe to inject.
  learnContent.innerHTML = data.html;
}

$("#learn-toggle").addEventListener("click", () => {
  const activeBtn = $(".tab-btn.bg-slate-200");
  const tab = activeBtn ? activeBtn.dataset.tab : "dashboard";
  showLearnFor(LEARN_KEY_FOR_TAB[tab] || "glossary");
});

$("#learn-close").addEventListener("click", () => {
  learnDrawer.classList.add("hidden");
});

wireToolForm("lansweep", "lansweep-form", "lansweep-status", "lansweep-output", "lansweep-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "lansweep",
  egress: "direct",
  args: { target: f.target.value.trim() },
}), {
  findingsContainerId: "lansweep-findings",
  findingsRenderer: renderLansweepFindings,
  outputDetailsId: "lansweep-output-details",
});

wireToolForm("internetdb", "internetdb-form", "internetdb-status", "internetdb-output", "internetdb-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "internetdb",
  egress: f.egress.value,
  args: { ip: f.ip.value.trim() },
}), {
  findingsContainerId: "internetdb-findings",
  findingsRenderer: renderInternetdbFindings,
  outputDetailsId: "internetdb-output-details",
});

wireToolForm("sqlmap", "sqlmap-form", "sqlmap-status", "sqlmap-output", "sqlmap-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "sqlmap",
  egress: f.egress.value,
  args: {
    target_url: f.target_url.value.trim(),
    data: f.data.value.trim() || null,
    cookie: f.cookie.value.trim() || null,
    dump: f.dump.checked,
  },
}), {
  findingsContainerId: "sqlmap-findings",
  findingsRenderer: renderSqlmapFindings,
  outputDetailsId: "sqlmap-output-details",
});

wireToolForm("hydra", "hydra-form", "hydra-status", "hydra-output", "hydra-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "hydra",
  egress: f.egress.value,
  args: {
    service: f.service.value,
    host: f.host.value.trim(),
    port: f.port.value.trim() ? parseInt(f.port.value.trim(), 10) : null,
    username: f.username.value.trim() || null,
    userlist: f.userlist.value.trim() || null,
    password: f.password.value.trim() || null,
    passlist: f.passlist.value.trim() || null,
    form_path: f.form_path.value.trim() || null,
    form_body: f.form_body.value.trim() || null,
    form_fail: f.form_fail.value.trim() || null,
    cookie: f.cookie.value.trim() || null,
  },
}), {
  findingsContainerId: "hydra-findings",
  findingsRenderer: renderHydraFindings,
  outputDetailsId: "hydra-output-details",
});

wireToolForm("dalfox", "dalfox-form", "dalfox-status", "dalfox-output", "dalfox-cmd-preview", (f) => ({
  engagement_id: activeEngagementId(),
  tool: "dalfox",
  egress: f.egress.value,
  args: {
    target_url: f.target_url.value.trim(),
    data: f.data.value.trim() || null,
    cookie: f.cookie.value.trim() || null,
  },
}), {
  findingsContainerId: "dalfox-findings",
  findingsRenderer: renderDalfoxFindings,
  outputDetailsId: "dalfox-output-details",
});

// --- WiFi import (airodump CSV) ------------------------------------------
(function wireWifiImport() {
  const form = document.getElementById("wifi-form");
  if (!form) return;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const eid = requireEngagement();
    if (eid === null) return;
    const csv = form.csv.value;
    const status = document.getElementById("wifi-status");
    status.textContent = "Importing…";
    let r;
    try {
      r = await fetch(`/api/engagements/${eid}/wifi-import`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ csv }),
      });
    } catch (e) { status.textContent = "✗ request failed"; return; }
    if (!r.ok) { status.textContent = "✗ " + await formatApiError(r); return; }
    const data = await r.json();
    status.textContent = `✓ imported ${data.ap_count} APs, ${data.client_count} clients`;
    const findings = await (await fetch(`/api/scans/${data.scan_id}/findings`)).json();
    renderWifi(findings);
  });
})();

function renderWifi(findings) {
  const aps = findings.filter(f => f.kind === "wifi_ap");
  const clients = findings.filter(f => f.kind === "wifi_client");
  const secClass = (s) => {
    const v = String(s || "").toUpperCase();
    if (v.includes("WPA3")) return "text-green-700";
    if (v.includes("WPA2")) return "text-amber-700";
    return "text-red-700";
  };
  const apRows = aps.map(f => {
    const d = f.data || {};
    return `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.ssid || "?")}</td>
      <td class="px-2 py-1 font-mono text-xs ${secClass(d.security)}">${escapeHtml(d.security || "?")}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.channel || "")}</td>
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.bssid || "")}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(d.signal || "")}</td></tr>`;
  }).join("");
  document.getElementById("wifi-aps").innerHTML = aps.length
    ? `<h3 class="font-semibold mt-2">Access points (${aps.length})</h3>
       <table class="w-full text-sm"><tbody>
       <tr class="text-left text-xs text-slate-500"><th class="px-2">SSID</th><th class="px-2">Security</th><th class="px-2">Ch</th><th class="px-2">BSSID</th><th class="px-2">Signal</th></tr>
       ${apRows}</tbody></table>`
    : '<div class="text-sm text-slate-500">No APs parsed — paste an airodump CSV.</div>';
  const clRows = clients.map(f => {
    const d = f.data || {};
    return `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.mac || "")}</td>
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.bssid || "")}</td>
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.probes || "")}</td></tr>`;
  }).join("");
  document.getElementById("wifi-clients").innerHTML = clients.length
    ? `<h3 class="font-semibold mt-3">Clients (${clients.length})</h3>
       <table class="w-full text-sm"><tbody>
       <tr class="text-left text-xs text-slate-500"><th class="px-2">Device MAC</th><th class="px-2">Associated AP</th><th class="px-2">Probes</th></tr>
       ${clRows}</tbody></table>`
    : "";
}

// --- auto-recon ----------------------------------------------------------
const RECON_WEB_PORTS = new Set([80, 443, 8000, 8080, 8443, 8888]);
const RECON_DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/common.txt";
const RECON_MAX_WEB_URLS = 5;

// Auto-recon abort state: Stop sets reconAbort + cancels the in-flight scan.
let reconAbort = false;
let currentReconScanId = null;

// POST a scan, watch its WebSocket, resolve once with terminal status +
// parsed findings. Never rejects — a failure resolves with status "error"
// so the chain keeps going.
function runScanAsync(body) {
  if (reconAbort) return Promise.resolve({ scanId: null, status: "cancelled", findings: [] });
  return new Promise((resolve) => {
    fetch("/api/scans", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(body),
    }).then(async (r) => {
      if (!r.ok) {
        resolve({ scanId: null, status: "rejected", findings: [] });
        return;
      }
      const scan = await r.json();
      currentReconScanId = scan.id;
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scan.id}`);
      let settled = false;
      const finish = async () => {
        if (settled) return;
        settled = true;
        let status = "error";
        try { status = (await (await fetch(`/api/scans/${scan.id}`)).json()).status; } catch (e) { /* keep error */ }
        let findings = [];
        try { findings = await (await fetch(`/api/scans/${scan.id}/findings`)).json(); } catch (e) { /* empty */ }
        resolve({ scanId: scan.id, status, findings });
      };
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.type === "done") { ws.close(); finish(); }
      };
      ws.onerror = () => finish();
      ws.onclose = () => { if (!settled) finish(); };
    }).catch(() => resolve({ scanId: null, status: "error", findings: [] }));
  });
}

function reconIsIPv4(s) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(s); }
function reconIsDomain(t) { return t.includes(".") && !reconIsIPv4(t); }
function reconIsInternal(t) {
  if (reconIsIPv4(t)) {
    return /^127\./.test(t) || /^10\./.test(t) || /^192\.168\./.test(t)
        || /^172\.(1[6-9]|2\d|3[01])\./.test(t);
  }
  return !t.includes("."); // single-label hostname like "dvwa"
}
function reconIsPublicIp(t) { return reconIsIPv4(t) && !reconIsInternal(t); }

// From nmap open_port findings, build the web URLs to enumerate.
function reconBuildWebUrls(target, findings) {
  const urls = [];
  for (const f of findings) {
    if (f.kind !== "open_port") continue;
    const d = f.data || {};
    const port = Number(d.port);
    const svc = String(d.service_name || "").toLowerCase();
    if (!(svc.includes("http") || RECON_WEB_PORTS.has(port))) continue;
    const https = port === 443 || port === 8443;
    const scheme = https ? "https" : "http";
    const defPort = https ? 443 : 80;
    const hostport = port === defPort ? target : `${target}:${port}`;
    urls.push(`${scheme}://${hostport}`);
  }
  return urls;
}

// Build <figure> cells for gowitness screenshot findings (deduped by file).
// Images are served per-engagement from /api/engagements/<eid>/gowitness/<file>.
function reconScreenshotCellsHTML(findings) {
  const eid = activeEngagementId();
  const seen = new Set();
  const cells = [];
  for (const f of findings) {
    if (f.kind !== "screenshot") continue;
    const d = f.data || {};
    if (!d.file || seen.has(d.file)) continue;
    seen.add(d.file);
    const src = `/api/engagements/${eid}/gowitness/${encodeURIComponent(d.file)}`;
    const host = String(d.url || "").replace(/^https?:\/\//, "");
    cells.push(`<figure class="border rounded p-1 bg-white">
      <a href="${src}" target="_blank" rel="noopener"><img src="${src}" alt="${escapeHtml(host)}" class="w-full h-32 object-cover object-top rounded bg-slate-100"></a>
      <figcaption class="text-xs p-1 truncate" title="${escapeHtml(String(d.url || ""))}">${escapeHtml(host || "?")} (${escapeHtml(String(d.status ?? "?"))})</figcaption>
    </figure>`);
  }
  return cells;
}

function renderScreenshots(findings, container) {
  const cells = reconScreenshotCellsHTML(findings);
  container.innerHTML = cells.length
    ? `<div class="grid grid-cols-2 sm:grid-cols-3 gap-2">${cells.join("")}</div>`
    : '<div class="text-sm text-slate-500">No screenshots captured.</div>';
}

function reconSummarize(tool, findings) {
  const count = (k) => findings.filter(f => f.kind === k).length;
  if (tool === "nmap") return `${count("open_port")} open ports`;
  if (tool === "subfinder") return `${count("subdomain")} subdomains`;
  if (tool === "gowitness") return `${count("screenshot")} screenshots`;
  if (tool === "whatweb") {
    const techs = findings.filter(f => f.kind === "web_technology").map(f => f.data && f.data.plugin).filter(Boolean);
    return techs.length ? techs.slice(0, 6).join(", ") : "no tech identified";
  }
  if (tool === "ffuf" || tool === "gobuster") return `${count("http_endpoint")} paths`;
  if (tool === "gau") return `${count("archived_url")} archived URLs`;
  return `${findings.length} findings`;
}

function reconRenderFindings(findings, container) {
  const detailOf = (f) => {
    const d = f.data || {};
    switch (f.kind) {
      case "open_port": return `${d.port}/${d.protocol} ${[d.service_name, d.product, d.version].filter(Boolean).join(" ")}`.trim();
      case "subdomain": return d.name;
      case "web_technology": return d.version ? `${d.plugin} [${d.version}]` : d.plugin;
      case "http_endpoint": return `${d.url || d.path} (${d.status ?? "?"})`;
      case "vhost": return `${d.name} (${d.status ?? "?"})`;
      case "exploit_ref": return `${d.title} (EDB-${d.edb_id})`;
      case "waf": return d.detected ? `WAF: ${d.name}` : "no WAF detected";
      case "http_probe": return `${d.url} (${d.status ?? "?"}) ${d.title ?? ""}`.trim();
      case "web_finding": return d.message;
      case "vulnerability": return `[${d.severity}] ${d.name} — ${d.matched_at ?? ""}`.trim();
      case "archived_url": return d.url;
      case "live_host": return `${d.ip}${d.hostname ? " " + d.hostname : ""}${d.vendor ? " (" + d.vendor + ")" : ""}`;
      case "screenshot": return `${d.url} (${d.status ?? "?"})`;
      default: return JSON.stringify(d);
    }
  };
  const rows = findings.map(f =>
    `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs">${escapeHtml(f.kind)}</td><td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(detailOf(f))}</td></tr>`
  ).join("");
  container.innerHTML = `<table class="w-full text-sm"><tbody>${rows}</tbody></table>`;
}

// Append a stage row to #recon-plan. Returns { start, done, note }.
// --- auto-recon ETA ------------------------------------------------------
// Rough typical per-run seconds per tool. Honest ballpark, not a promise —
// ffuf/nikto/nuclei vary a lot; the "~" + refine-after-nmap keep it useful.
const RECON_SECS = {
  internetdb: 3, subfinder: 20, gau: 12, searchsploit: 2,
  wafw00f: 5, whatweb: 5, httpx: 6, ffuf: 60, gobuster: 60,
  nikto: 180, nuclei: 120, gowitness: 12,
};
const RECON_WEB_TOOLS = ["wafw00f", "whatweb", "httpx", "ffuf", "gobuster", "nikto", "nuclei", "gowitness"];

// Numeric nmap seconds (midpoints) aligned to _bucketIndex's 4 buckets.
const _NMAP_SECS = {
  T0: [240, 2700, 7200, 18000], T1: [90, 2400, 7200, 10800],
  T2: [60, 150, 1800, 5400],    T3: [20, 75, 600, 1500],
  T4: [10, 30, 360, 600],       T5: [6, 20, 210, 330],
};
function nmapSecs(portCount, timing, egress) {
  const row = _NMAP_SECS[timing] || _NMAP_SECS.T3;
  const s = row[_bucketIndex(portCount === null ? 1000 : portCount)];
  return egress !== "direct" ? s * 4 : s;   // Tor: several× slower
}

// Pure: total seconds + planned stage count for the given run parameters.
function reconEstimate({ stages, target, ports, timing, egress, webUrls, services }) {
  const on = (s) => stages.has(s);
  let secs = 0, count = 0;
  if (on("internetdb") && reconIsPublicIp(target)) { secs += RECON_SECS.internetdb; count++; }
  if (on("subfinder") && reconIsDomain(target)) { secs += RECON_SECS.subfinder; count++; }
  if (on("gau") && reconIsDomain(target)) { secs += RECON_SECS.gau; count++; }
  secs += nmapSecs(countPorts(ports), timing, egress); count++;            // nmap always
  if (on("searchsploit")) { secs += services * RECON_SECS.searchsploit; count += services; }
  const webTools = RECON_WEB_TOOLS.filter(on);
  const perUrl = webTools.reduce((a, t) => a + RECON_SECS[t], 0);
  secs += webUrls * perUrl; count += webUrls * webTools.length;
  return { secs, count };
}

// Live ETA controller bound to #recon-eta. One per chain run.
const reconEta = {
  total: 0, planned: 0, done: 0, startMs: 0, timer: null, params: null,
  _el() { return document.getElementById("recon-eta"); },
  start(params) {
    this.params = params;
    const { secs, count } = reconEstimate(params);
    this.total = secs; this.planned = count; this.done = 0; this.startMs = Date.now();
    const el = this._el(); if (el) el.classList.remove("hidden");
    if (this.timer) clearInterval(this.timer);
    this.tick();
    this.timer = setInterval(() => this.tick(), 1000);
  },
  refine(patch) {
    if (!this.startMs) return;
    const { secs, count } = reconEstimate({ ...this.params, ...patch });
    this.total = secs; this.planned = count; this.tick();
  },
  step() { if (this.startMs) { this.done++; this.tick(); } },
  tick() {
    const el = this._el(); if (!el || !this.startMs) return;
    const elapsedMs = Date.now() - this.startMs;
    const remain = Math.max(0, this.total - Math.floor(elapsedMs / 1000));
    const shownDone = Math.min(this.done, this.planned);
    const tail = (remain <= 0 && this.done < this.planned)
      ? "…wrapping up"
      : "~" + fmtElapsed(remain * 1000) + " left";
    el.textContent = `⏱ Stage ${shownDone}/${this.planned} · ${fmtElapsed(elapsedMs)} elapsed · ${tail}`;
  },
  stop() {
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
    this.startMs = 0;
    const el = this._el(); if (el) el.classList.add("hidden");
  },
};

function addReconStageRow(label) {
  const plan = $("#recon-plan");
  const row = document.createElement("div");
  row.className = "border rounded p-2 bg-white";
  const statusEl = document.createElement("div");
  statusEl.className = "text-sm font-medium";
  statusEl.textContent = label;
  row.appendChild(statusEl);
  const summary = document.createElement("div");
  summary.className = "text-xs text-slate-600 mt-1";
  row.appendChild(summary);
  const det = document.createElement("details");
  det.className = "mt-1 hidden";
  det.innerHTML = '<summary class="text-xs cursor-pointer text-slate-500">findings</summary>';
  const body = document.createElement("div");
  det.appendChild(body);
  row.appendChild(det);
  plan.appendChild(row);
  let progress = null;
  return {
    start() { progress = getScanProgress(statusEl); progress.start(); },
    done(status, findings, tool) {
      reconEta.step();
      if (progress) progress.finish(status === "done");
      summary.textContent = status === "done" ? reconSummarize(tool, findings) : `(${status})`;
      if (findings && findings.length) { det.classList.remove("hidden"); reconRenderFindings(findings, body); }
    },
    note(text) { summary.textContent = text; },
  };
}

function addReconNote(text) {
  const note = document.createElement("div");
  note.className = "text-xs text-slate-500 italic";
  note.textContent = text;
  $("#recon-plan").appendChild(note);
}

// Render the aggregated Findings summary card from all findings collected
// across the recon chain. Hidden when there's nothing to show.
// Derive sqlmap/dalfox URL candidates + hydra ssh/ftp candidates from
// engagement-findings rows ([{kind,data,tool,target}]).
function reconCandidates(rows) {
  const WEB = new Set([80, 443, 8000, 8080, 8443, 8888]);
  const hasParam = (u) => /[?&][^=&]+=/.test(u);
  const webset = new Set();
  const shells = [];
  const seen = new Set();
  for (const r of rows || []) {
    const d = r.data || {};
    if (r.kind === "archived_url" || r.kind === "http_endpoint" || r.kind === "http_probe") {
      if (d.url && /^https?:\/\//.test(d.url)) webset.add(d.url);
    } else if (r.kind === "open_port") {
      const port = Number(d.port);
      const svc = String(d.service_name || "").toLowerCase();
      const host = r.target;
      if (host && (svc.includes("http") || WEB.has(port))) {
        const https = port === 443 || port === 8443;
        const scheme = https ? "https" : "http";
        const defPort = https ? 443 : 80;
        webset.add(`${scheme}://${port === defPort ? host : host + ":" + port}`);
      }
      if (host && (svc.includes("ssh") || svc.includes("ftp"))) {
        const service = svc.includes("ftp") ? "ftp" : "ssh";
        const key = `${service}|${host}|${port}`;
        if (!seen.has(key)) { seen.add(key); shells.push({ service, host, port }); }
      }
    }
  }
  const webUrls = [...webset].sort((a, b) => (hasParam(b) ? 1 : 0) - (hasParam(a) ? 1 : 0)).slice(0, 50);
  return { webUrls, shellTargets: shells };
}

// Fetch engagement findings and fill a tab's "from recon" <select>.
async function populateReconPicker(tool) {
  const sel = document.getElementById(`${tool}-recon-pick`);
  if (!sel) return;
  const placeholder = tool === "hydra" ? "— from recon (ssh/ftp) —" : "— from recon —";
  sel.innerHTML = `<option value="">${placeholder}</option>`;
  const eid = activeEngagementId();
  if (eid === null) return;
  let rows;
  try {
    const r = await fetch(`/api/engagements/${eid}/findings`);
    if (!r.ok) return;
    rows = await r.json();
  } catch (e) { console.warn("recon picker fetch failed", e); return; }
  const { webUrls, shellTargets } = reconCandidates(rows);
  if (tool === "hydra") {
    for (const s of shellTargets) {
      const o = document.createElement("option");
      o.value = JSON.stringify(s);
      o.textContent = `${s.service} · ${s.host}:${s.port}`;
      sel.appendChild(o);
    }
  } else {
    for (const u of webUrls) {
      const o = document.createElement("option");
      o.value = u; o.textContent = u;
      sel.appendChild(o);
    }
  }
}

// On change, a picker fills its tab's manual fields (never submits).
function wireReconPickers() {
  const fill = (formId, name, val) => {
    const el = document.querySelector(`#${formId} [name="${name}"]`);
    if (el) el.value = val;
  };
  ["sqlmap", "dalfox"].forEach(tool => {
    const sel = document.getElementById(`${tool}-recon-pick`);
    if (sel) sel.addEventListener("change", () => {
      if (sel.value) fill(`${tool}-form`, "target_url", sel.value);
    });
  });
  const h = document.getElementById("hydra-recon-pick");
  if (h) h.addEventListener("change", () => {
    if (!h.value) return;
    let s; try { s = JSON.parse(h.value); } catch (e) { return; }
    fill("hydra-form", "service", s.service);
    fill("hydra-form", "host", s.host);
    fill("hydra-form", "port", String(s.port));
  });
}
wireReconPickers();
(function wireLoginHelper() {
  const btn = document.getElementById("login-btn");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    const eid = requireEngagement();
    if (eid === null) return;
    const out = document.getElementById("login-result");
    const val = (id) => (document.getElementById(id)?.value || "").trim();
    const body = {
      login_url: val("login-url"), username: val("login-user"), password: val("login-pass"),
      username_field: val("login-userfield") || "username",
      password_field: val("login-passfield") || "password",
      csrf_field: val("login-csrf") || null,
      extra: val("login-extra") || null,
      egress: document.getElementById("login-egress").value,
    };
    out.textContent = "Logging in…";
    let r;
    try {
      r = await fetch(`/api/engagements/${eid}/login`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    } catch (e) { out.textContent = "✗ request failed"; return; }
    if (!r.ok) { out.textContent = "✗ " + await formatApiError(r); return; }
    const data = await r.json();
    if (data.ok) {
      const ck = data.cookie;
      const reconCookie = document.querySelector('#recon-form [name="cookie"]');
      if (reconCookie) reconCookie.value = ck;
      saveEngagementCookie(eid, ck);
      out.innerHTML = `<span class="text-green-700">✓ got cookie (status ${data.status ?? "?"})</span> <span class="font-mono break-all">${escapeHtml(ck)}</span>`;
    } else {
      out.innerHTML = `<span class="text-red-700">✗ ${escapeHtml(data.error || "no cookie returned")}</span>`;
    }
  });
})();
$("#active-engagement").addEventListener("change", () => {
  ["sqlmap", "dalfox", "hydra"].forEach(t => {
    const pane = document.querySelector(`[data-pane="${t}"]`);
    if (pane && !pane.classList.contains("hidden")) populateReconPicker(t);
  });
});

// Gated hand-off: warn, switch to an adversarial tab, pre-fill its form.
// NEVER auto-runs — the user reviews the prefilled form and clicks Run.
function handOffToAdversary(tool, fields, target) {
  const ok = window.confirm(
    `This launches an ACTIVE attack against ${target}.\n\n` +
    `Only proceed on systems you own or are authorised to test.`
  );
  if (!ok) return;
  showTab(tool);
  const form = document.querySelector(`#${tool}-form`);
  if (form) {
    for (const [name, val] of Object.entries(fields)) {
      const elx = form.querySelector(`[name="${name}"]`);
      if (elx) elx.value = val;
    }
    form.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

// Wire hand-off buttons inside the recon report (called after innerHTML is set).
function wireReconHandoff(container, target) {
  container.querySelectorAll("[data-handoff]").forEach(btn => {
    btn.addEventListener("click", () => {
      let fields = JSON.parse(btn.dataset.fields || "{}");
      let tgt = btn.dataset.target || target;
      // sqlmap/dalfox buttons pull the URL from the dropdown at click time.
      if (btn.dataset.urlSelect) {
        const sel = container.querySelector(`#${btn.dataset.urlSelect}`);
        const u = sel && sel.value;
        if (!u) return;
        fields = { target_url: u };
        tgt = u;
      }
      handOffToAdversary(btn.dataset.handoff, fields, tgt);
    });
  });
}

function renderReconReport(findings, target) {
  const el = $("#recon-report");
  if (!el) return;
  if (!findings.length) { el.classList.add("hidden"); el.innerHTML = ""; return; }

  const byKind = (k) => findings.filter(f => f.kind === k);
  const uniq = (arr) => [...new Set(arr.filter(Boolean))];

  const ports = uniq(byKind("open_port").map(f => {
    const d = f.data || {};
    const svc = [d.service_name, d.product, d.version].filter(Boolean).join(" ");
    return `${d.port}/${d.protocol}${svc ? " " + svc : ""}`;
  }));
  const subs = uniq(byKind("subdomain").map(f => f.data && f.data.name));
  const techs = uniq(byKind("web_technology").map(f => f.data && f.data.plugin));
  const paths = uniq(byKind("http_endpoint").map(f => (f.data && (f.data.path || f.data.url)) || ""));
  const wafs = uniq(byKind("waf").filter(f => f.data && f.data.detected).map(f => f.data.name));
  const exploits = byKind("exploit_ref");
  const vulns = byKind("vulnerability");
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const v of vulns) {
    const s = String((v.data && v.data.severity) || "").toLowerCase();
    if (s in sev) sev[s]++;
  }
  const web = byKind("web_finding");
  const missingHeaders = web.filter(f => /security header missing/i.test((f.data && f.data.message) || "")).length;
  const archived = uniq(byKind("archived_url").map(f => f.data && f.data.url));

  const row = (label, value) =>
    `<div><span class="font-medium">${label}:</span> ${value}</div>`;
  const lines = [];
  lines.push(row(`Open ports (${ports.length})`,
    `<span class="font-mono text-xs">${ports.map(escapeHtml).join(", ") || "—"}</span>`));
  if (subs.length) lines.push(row("Subdomains", String(subs.length)));
  lines.push(row(`Web tech (${techs.length})`, techs.map(escapeHtml).join(", ") || "—"));
  lines.push(row("Paths found", String(paths.length)));
  lines.push(row("WAF", wafs.length ? escapeHtml(wafs.join(", ")) : "none detected"));
  lines.push(row("Exploit refs", String(exploits.length)));
  const sevParts = ["critical", "high", "medium", "low", "info"]
    .filter(k => sev[k]).map(k => `${k[0].toUpperCase()}:${sev[k]}`);
  lines.push(row(`Vulnerabilities (${vulns.length})`, sevParts.join("  ") || "none"));
  lines.push(row("Web issues (nikto)",
    `${web.length}${missingHeaders ? ` · ${missingHeaders} missing security headers` : ""}`));
  if (archived.length) lines.push(row("Archived URLs (gau)", String(archived.length)));
  const shots = byKind("screenshot");
  if (shots.length) lines.push(row("Screenshots (gowitness)", String(shots.length)));

  let exploitList = "";
  if (exploits.length) {
    const items = exploits.slice(0, 8).map(f =>
      `<li class="font-mono text-xs break-all">${escapeHtml(String(f.data.title))} (EDB-${escapeHtml(String(f.data.edb_id))})</li>`
    ).join("");
    exploitList = `<details class="mt-1"><summary class="text-xs cursor-pointer text-slate-500">exploit refs</summary><ul class="list-disc list-inside mt-1">${items}</ul></details>`;
  }

  // Discovered paths from ffuf + gobuster (http_endpoint), deduped, with status.
  let pathsList = "";
  const endpoints = byKind("http_endpoint");
  if (endpoints.length) {
    const seen = new Set();
    const items = [];
    for (const f of endpoints) {
      const d = f.data || {};
      const where = d.url || d.path || "?";
      const label = `${where} (${d.status ?? "?"})`;
      if (seen.has(label)) continue;
      seen.add(label);
      items.push(`<li class="font-mono text-xs break-all">${escapeHtml(label)}</li>`);
    }
    pathsList = `<details class="mt-1" open><summary class="text-xs cursor-pointer text-slate-500">paths (${items.length})</summary><ul class="list-disc list-inside mt-1">${items.join("")}</ul></details>`;
  }

  // Archived URLs from gau (collapsed — can be many).
  let archivedList = "";
  if (archived.length) {
    const items = archived.slice(0, 200).map(u =>
      `<li class="font-mono text-xs break-all">${escapeHtml(u)}</li>`).join("");
    const more = archived.length > 200 ? ` (showing 200)` : "";
    archivedList = `<details class="mt-1"><summary class="text-xs cursor-pointer text-slate-500">archived URLs (${archived.length})${more}</summary><ul class="list-disc list-inside mt-1">${items}</ul></details>`;
  }

  // Screenshot contact-sheet (gowitness) — the visual-triage capstone.
  let shotsGrid = "";
  if (shots.length) {
    const cells = reconScreenshotCellsHTML(shots);
    shotsGrid = `<details class="mt-2" open><summary class="text-xs cursor-pointer text-slate-500">screenshots (${cells.length})</summary><div class="grid grid-cols-2 sm:grid-cols-3 gap-2 mt-1">${cells.join("")}</div></details>`;
  }

  // --- recon → adversarial hand-off (gated; never auto-runs) ---
  // Candidate URLs for sqlmap/dalfox, gathered from everything recon found.
  // URLs with a query parameter (?x=…) are the injectable ones, so list them
  // first — gau's archived URLs are the richest source on real targets.
  const cand = [];
  for (const f of byKind("archived_url")) { const u = f.data && f.data.url; if (u) cand.push(u); }
  for (const f of byKind("http_endpoint")) { const u = f.data && f.data.url; if (u && /^https?:\/\//.test(u)) cand.push(u); }
  for (const f of byKind("http_probe")) { const u = f.data && f.data.url; if (u && /^https?:\/\//.test(u)) cand.push(u); }
  if (typeof target === "string" && target) cand.push(...reconBuildWebUrls(target, findings));
  const hasParam = (u) => /[?&][^=&]+=/.test(u);
  const webUrls = [...new Set(cand)]
    .sort((a, b) => (hasParam(b) ? 1 : 0) - (hasParam(a) ? 1 : 0))
    .slice(0, 50);

  const shellPorts = byKind("open_port").filter(f => {
    const s = String((f.data && f.data.service_name) || "").toLowerCase();
    return s.includes("ssh") || s.includes("ftp");
  });
  const hbtn = (tool, label, fields, tgt, extra = "") =>
    `<button data-handoff="${tool}" data-target="${escapeHtml(String(tgt))}" data-fields='${escapeHtml(JSON.stringify(fields))}' ${extra} class="adv-tab text-xs border border-red-300 rounded px-2 py-1 mr-1 mb-1">${label}</button>`;

  let urlPicker = "";
  if (webUrls.length) {
    const opts = webUrls.map(u => `<option value="${escapeHtml(u)}">${escapeHtml(u)}</option>`).join("");
    urlPicker =
      `<div class="flex flex-wrap items-center gap-1 mb-1">
         <select id="recon-handoff-url" class="border rounded px-1 py-1 text-xs font-mono max-w-full">${opts}</select>
         ${hbtn("sqlmap", "SQLi (sqlmap)", {}, "", 'data-url-select="recon-handoff-url"')}
         ${hbtn("dalfox", "XSS (dalfox)", {}, "", 'data-url-select="recon-handoff-url"')}
       </div>`;
  }
  const shellBtns = shellPorts.map(f => {
    const d = f.data || {};
    const svc = String(d.service_name || "").toLowerCase().includes("ftp") ? "ftp" : "ssh";
    const host = (typeof target === "string" && target) ? target : (f.host_address || "");
    return hbtn("hydra", `Brute ${svc} (hydra)`, { service: svc, host, port: String(d.port || "") }, `${host}:${d.port}`);
  }).join("");

  const handoffHtml = (urlPicker || shellBtns)
    ? `<div class="mt-3 pt-2 border-t">
         <div class="text-xs font-medium text-red-700 mb-1">⚠ Next steps — active attacks (authorised targets only)</div>
         ${urlPicker}<div>${shellBtns}</div>
         <div class="text-[10px] text-slate-400 mt-1">Pick a URL (one with <code>?param=</code> is testable). Lab apps may need you to add the vulnerable path/param.</div>
       </div>`
    : "";

  el.className = "bg-white border-2 border-slate-300 rounded p-3 space-y-1 text-sm";
  const eidNow = activeEngagementId();
  const dl = eidNow != null
    ? `<a href="/api/engagements/${eidNow}/report.pdf" target="_blank" rel="noopener" class="float-right text-xs bg-blue-600 text-white px-2 py-1 rounded">⬇ PDF report</a>`
    : "";
  el.innerHTML = `${dl}<h3 class="font-semibold text-base mb-1">Findings summary</h3>${lines.join("")}${exploitList}${pathsList}${archivedList}${shotsGrid}${handoffHtml}`;
  wireReconHandoff(el, target);
}

async function runReconChain({ target, ports, timing, egress, eid, stages, cookie }) {
  reconAbort = false;
  currentReconScanId = null;
  $("#recon-stop").classList.remove("hidden");
  $("#recon-stop").disabled = false;
  reconEta.start({ stages, target, ports, timing, egress, webUrls: 1, services: 0 });
  const abortGuard = () => {
    if (!reconAbort) return false;
    addReconNote("⏹ Aborted — remaining stages skipped.");
    $("#recon-stop").classList.add("hidden");
    return true;
  };
  $("#recon-plan").innerHTML = "";
  $("#recon-summary").textContent = "";
  $("#recon-report").classList.add("hidden");
  $("#recon-report").innerHTML = "";
  const on = (s) => stages.has(s);
  saveEngagementCookie(eid, cookie || "");
  const ck = cookie ? { cookie } : {};
  const all = [];
  const collect = (f) => { if (f && f.length) all.push(...f); };
  let totalPorts = 0, totalTechs = 0, totalPaths = 0, totalVulns = 0, totalExploits = 0;

  // 0. InternetDB - no-touch Shodan intel. Public IP only; runs first.
  if (on("internetdb")) {
    if (reconIsPublicIp(target)) {
      const row = addReconStageRow(`InternetDB · ${target}`);
      row.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "internetdb", egress, args: { ip: target } });
      row.done(res.status, res.findings, "internetdb"); collect(res.findings);
    } else {
      addReconNote("InternetDB skipped — needs a public IP (domain/lab targets aren't indexed).");
    }
  }

  // 1. subfinder — domains only, always direct.
  if (on("subfinder") && reconIsDomain(target)) {
    const row = addReconStageRow(`subfinder · ${target}`);
    row.start();
    const res = await runScanAsync({ engagement_id: eid, tool: "subfinder", egress: "direct", args: { domain: target } });
    row.done(res.status, res.findings, "subfinder"); collect(res.findings);
  }

  // 1b. gau — domains only, passive archive URLs, always direct.
  if (on("gau") && reconIsDomain(target)) {
    const row = addReconStageRow(`gau · ${target}`);
    row.start();
    const res = await runScanAsync({ engagement_id: eid, tool: "gau", egress: "direct", args: { domain: target } });
    row.done(res.status, res.findings, "gau"); collect(res.findings);
  }

  if (abortGuard()) return;
  // 2. nmap (always).
  const nmapRow = addReconStageRow(`nmap · ${ports || "top 1000"}`);
  nmapRow.start();
  const nmap = await runScanAsync({ engagement_id: eid, tool: "nmap", egress, args: { target, ports: ports || null, timing } });
  nmapRow.done(nmap.status, nmap.findings, "nmap"); collect(nmap.findings);
  totalPorts = nmap.findings.filter(f => f.kind === "open_port").length;
  reconEta.refine({
    webUrls: Math.min(reconBuildWebUrls(target, nmap.findings).length, RECON_MAX_WEB_URLS),
    services: Math.min(totalPorts, 8),
  });

  if (abortGuard()) return;
  // 3. searchsploit — per unique service+version from nmap (offline, direct).
  if (on("searchsploit")) {
    const queries = [];
    const seen = new Set();
    for (const f of nmap.findings) {
      if (f.kind !== "open_port") continue;
      const d = f.data || {};
      const q = [d.product, d.version].filter(Boolean).join(" ").trim() || (d.service_name || "").trim();
      if (q && !seen.has(q)) { seen.add(q); queries.push(q); }
    }
    const capped = queries.slice(0, 8);
    if (queries.length > capped.length) addReconNote(`Found ${queries.length} service versions; searchsploiting the first ${capped.length}.`);
    for (const q of capped) {
      const row = addReconStageRow(`searchsploit · ${q}`);
      row.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "searchsploit", egress: "direct", args: { query: q } });
      row.done(res.status, res.findings, "searchsploit"); collect(res.findings);
      totalExploits += res.findings.filter(f => f.kind === "exploit_ref").length;
    }
  }

  if (abortGuard()) return;
  // 4. web ports → per-URL stages in fixed order.
  let urls = reconBuildWebUrls(target, nmap.findings);
  if (urls.length > RECON_MAX_WEB_URLS) {
    addReconNote(`Found ${urls.length} web ports; running the first ${RECON_MAX_WEB_URLS}.`);
    urls = urls.slice(0, RECON_MAX_WEB_URLS);
  }
  if (urls.length === 0) {
    $("#recon-summary").textContent = `Recon complete · ${totalPorts} open ports · ${totalExploits} exploit refs · no web services found`;
    renderReconReport(all, target);
    $("#recon-stop").classList.add("hidden");
    return;
  }

  for (const url of urls) {
    if (abortGuard()) return;
    if (on("wafw00f")) {
      const r = addReconStageRow(`wafw00f · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "wafw00f", egress, args: { target_url: url } });
      r.done(res.status, res.findings, "wafw00f"); collect(res.findings);
    }
    if (on("whatweb")) {
      const r = addReconStageRow(`whatweb · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "whatweb", egress, args: { target_url: url, aggression: 1, ...ck } });
      r.done(res.status, res.findings, "whatweb"); collect(res.findings);
      totalTechs += res.findings.filter(f => f.kind === "web_technology").length;
    }
    if (on("httpx")) {
      const r = addReconStageRow(`httpx · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "httpx", egress, args: { target: url, ...ck } });
      r.done(res.status, res.findings, "httpx"); collect(res.findings);
    }
    if (on("ffuf")) {
      const r = addReconStageRow(`ffuf · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "ffuf", egress, args: { target_url: `${url}/FUZZ`, wordlist: RECON_DEFAULT_WORDLIST, extensions: "php", ...ck } });
      r.done(res.status, res.findings, "ffuf"); collect(res.findings);
      totalPaths += res.findings.filter(f => f.kind === "http_endpoint").length;
    }
    if (on("gobuster")) {
      const r = addReconStageRow(`gobuster · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "gobuster", egress, args: { mode: "dir", target: `${url}/`, wordlist: RECON_DEFAULT_WORDLIST, extensions: "php", ...ck } });
      r.done(res.status, res.findings, "gobuster"); collect(res.findings);
      totalPaths += res.findings.filter(f => f.kind === "http_endpoint").length;
    }
    if (on("nikto")) {
      const r = addReconStageRow(`nikto · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "nikto", egress, args: { target_url: url } });
      r.done(res.status, res.findings, "nikto"); collect(res.findings);
    }
    if (on("nuclei")) {
      const r = addReconStageRow(`nuclei · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "nuclei", egress, args: { target: url, severity: "medium,high,critical", ...ck } });
      r.done(res.status, res.findings, "nuclei"); collect(res.findings);
      totalVulns += res.findings.filter(f => f.kind === "vulnerability").length;
    }
    if (on("gowitness")) {
      const r = addReconStageRow(`gowitness · ${url}`); r.start();
      const res = await runScanAsync({ engagement_id: eid, tool: "gowitness", egress, args: { target_url: url } });
      r.done(res.status, res.findings, "gowitness"); collect(res.findings);
    }
  }

  $("#recon-summary").textContent =
    `Recon complete · ${totalPorts} ports · ${totalExploits} exploit refs · ${totalTechs} web techs · ${totalPaths} paths · ${totalVulns} vulns`;
  renderReconReport(all, target);
  $("#recon-stop").classList.add("hidden");
}

(function wireRecon() {
  const form = $("#recon-form");
  if (!form) return;

  // Port-scope segmented control (own instance, no ETA).
  const portsInput = $('#recon-form input[name="ports"]');
  const scopeBtns = $$("#recon-scope .scope-btn");
  function applyScope(scope) {
    scopeBtns.forEach(b => b.classList.toggle("bg-slate-200", b.dataset.scope === scope));
    if (scope === "top") {
      portsInput.value = ""; portsInput.disabled = true; portsInput.classList.add("opacity-60", "bg-slate-100");
    } else if (scope === "all") {
      portsInput.value = "1-65535"; portsInput.disabled = true; portsInput.classList.add("opacity-60", "bg-slate-100");
    } else {
      portsInput.disabled = false; portsInput.classList.remove("opacity-60", "bg-slate-100"); portsInput.focus();
    }
  }
  scopeBtns.forEach(b => b.addEventListener("click", () => applyScope(b.dataset.scope)));
  if (scopeBtns.length) applyScope("top");

  // Stop recon: flag the chain to halt + cancel the in-flight scan.
  $("#recon-stop").addEventListener("click", () => {
    reconAbort = true;
    $("#recon-stop").disabled = true;
    if (currentReconScanId) {
      fetch(`/api/scans/${currentReconScanId}/cancel`, { method: "POST" }).catch(() => {});
    }
  });

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const eid = requireEngagement();
    if (eid === null) return;
    const target = form.target.value.trim();
    const ports = form.ports.value.trim();
    const timing = form.timing.value;
    const egress = form.egress.value;
    const cookie = form.cookie.value.trim();

    const warn = $("#recon-warning");
    if (egress !== "direct" && reconIsInternal(target)) {
      warn.textContent = "Tor can't reach internal targets — switch Origin to Direct.";
      warn.classList.remove("hidden");
    } else {
      warn.classList.add("hidden");
    }

    const btn = form.querySelector("button:not([type=button])");
    if (btn) btn.disabled = true;
    try {
      const stages = new Set(
        $$("#recon-stages input[type=checkbox]:checked").map(cb => cb.dataset.stage)
      );
      await runReconChain({ target, ports, timing, egress, eid, stages, cookie });
    } finally {
      if (btn) btn.disabled = false;
      $("#recon-stop").classList.add("hidden");
      reconEta.stop();
    }
  });
})();
