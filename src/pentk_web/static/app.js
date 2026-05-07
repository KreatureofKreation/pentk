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
function showTab(name) {
  // Tear down the listener xterm + WS when leaving the listener pane.
  if (name !== "listener") disposeActiveListener();
  $$("[data-pane]").forEach(p => p.classList.toggle("hidden", p.dataset.pane !== name));
  $$(".tab-btn").forEach(b => {
    b.classList.toggle("bg-slate-200", b.dataset.tab === name);
  });
  _maybeAutoExpandTeachingPanel(name);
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
    ? `<li class="p-4 text-sm">
         <div class="font-medium mb-1">No engagements yet.</div>
         <div class="text-slate-500">Type a name above (e.g. <code>lab-1</code> or <code>HTB-Lame</code>) and tap <em>+ New</em>. Every scan, host, and finding gets filed under whichever engagement is active in the header.</div>
       </li>`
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

// --- scan run ------------------------------------------------------------
$("#scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const eid = requireEngagement();
  if (eid === null) return;

  // Beginner-mode confirmation on loud timings
  if (getBeginnerMode() && ["T4", "T5"].includes(f.timing.value)) {
    const ok = confirm(
      "T4/T5 timing is loud — most IDS will log it and many sites will rate-limit or block you.\n\n" +
      "Use only on lab boxes you own.\n\nContinue?"
    );
    if (!ok) return;
  }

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
  $("#scan-status").classList.remove("hidden");
  $("#scan-status").textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
  const out = $("#scan-output");
  $("#scan-output-details").classList.remove("hidden");
  out.textContent = "";
  out._findingsContainer = $("#scan-findings");
  out._findingsRenderer = renderNmapFindings;
  out._findingsContainer.dataset.scanId = String(scan.id);
  out._findingsContainer.dataset.target = body.args.target;
  out._findingsDetailsId = "scan-output-details";
  attachWS(scan.id, out, "scan-status");
});

function attachWS(scanId, outEl = null, statusElId = "scan-status") {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scanId}`);
  const out = outEl ?? $("#scan-output");
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      $(`#${statusElId}`).textContent += " — done";
      // Pull parsed findings if the caller passed a renderer hint.
      if (out._findingsContainer && out._findingsRenderer) {
        fetch(`/api/scans/${scanId}/findings`)
          .then(r => r.json())
          .then(findings => {
            out._findingsContainer.classList.remove("hidden");
            out._findingsRenderer(findings, out._findingsContainer);
            // If no findings, auto-expand the raw-output <details> so the
            // user can see what the tool actually printed (likely an error).
            if (!findings.length && out._findingsDetailsId) {
              const det = document.getElementById(out._findingsDetailsId);
              if (det) det.setAttribute("open", "");
            }
          });
      }
      return;
    }
    out.textContent += msg.chunk + "\n";
    out.scrollTop = out.scrollHeight;
  };
  ws.onerror = () => out.textContent += "\n[ws error]\n";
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
    $(`#${statusId}`).classList.remove("hidden");
    $(`#${statusId}`).textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
    const out = $(`#${outputId}`);
    if (opts.findingsContainerId && opts.findingsRenderer) {
      out._findingsContainer = $(`#${opts.findingsContainerId}`);
      out._findingsRenderer = opts.findingsRenderer;
      out._findingsContainer.dataset.scanId = String(scan.id);
      if (opts.outputDetailsId) out._findingsDetailsId = opts.outputDetailsId;
    }
    if (opts.outputDetailsId) {
      $(`#${opts.outputDetailsId}`).classList.remove("hidden");
    } else {
      out.classList.remove("hidden");
    }
    out.textContent = "";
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

// Severity → row/text class helpers, used by the vuln-highlighting renderers.
// `vuln_rules.js` (loaded before app.js) attaches the classifier functions.
function severityRowClass(sev) {
  switch (sev) {
    case "critical": return "border-t bg-red-50";
    case "warning":  return "border-t bg-amber-50";
    case "info":     return "border-t bg-blue-50";
    case "ok":       return "border-t bg-green-50";
    default:         return "border-t";
  }
}
function severityTextClass(sev) {
  switch (sev) {
    case "critical": return "text-red-700";
    case "warning":  return "text-amber-700";
    case "info":     return "text-blue-700";
    case "ok":       return "text-green-700";
    default:         return "text-slate-500";
  }
}

// Render nmap open_port findings as a table inside `containerEl`.
function renderNmapFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No open ports found. Either the host has nothing exposed, a firewall is dropping packets, or the scan didn\'t reach the target. Try -Pn-equivalent timing (already on) or check ping first.</div>';
    return;
  }
  // Resolve target host: use the table's data-target attribute set by the form on submit.
  const targetHost = containerEl.dataset.target || "__PENTK_TARGET__";
  const rows = findings.map(f => {
    const d = f.data;
    const svc = [d.service_name, d.product, d.version].filter(Boolean).join(" ");
    const cls = window.classifyNmapFinding ? window.classifyNmapFinding(f) : null;
    const rowClass = cls ? severityRowClass(cls.severity) : "border-t";
    const steps = window.suggestNextSteps ? window.suggestNextSteps(f, targetHost) : [];
    const stepsHtml = steps.length ? steps.map(s => {
      // Substitute placeholder first (in raw JSON), then HTML-escape the whole attribute.
      const prefillJson = JSON.stringify(s.prefill).replace(/__PENTK_TARGET__/g, targetHost);
      const prefillEscaped = prefillJson.replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
      return `<button class="next-step-btn inline-block mt-1 mr-1 text-xs bg-slate-700 text-white px-2 py-1 rounded" data-tab="${escapeHtml(s.tab)}" data-prefill="${prefillEscaped}">→ ${escapeHtml(s.label)}</button>`;
    }).join("") : "";
    const reasonCell = cls
      ? `<td class="px-2 py-1 text-xs ${severityTextClass(cls.severity)}"><div><span class="font-semibold uppercase mr-1">${escapeHtml(cls.severity)}</span>${escapeHtml(cls.reason)}</div>${stepsHtml}</td>`
      : `<td class="px-2 py-1 text-xs text-slate-400">—${stepsHtml ? `<div>${stepsHtml}</div>` : ""}</td>`;
    return `<tr class="${rowClass}">
      <td class="px-2 py-1 font-mono">${escapeHtml(d.port)}/${escapeHtml(d.protocol)}</td>
      <td class="px-2 py-1">${escapeHtml(d.state)}</td>
      <td class="px-2 py-1 font-mono text-xs">${escapeHtml(svc || "—")}</td>
      ${reasonCell}
    </tr>`;
  }).join("");
  containerEl.innerHTML = `
    <table class="w-full text-sm bg-white border rounded">
      <thead class="bg-slate-100 text-left text-xs uppercase tracking-wide">
        <tr><th class="px-2 py-1">Port</th><th class="px-2 py-1">State</th><th class="px-2 py-1">Service</th><th class="px-2 py-1">Notes</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;

  // Wire next-step button clicks (event delegation on the container)
  containerEl.querySelectorAll(".next-step-btn").forEach(btn => {
    btn.addEventListener("click", (ev) => {
      const targetTab = btn.dataset.tab;
      const prefill = JSON.parse(btn.dataset.prefill);
      handleNextStepClick(targetTab, prefill);
    });
  });
}

function handleNextStepClick(targetTab, prefill) {
  // Switch to the target tab, then populate the form fields by name.
  showTab(targetTab);
  // The form has the same id pattern as the tab: e.g. tab="ffuf" → form id="ffuf-form".
  // dashboard, engagements, glossary don't have forms — guard.
  const form = document.querySelector(`#${targetTab}-form`);
  if (!form) return;
  for (const [field, value] of Object.entries(prefill)) {
    const input = form.querySelector(`[name="${field}"]`);
    if (input) input.value = value;
  }
}

// Render ffuf http_endpoint findings as a hit list inside `containerEl`.
function renderFfufFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No paths matched. Either the wordlist is too small, the target rate-limits, or the URL is wrong (check the FUZZ placeholder is in there).</div>';
    return;
  }
  const rows = findings.map(f => {
    const d = f.data;
    const cls = window.classifyFfufFinding ? window.classifyFfufFinding(f) : null;
    const rowClass = cls ? severityRowClass(cls.severity) : "border-t";
    const reasonCell = cls
      ? `<td class="px-2 py-1 text-xs ${severityTextClass(cls.severity)}"><span class="font-semibold uppercase mr-1">${escapeHtml(cls.severity)}</span>${escapeHtml(cls.reason)}</td>`
      : `<td class="px-2 py-1 text-xs text-slate-400">—</td>`;
    return `<tr class="${rowClass}">
      <td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(d.url ?? d.path ?? "?")}</td>
      <td class="px-2 py-1">${escapeHtml(d.status ?? "—")}</td>
      <td class="px-2 py-1 text-xs">${escapeHtml(d.length ?? "—")}</td>
      ${reasonCell}
    </tr>`;
  }).join("");
  containerEl.innerHTML = `
    <table class="w-full text-sm bg-white border rounded">
      <thead class="bg-slate-100 text-left text-xs uppercase tracking-wide">
        <tr><th class="px-2 py-1">URL/Path</th><th class="px-2 py-1">Status</th><th class="px-2 py-1">Length</th><th class="px-2 py-1">Notes</th></tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}

// Render msfvenom payload_binary finding as an info card with a download link.
function renderMsfvenomFindings(findings, containerEl) {
  if (!findings.length) {
    containerEl.innerHTML = '<div class="text-sm text-slate-500">No payload generated. Check the raw msfvenom stdout below — common errors: format/payload mismatch (e.g. linux/x64/... with format=exe) or invalid LHOST.</div>';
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
    ? `<li class="p-4 text-sm">
         <div class="font-medium mb-1">No loot recorded yet.</div>
         <div class="text-slate-500">Add credentials, hashes, tokens, files, or notes you've gathered during this engagement. Pick a kind, give it a label, paste the data as JSON, then tap Save.</div>
       </li>`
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
    ? `<div class="p-4 text-sm col-span-full">
         <div class="font-medium mb-1">No screenshots yet.</div>
         <div class="text-slate-500">Upload images of login pages, error messages, leaked dashboards — anything visual worth keeping with this engagement. PNG, JPEG, or WebP, up to 10 MB each.</div>
       </div>`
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

// --- beginner mode ----------------------------------------------------------

function getBeginnerMode() {
  const stored = localStorage.getItem("pentk.beginnerMode");
  if (stored === null) return true;  // default ON for new users
  return stored === "true";
}

function setBeginnerMode(enabled) {
  localStorage.setItem("pentk.beginnerMode", String(enabled));
  document.documentElement.dataset.beginnerMode = String(enabled);
}

function _initBeginnerMode() {
  const checkbox = $("#beginner-mode");
  if (!checkbox) return;
  const enabled = getBeginnerMode();
  checkbox.checked = enabled;
  document.documentElement.dataset.beginnerMode = String(enabled);
  checkbox.addEventListener("change", (ev) => {
    setBeginnerMode(ev.target.checked);
    // If they just turned beginner mode ON, expand the active tab's panel.
    if (ev.target.checked) {
      const activeBtn = $(".tab-btn.bg-slate-200");
      if (activeBtn) _maybeAutoExpandTeachingPanel(activeBtn.dataset.tab);
    }
  });
}
_initBeginnerMode();

// Auto-expand the first <details> in a pane when beginner mode is on,
// unless the user has manually collapsed it this session.
function _maybeAutoExpandTeachingPanel(tabName) {
  if (!getBeginnerMode()) return;
  const pane = document.querySelector(`[data-pane="${tabName}"]`);
  if (!pane) return;
  const details = pane.querySelector("details");
  if (!details) return;
  const sessionKey = `pentk.detailsCollapsed.${tabName}`;
  if (sessionStorage.getItem(sessionKey) === "true") return;  // user collapsed it
  details.setAttribute("open", "");
  // Track manual collapses so we don't re-open on next tab visit.
  if (!details.dataset.collapseTracked) {
    details.addEventListener("toggle", () => {
      if (!details.open) sessionStorage.setItem(sessionKey, "true");
      else sessionStorage.removeItem(sessionKey);
    });
    details.dataset.collapseTracked = "true";
  }
}
