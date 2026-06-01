# Auto-recon Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an "Auto-recon" tab that takes one target and drives the recon chain — subfinder (domains only) → nmap → whatweb + ffuf + gobuster against each web port nmap finds — using the existing scan API.

**Architecture:** Frontend-only, additive. A new `runScanAsync()` promise wrapper around the existing `POST /api/scans` + WebSocket lets a plain async `runReconChain()` await each stage, read its findings, and decide the next. Reuses `getScanProgress`, `requireEngagement`, `escapeHtml`. Existing per-tool tabs and handlers are untouched. No backend/API/DB/validator change.

**Tech Stack:** Vanilla JS, Tailwind CDN classes. No new dependencies.

**Reference spec:** [`docs/superpowers/specs/2026-06-02-auto-recon-design.md`](../specs/2026-06-02-auto-recon-design.md).

**Branch:** `feat/auto-recon` (base = `main`).

**Note on tests:** No JS test framework (pytest is backend-only, unaffected). Gate per code task = `node --check src/pentk_web/static/app.js` + final browser verification. Finding `data` keys this plan relies on (confirmed from each wrapper's `parse_output`): nmap `open_port {port,protocol,state,service_name,product,version}`; subfinder `subdomain {name}`; whatweb `web_technology {plugin,version,string}`; ffuf `http_endpoint {url,status,length}`; gobuster dir `http_endpoint {path,status,size}`.

---

## Task 1: Auto-recon tab markup

**Files:**
- Modify: `src/pentk_web/static/index.html` (nav block ~line 43; insert section before `<!-- Run nmap -->` ~line 128)

- [ ] **Step 1: Add the nav button after "Engagements"**

Find (line 43-44):

```html
    <button data-tab="engagements" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Engagements</button>
    <button data-tab="scan" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run nmap</button>
```

Replace with:

```html
    <button data-tab="engagements" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Engagements</button>
    <button data-tab="recon" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Auto-recon</button>
    <button data-tab="scan" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Run nmap</button>
```

- [ ] **Step 2: Insert the Auto-recon section before the nmap section**

Find (line 128):

```html
    <!-- Run nmap -->
    <section data-pane="scan" class="hidden space-y-3">
```

Insert the following BEFORE it:

```html
    <!-- Auto-recon -->
    <section data-pane="recon" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">Auto-recon</h2>
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What is Auto-recon?</summary>
        <p class="mt-2">Runs the standard recon chain for you: subfinder (domains only) → nmap → then whatweb, ffuf, and gobuster against each web port nmap finds. Each step is a normal scan saved under your active engagement. Closing this tab pauses the chain.</p>
      </details>
      <form id="recon-form" class="space-y-2">
        <label class="block text-sm">
          <span class="font-medium">Target (IP, hostname, or domain)</span>
          <input name="target" required placeholder="dvwa  or  scanme.nmap.org" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">One host or domain. Use a lab target (e.g. dvwa) or an authorized public host.</span>
        </label>
        <div class="block text-sm">
          <span class="font-medium">Port scope</span>
          <div id="recon-scope" class="flex gap-2 mt-1" role="group" aria-label="Port scope">
            <button type="button" data-scope="top" class="scope-btn px-3 py-1 rounded border text-sm">Top 1000</button>
            <button type="button" data-scope="all" class="scope-btn px-3 py-1 rounded border text-sm">All ports</button>
            <button type="button" data-scope="custom" class="scope-btn px-3 py-1 rounded border text-sm">Custom</button>
          </div>
        </div>
        <label class="block text-sm">
          <span class="font-medium">Ports (optional)</span>
          <input name="ports" placeholder="leave blank for top 1000" class="block border rounded px-2 py-1 w-full font-mono">
        </label>
        <label class="block text-sm">
          <span class="font-medium">Timing</span>
          <select name="timing" class="block border rounded px-2 py-1 w-full">
            <option value="T2">T2 — Polite (quiet, slower)</option>
            <option value="T3" selected>T3 — Normal</option>
            <option value="T4">T4 — Aggressive (loud, faster)</option>
          </select>
        </label>
        <label class="block text-sm">
          <span class="font-medium">Origin (where scans appear to come from)</span>
          <select name="egress" class="block border rounded px-2 py-1 w-full">
            <option value="privado" selected>Tor / SOCKS5 (your IP hidden)</option>
            <option value="direct">Direct (your real IP visible — own lab only)</option>
          </select>
        </label>
        <div id="recon-warning" class="hidden text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded p-2"></div>
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run recon</button>
      </form>
      <div id="recon-summary" class="text-sm font-medium"></div>
      <div id="recon-plan" class="space-y-2"></div>
    </section>

```

- [ ] **Step 3: Verify the elements exist**

Run: `grep -c 'data-tab="recon"\|data-pane="recon"\|id="recon-form"\|id="recon-plan"\|id="recon-scope"\|id="recon-summary"\|id="recon-warning"' src/pentk_web/static/index.html`
Expected: `7`.

- [ ] **Step 4: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): Auto-recon tab markup (form + plan container)"
```

---

## Task 2: Auto-recon JavaScript (helpers + orchestrator)

**Files:**
- Modify: `src/pentk_web/static/app.js` (append at end of file)

- [ ] **Step 1: Append the full Auto-recon block at the end of `app.js`**

Find the last lines of `src/pentk_web/static/app.js`:

```javascript
$("#learn-close").addEventListener("click", () => {
  learnDrawer.classList.add("hidden");
});
```

Insert the following block IMMEDIATELY AFTER them (at end of file):

```javascript

// --- auto-recon ----------------------------------------------------------
const RECON_WEB_PORTS = new Set([80, 443, 8000, 8080, 8443, 8888]);
const RECON_DEFAULT_WORDLIST = "/data/wordlists/common.txt";
const RECON_MAX_WEB_URLS = 5;

// POST a scan, watch its WebSocket, resolve once with terminal status +
// parsed findings. Never rejects — a failure resolves with status "error"
// so the chain keeps going.
function runScanAsync(body) {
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

function reconSummarize(tool, findings) {
  const count = (k) => findings.filter(f => f.kind === k).length;
  if (tool === "nmap") return `${count("open_port")} open ports`;
  if (tool === "subfinder") return `${count("subdomain")} subdomains`;
  if (tool === "whatweb") {
    const techs = findings.filter(f => f.kind === "web_technology").map(f => f.data && f.data.plugin).filter(Boolean);
    return techs.length ? techs.slice(0, 6).join(", ") : "no tech identified";
  }
  if (tool === "ffuf" || tool === "gobuster") return `${count("http_endpoint")} paths`;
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
      default: return JSON.stringify(d);
    }
  };
  const rows = findings.map(f =>
    `<tr class="border-t"><td class="px-2 py-1 font-mono text-xs">${escapeHtml(f.kind)}</td><td class="px-2 py-1 font-mono text-xs break-all">${escapeHtml(detailOf(f))}</td></tr>`
  ).join("");
  container.innerHTML = `<table class="w-full text-sm"><tbody>${rows}</tbody></table>`;
}

// Append a stage row to #recon-plan. Returns { start, done, note }.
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

async function runReconChain({ target, ports, timing, egress, eid }) {
  $("#recon-plan").innerHTML = "";
  $("#recon-summary").textContent = "";
  let totalPorts = 0, totalTechs = 0, totalPaths = 0;

  // 1. subfinder — domains only, always direct.
  if (reconIsDomain(target)) {
    const row = addReconStageRow(`subfinder · ${target}`);
    row.start();
    const res = await runScanAsync({ engagement_id: eid, tool: "subfinder", egress: "direct", args: { domain: target } });
    row.done(res.status, res.findings, "subfinder");
  } else {
    addReconStageRow(`subfinder · ${target}`).note("skipped — not a domain");
  }

  // 2. nmap.
  const nmapRow = addReconStageRow(`nmap · ${ports || "top 1000"}`);
  nmapRow.start();
  const nmap = await runScanAsync({ engagement_id: eid, tool: "nmap", egress, args: { target, ports: ports || null, timing } });
  nmapRow.done(nmap.status, nmap.findings, "nmap");
  totalPorts = nmap.findings.filter(f => f.kind === "open_port").length;

  // 3. web ports → whatweb + ffuf + gobuster.
  let urls = reconBuildWebUrls(target, nmap.findings);
  if (urls.length > RECON_MAX_WEB_URLS) {
    addReconNote(`Found ${urls.length} web ports; running the first ${RECON_MAX_WEB_URLS}.`);
    urls = urls.slice(0, RECON_MAX_WEB_URLS);
  }
  if (urls.length === 0) {
    $("#recon-summary").textContent = `Recon complete · ${totalPorts} open ports · no web services found`;
    return;
  }

  for (const url of urls) {
    const wRow = addReconStageRow(`whatweb · ${url}`);
    wRow.start();
    const w = await runScanAsync({ engagement_id: eid, tool: "whatweb", egress, args: { target_url: url, aggression: 1 } });
    wRow.done(w.status, w.findings, "whatweb");
    totalTechs += w.findings.filter(f => f.kind === "web_technology").length;

    const fRow = addReconStageRow(`ffuf · ${url}`);
    fRow.start();
    const ff = await runScanAsync({ engagement_id: eid, tool: "ffuf", egress, args: { target_url: `${url}/FUZZ`, wordlist: RECON_DEFAULT_WORDLIST, extensions: null } });
    fRow.done(ff.status, ff.findings, "ffuf");
    totalPaths += ff.findings.filter(f => f.kind === "http_endpoint").length;

    const gRow = addReconStageRow(`gobuster · ${url}`);
    gRow.start();
    const gb = await runScanAsync({ engagement_id: eid, tool: "gobuster", egress, args: { mode: "dir", target: `${url}/`, wordlist: RECON_DEFAULT_WORDLIST, extensions: null } });
    gRow.done(gb.status, gb.findings, "gobuster");
    totalPaths += gb.findings.filter(f => f.kind === "http_endpoint").length;
  }

  $("#recon-summary").textContent = `Recon complete · ${totalPorts} open ports · ${totalTechs} web techs · ${totalPaths} paths`;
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

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const eid = requireEngagement();
    if (eid === null) return;
    const target = form.target.value.trim();
    const ports = form.ports.value.trim();
    const timing = form.timing.value;
    const egress = form.egress.value;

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
      await runReconChain({ target, ports, timing, egress, eid });
    } finally {
      if (btn) btn.disabled = false;
    }
  });
})();
```

- [ ] **Step 2: Verify syntax**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0, no output.

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): auto-recon chain (runScanAsync + runReconChain + wiring)"
```

---

## Task 3: Deploy + manual verification

**Files:** none

- [ ] **Step 1: Push + redeploy**

Laptop:
```bash
git push -u origin feat/auto-recon
```
Server:
```bash
cd ~/projects/pentk
git fetch origin
git checkout feat/auto-recon
docker compose --env-file .env.compose up -d --build
```

- [ ] **Step 2: Browser checks at `http://192.168.0.216:8000`**

- [ ] **Tab + engagement guard:** with no engagement selected, open Auto-recon, Run recon → alert about picking an engagement; nothing runs. Create/select `lab-1` after.
- [ ] **Lab chain:** start the dvwa lab (`docker compose -f docker-compose.yml -f docker-compose.lab.yml --env-file .env.compose up -d --build`). Auto-recon: target `dvwa`, Top 1000, T3, Origin **Direct** → plan shows: subfinder *skipped — not a domain*; nmap row → `1 open ports` (80); then whatweb/ffuf/gobuster rows against `http://dvwa`, each bar runs→green, ffuf/gobuster summaries show paths, whatweb shows Apache/PHP. Final line `Recon complete · 1 open ports · …`.
- [ ] **Tor + internal warning:** target `dvwa`, Origin **Tor / SOCKS5** → amber warning "Tor can't reach internal targets — switch Origin to Direct." appears on Run.
- [ ] **No web port:** target `127.0.0.1`, Custom `22`, Direct → nmap runs, then `Recon complete · 0 open ports · no web services found` (or 0/whatever; no whatweb/ffuf rows).
- [ ] **Domain path (optional, slower):** target `scanme.nmap.org`, Top 1000, T4, Direct → subfinder row runs, nmap finds 22/80/…, web stages run against `http://scanme.nmap.org`.
- [ ] **Findings expand:** click "findings" on the nmap row → port table renders.

- [ ] **Step 3: Done** — if all pass, the branch is ready to finish.

---

## Self-review notes

- **Spec coverage:** inputs target/scope/timing/origin (Task 1 form); chain subfinder→nmap→web stages (Task 2 `runReconChain`); web-port classification + URL build (Task 2 `reconBuildWebUrls`); ffuf+gobuster+whatweb per URL (Task 2 loop); cap 5 + no-silent-truncation note (`addReconNote`); subfinder domains-only + forced direct; soft Tor-internal warning (`reconIsInternal` + `#recon-warning`); no-engagement guard (`requireEngagement`); no-web-port message; per-stage progress via `getScanProgress`; expandable findings (`reconRenderFindings`); frontend-only. All covered.
- **Name consistency:** `runScanAsync` / `runReconChain` / `addReconStageRow` / `addReconNote` / `reconBuildWebUrls` / `reconSummarize` / `reconRenderFindings` / `reconIsDomain` / `reconIsInternal` / `RECON_WEB_PORTS` / `RECON_DEFAULT_WORDLIST` / `RECON_MAX_WEB_URLS` and ids `recon-form/recon-scope/recon-plan/recon-summary/recon-warning` used identically across HTML + JS.
- **Reused symbols confirmed present in app.js:** `$`, `$$`, `getScanProgress`, `requireEngagement`, `escapeHtml`.
- **No placeholders:** every code step shows complete content.
