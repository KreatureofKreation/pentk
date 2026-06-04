# Nav regroup + recon→adversarial hand-off Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reorganise the flat 24-tab bar into labelled kill-chain groups, visually fence off the adversarial tools (red accent), and add a gated "hand-off" from the Auto-recon Findings card that pre-fills an adversarial tab with a discovered target (never auto-runs).

**Architecture:** Frontend-only. `showTab` keys off `.tab-btn[data-tab]` + `[data-pane]`, so wrapping buttons in group containers and inserting non-button group labels is safe — the selectors still match. Adversarial buttons get an `.adv-tab` class (red text + inset red bar) that survives the active-state `bg-slate-200` toggle. The hand-off adds buttons to `renderReconReport`, each calling `handOffToAdversary(tool, fields, target)` → `confirm()` → `showTab` + populate form fields.

**Tech Stack:** vanilla JS + Tailwind (CDN) + a small `<style>` block already in `index.html`.

**Branch:** `feat/nav-groups` off `main`.

**Verification:** no Python tests change (pure frontend) — `node --check app.js` + manual GUI smoke. Suite stays **502**.

---

### Task 0: Branch setup

- [ ] **Step 1**

```bash
cd "C:/Users/kreat/Pentest Toolkit/pentk"
git checkout main && git pull --ff-only
git checkout -b feat/nav-groups
```

---

### Task 1: Regroup the nav bar (index.html)

**Files:** Modify `src/pentk_web/static/index.html`

- [ ] **Step 1: Add the `.adv-tab` style**

Find the existing `<style>` block in the `<head>` (it defines `.term` and the progress bar). Add inside it:

```css
    /* Adversarial tabs: red accent that survives the active bg-slate-200 toggle. */
    .adv-tab { color: #b91c1c; box-shadow: inset 3px 0 0 #ef4444; }
    .nav-group { display: inline-flex; align-items: center; }
    .nav-group-label {
      align-self: center; padding: 0 .5rem 0 .75rem; margin-left: .25rem;
      border-left: 1px solid #e2e8f0; font-size: 10px; line-height: 1;
      text-transform: uppercase; letter-spacing: .05em; color: #94a3b8;
    }
    .nav-group-label.adv { color: #ef4444; border-left-color: #fecaca; }
```

- [ ] **Step 2: Replace the whole `<nav>` button list with grouped, reordered buttons**

Replace the entire `<nav …>…</nav>` element (the block starting `<button data-tab="dashboard"` through `<button data-tab="glossary"`) with this. Buttons keep `class="tab-btn …"` (so `showTab` still finds them); adversarial ones add `adv-tab`; group labels are inert `<span>`s.

```html
  <nav class="bg-white border-b px-4 py-2 flex gap-2 overflow-x-auto whitespace-nowrap items-stretch">
    <button data-tab="dashboard" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Dashboard</button>
    <button data-tab="engagements" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Engagements</button>
    <button data-tab="recon" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Auto-recon</button>

    <span class="nav-group-label">recon · passive</span>
    <button data-tab="internetdb" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">InternetDB</button>
    <button data-tab="subfinder" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">subfinder</button>
    <button data-tab="gau" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">gau</button>

    <span class="nav-group-label">recon · active</span>
    <button data-tab="scan" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">nmap</button>
    <button data-tab="whatweb" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">whatweb</button>
    <button data-tab="httpx" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">httpx</button>
    <button data-tab="wafw00f" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">wafw00f</button>

    <span class="nav-group-label">content</span>
    <button data-tab="ffuf" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">ffuf</button>
    <button data-tab="gobuster" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">gobuster</button>

    <span class="nav-group-label">vuln</span>
    <button data-tab="searchsploit" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">searchsploit</button>
    <button data-tab="nikto" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">nikto</button>
    <button data-tab="nuclei" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">nuclei</button>

    <span class="nav-group-label">visual</span>
    <button data-tab="gowitness" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">gowitness</button>
    <button data-tab="shots" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Screenshots</button>

    <span class="nav-group-label adv">⚠ adversarial</span>
    <button data-tab="sqlmap" class="tab-btn adv-tab shrink-0 px-3 py-2 rounded font-medium">sqlmap</button>
    <button data-tab="hydra" class="tab-btn adv-tab shrink-0 px-3 py-2 rounded font-medium">hydra</button>
    <button data-tab="dalfox" class="tab-btn adv-tab shrink-0 px-3 py-2 rounded font-medium">dalfox</button>
    <button data-tab="revshell" class="tab-btn adv-tab shrink-0 px-3 py-2 rounded font-medium">revshell</button>
    <button data-tab="msfvenom" class="tab-btn adv-tab shrink-0 px-3 py-2 rounded font-medium">msfvenom</button>
    <button data-tab="listener" class="tab-btn adv-tab shrink-0 px-3 py-2 rounded font-medium">Listener</button>

    <span class="nav-group-label">data</span>
    <button data-tab="loot" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Loot</button>
    <button data-tab="glossary" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Glossary</button>
  </nav>
```

> Note: confirm the original `<nav>` ends with the `glossary` button. If there are other trailing buttons, fold them into the appropriate group. Every original `data-tab` value MUST still be present exactly once.

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(nav): kill-chain tab groups + red adversarial accent"
```

---

### Task 2: Recon → adversarial hand-off (app.js)

**Files:** Modify `src/pentk_web/static/app.js`

- [ ] **Step 1: Add the `handOffToAdversary` helper**

Add it just above `function renderReconReport(findings) {`:

```javascript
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

// Wire hand-off buttons inside the recon report (called after innerHTML set).
function wireReconHandoff(container, target) {
  container.querySelectorAll("[data-handoff]").forEach(btn => {
    btn.addEventListener("click", () => {
      const tool = btn.dataset.handoff;
      const fields = JSON.parse(btn.dataset.fields || "{}");
      handOffToAdversary(tool, fields, btn.dataset.target || target);
    });
  });
}
```

- [ ] **Step 2: Change `renderReconReport` to accept `target` and render hand-off buttons**

Change the signature line:
```javascript
function renderReconReport(findings) {
```
to:
```javascript
function renderReconReport(findings, target) {
```

Then, immediately BEFORE the function's final `el.innerHTML = …` assignment that writes the card (find where the card HTML is composed and assigned to `el.innerHTML`), build a hand-off block and append it. Add this code that computes targets and a buttons section — insert it after the `pathsList`/lists are built and fold `handoffHtml` into the final innerHTML:

```javascript
  // --- recon → adversarial hand-off (gated; never auto-runs) ---
  const esc = (s) => escapeHtml(String(s));
  const webUrls = (typeof target === "string" && target)
    ? reconBuildWebUrls(target, findings) : [];
  // also include discovered endpoint URLs that look absolute
  for (const f of byKind("http_endpoint")) {
    const u = f.data && f.data.url;
    if (u && /^https?:\/\//.test(u)) webUrls.push(u);
  }
  const webTargets = [...new Set(webUrls)].slice(0, 6);
  const shellPorts = byKind("open_port").filter(f => {
    const s = String((f.data && f.data.service_name) || "").toLowerCase();
    return s.includes("ssh") || s.includes("ftp");
  });
  const btn = (tool, label, fields, tgt) =>
    `<button data-handoff="${tool}" data-target="${esc(tgt)}" data-fields='${esc(JSON.stringify(fields))}' class="adv-tab text-xs border border-red-300 rounded px-2 py-1 mr-1 mb-1">${label}</button>`;
  const handoffBtns = [];
  for (const u of webTargets) {
    handoffBtns.push(btn("sqlmap", "SQLi (sqlmap)", { target_url: u }, u));
    handoffBtns.push(btn("dalfox", "XSS (dalfox)", { target_url: u }, u));
  }
  for (const f of shellPorts) {
    const d = f.data || {};
    const svc = String(d.service_name || "").toLowerCase().includes("ftp") ? "ftp" : "ssh";
    const host = target || f.host_address || "";
    handoffBtns.push(btn("hydra", `Brute ${svc} (hydra)`, { service: svc, host, port: String(d.port || "") }, `${host}:${d.port}`));
  }
  const handoffHtml = handoffBtns.length
    ? `<div class="mt-3 pt-2 border-t">
         <div class="text-xs font-medium text-red-700 mb-1">⚠ Next steps — active attacks (authorised targets only)</div>
         <div>${handoffBtns.join("")}</div>
       </div>`
    : "";
```

- [ ] **Step 3: Fold `handoffHtml` into the report and wire the buttons**

Locate the existing `el.innerHTML = ...` that renders the card near the end of `renderReconReport`, and append `handoffHtml` to that template (e.g. `… ${pathsList} ${handoffHtml}`). Then on the line(s) after `el.classList.remove("hidden")` / after setting innerHTML, add:

```javascript
  wireReconHandoff(el, target);
```

- [ ] **Step 4: Pass `target` at both call sites**

There are two `renderReconReport(all);` calls inside `runReconChain` (the early no-web-services return and the final one). Change BOTH to:
```javascript
  renderReconReport(all, target);
```
(`target` is in scope in `runReconChain({ target, … })`.)

- [ ] **Step 5: Syntax-check**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0.

- [ ] **Step 6: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(recon): gated hand-off buttons to sqlmap/dalfox/hydra"
```

---

### Task 3: Deploy + verify on the media server

- [ ] **Step 1: Push + rebuild**

```bash
# laptop
git push -u origin feat/nav-groups
# server
cd /home/kreature/projects/pentk
git fetch origin && git checkout feat/nav-groups && git pull --ff-only
docker compose up -d --build
docker compose exec pentk pentk test 2>&1 | tail -3
```
Expected: **502 passed** (no test change).

- [ ] **Step 2: GUI smoke**

- Nav shows grouped labels (`recon · passive`, `content`, `⚠ adversarial`, …); adversarial tabs (sqlmap/hydra/dalfox/revshell/msfvenom/listener) show a red left bar + red text; every tab still opens its pane; active tab still highlights.
- Run **Auto-recon** against the DVWA target (Direct). In the Findings card, a red **"⚠ Next steps — active attacks"** row appears with **SQLi (sqlmap)** / **XSS (dalfox)** buttons (per web URL) and **Brute (hydra)** if an ssh/ftp port was found.
- Click **XSS (dalfox)** → a confirm() warning appears → OK → switches to the dalfox tab with the URL pre-filled (does NOT run). Cancel → nothing happens.

- [ ] **Step 3: Finish** — mark task #37 complete, then finishing-a-development-branch (ff-merge, push, prune).

---

## Self-review notes

- **Spec coverage:** labelled kill-chain groups ✓; adversarial group red-accented ✓; per-tab warning banners already added on sqlmap/hydra/dalfox in their branches; gated hand-off (confirm → prefill, never auto-run) ✓ (Task 2); web URL → sqlmap/dalfox, ssh/ftp → hydra ✓.
- **No `data-tab` lost:** Task 1 Step 2 keeps all 24 original `data-tab` values exactly once, reordered. `showTab`'s `.tab-btn`/`[data-pane]` selectors are unchanged, so behaviour is preserved.
- **Hand-off safety:** buttons only prefill; `confirm()` gates the tab switch; nothing is POSTed. `data-fields` is JSON-encoded + HTML-escaped to survive the attribute.
- **Type consistency:** prefill field names (`target_url`, `service`, `host`, `port`) match the sqlmap/dalfox/hydra form input `name=` attributes from their branches.
