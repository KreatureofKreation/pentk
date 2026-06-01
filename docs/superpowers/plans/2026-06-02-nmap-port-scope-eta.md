# nmap Port-Scope Toggle + Live ETA Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a Top 1000 / All ports / Custom segmented control above the nmap Ports field, and a live ETA hint under the Run button that updates from scope × timing × origin.

**Architecture:** Frontend-only, nmap tab only. HTML adds the segmented control + an ETA `<div>`; `app.js` adds two pure helpers (`countPorts`, `estimateScanTime`) and an IIFE that wires the buttons, locks/fills the ports field, and recomputes the ETA on any change. No backend/validator/command change — `1-65535` already passes the ports validator and the submit handler reads `.value` directly.

**Tech Stack:** Vanilla JS, Tailwind CDN classes. No new dependencies.

**Reference spec:** [`docs/superpowers/specs/2026-06-02-nmap-port-scope-eta-design.md`](../specs/2026-06-02-nmap-port-scope-eta-design.md).

**Branch:** `feat/scan-progress` (stacked on the progress-bar work).

**Note on tests:** No JS test framework (pytest is backend-only, unaffected). Gate per task = `node --check` + final browser verification.

---

## Task 1: Add the port-scope control + ETA div to the nmap form

**Files:**
- Modify: `src/pentk_web/static/index.html` (the `#scan-form`, lines 154-182)

- [ ] **Step 1: Insert the segmented control above the Ports field**

In `src/pentk_web/static/index.html`, find the Target label's closing `</label>` followed by the Ports label (lines 159-160):

```html
        </label>
        <label class="block text-sm">
          <span class="font-medium">Ports (optional)</span>
```

Replace with (insert the new `<div>` between them):

```html
        </label>
        <div class="block text-sm">
          <span class="font-medium">Port scope</span>
          <div id="scan-scope" class="flex gap-2 mt-1" role="group" aria-label="Port scope">
            <button type="button" data-scope="top" class="scope-btn px-3 py-1 rounded border text-sm">Top 1000</button>
            <button type="button" data-scope="all" class="scope-btn px-3 py-1 rounded border text-sm">All ports</button>
            <button type="button" data-scope="custom" class="scope-btn px-3 py-1 rounded border text-sm">Custom</button>
          </div>
        </div>
        <label class="block text-sm">
          <span class="font-medium">Ports (optional)</span>
```

- [ ] **Step 2: Add the ETA div after the Run button**

Find the Run button line (line 181):

```html
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run scan</button>
      </form>
```

Replace with:

```html
        <button class="bg-green-600 text-white px-3 py-2 rounded">Run scan</button>
        <div id="scan-eta" class="text-xs text-slate-500"></div>
      </form>
```

- [ ] **Step 3: Verify both elements present**

Run: `grep -c 'id="scan-scope"\|id="scan-eta"\|data-scope=' src/pentk_web/static/index.html`
Expected: `5` (1 `scan-scope` + 1 `scan-eta` + 3 `data-scope`).

- [ ] **Step 4: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): nmap port-scope segmented control + ETA placeholder"
```

---

## Task 2: Add the ETA helpers + scope wiring to app.js

**Files:**
- Modify: `src/pentk_web/static/app.js` (insert after the `#scan-form` submit handler closes, i.e. immediately before the `function attachWS(` line)

- [ ] **Step 1: Insert the helpers + wiring block**

In `src/pentk_web/static/app.js`, find the line:

```javascript
function attachWS(scanId, outEl = null, statusElId = "scan-status") {
```

Insert the following block IMMEDIATELY BEFORE that line:

```javascript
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
const _ETA_TABLE = {
  T0: ["1–5 min", "30+ min", "hours", "many hours"],
  T1: ["30–90 s", "15–40 min", "1–2 h", "hours"],
  T2: ["20–60 s", "1–3 min", "20–40 min", "1–2 h"],
  T3: ["5–15 s", "20–40 s", "5–15 min", "10–30 min"],
  T4: ["3–10 s", "10–30 s", "2–8 min", "3–10 min"],
  T5: ["2–6 s", "5–15 s", "1–5 min", "2–6 min"],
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

```

- [ ] **Step 2: Verify syntax**

Run: `node --check src/pentk_web/static/app.js`
Expected: exit 0, no output.

- [ ] **Step 3: Commit**

```bash
git add src/pentk_web/static/app.js
git commit -m "feat(web): port-scope wiring + live nmap ETA estimate"
```

---

## Task 3: Deploy + manual verification

**Files:** none

- [ ] **Step 1: Push + redeploy**

Laptop:
```bash
git push
```
Server:
```bash
cd ~/projects/pentk
git pull
docker compose --env-file .env.compose up -d --build
```

- [ ] **Step 2: Browser checks at `http://192.168.0.216:8000`, Run nmap tab**

- [ ] Default load: "Top 1000" highlighted, Ports field greyed + blank, ETA line shows an estimate ending `· top 1000, T2, Tor`.
- [ ] Click **All ports**: Ports shows `1-65535`, greyed; ETA updates to the large-bucket text.
- [ ] With All ports selected, change Origin → Direct, Timing → T4: ETA updates live to `⏱ Estimated: ~3–10 min · all ports, T4, direct`.
- [ ] With All ports + Tor selected: ETA shows the `⚠ hours over Tor — avoid` warning.
- [ ] Click **Custom**: field becomes editable + focused; type `1-100` → ETA shows a tiny/small estimate; clear it and type `abc` → ETA shows `Estimated: depends on your port list`.
- [ ] Run an **All ports + T4 + Direct** scan on `scanme.nmap.org`: command preview shows `-p 1-65535`, progress bar runs, findings table renders (expect 22/80/9929/31337).

- [ ] **Step 3: Done** — if all pass, the branch is ready to finish.

---

## Self-review notes

- **Spec coverage:** segmented control + field lock/fill (Task 1 HTML + Task 2 `applyScope`), live ETA on scope/timing/egress/custom-input change (Task 2 listeners), ETA model with buckets + Tor handling (Task 2 `countPorts`/`estimateScanTime`), no backend change. All covered.
- **Name consistency:** `scan-scope` / `scope-btn` / `data-scope` / `scan-eta` / `countPorts` / `estimateScanTime` / `_ETA_TABLE` / `_bucketIndex` used identically across HTML + JS.
- **No placeholders:** every code step shows complete content.
