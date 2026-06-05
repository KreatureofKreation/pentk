# Authenticated recon (cookie propagation) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Cookie field on Auto-recon that's passed to the web recon tools (whatweb/ffuf/gobuster/httpx/nuclei) for authenticated scanning, stored per-engagement in the browser, and auto-filled into the sqlmap/dalfox/hydra tabs.

**Architecture:** Each web wrapper gains an optional `cookie` arg that emits its cookie/header flag (validated by a shared `validate_cookie`). The cookie rides in the existing `args` dict — no `ScanIn` change. Frontend stores the recon cookie in `localStorage[pentk_cookie_<eid>]` (the shared seam for later login-helper/mitmproxy) and autofills the adversarial tabs.

**Tech Stack:** Python (SQLAlchemy/FastAPI wrappers), vanilla JS.

**Branch:** `feat/authed-recon` off `main`.

---

### Task 1: `validate_cookie` (TDD)

**Files:** Modify `src/pentk_core/validators.py`; Test `tests/test_validators.py`

- [ ] **Step 1: Write failing tests** — append to `tests/test_validators.py`:

```python
def test_validate_cookie_accepts_normal():
    from pentk_core.validators import validate_cookie
    assert validate_cookie("PHPSESSID=abc123; security=low") == "PHPSESSID=abc123; security=low"


def test_validate_cookie_rejects_control_chars():
    import pytest
    from pentk_core.validators import validate_cookie, InvalidInputError
    for bad in ("a=b\nc=d", "a=b\rc", "a\x00b"):
        with pytest.raises(InvalidInputError):
            validate_cookie(bad)
```

- [ ] **Step 2: Run → fail** — `python -m pytest tests/test_validators.py -q -k cookie` → ImportError/fail.

- [ ] **Step 3: Implement** — add to `src/pentk_core/validators.py` (after `validate_port`):

```python
def validate_cookie(value: str) -> str:
    """HTTP Cookie header value. Passed as a single argv element, so the only
    real risk is header/log injection via CR/LF (or NUL)."""
    if not isinstance(value, str):
        raise InvalidInputError("cookie must be a string")
    if any(c in value for c in "\x00\n\r"):
        raise InvalidInputError(f"cookie contains control characters: {value!r}")
    return value
```

- [ ] **Step 4: Run → pass** — `python -m pytest tests/test_validators.py -q -k cookie` → PASS.

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(validators): validate_cookie (block CR/LF/NUL)"`

---

### Task 2: whatweb cookie

**Files:** Modify `src/pentk_runner/tools/whatweb.py`; Test `tests/test_whatweb_wrapper.py`

- [ ] **Step 1: Failing tests** — append to `tests/test_whatweb_wrapper.py`:

```python
def test_build_command_with_cookie():
    from pentk_runner.tools.whatweb import WhatwebArgs, WhatwebWrapper
    cmd = WhatwebWrapper().build_command(
        WhatwebArgs(target_url="http://dvwa/", cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    assert "--cookie=PHPSESSID=x; security=low" in cmd


def test_build_command_without_cookie_has_no_cookie_flag():
    from pentk_runner.tools.whatweb import WhatwebArgs, WhatwebWrapper
    cmd = WhatwebWrapper().build_command(
        WhatwebArgs(target_url="http://dvwa/"), egress="direct", proxy=None)
    assert not any(c.startswith("--cookie") for c in cmd)
```

- [ ] **Step 2: Run → fail** — `python -m pytest tests/test_whatweb_wrapper.py -q -k cookie`.

- [ ] **Step 3: Implement** — in `whatweb.py`:
  - import: change `from pentk_core.validators import validate_target_address` to `from pentk_core.validators import validate_cookie, validate_target_address`.
  - add field to `WhatwebArgs` (after `aggression`): `cookie: str | None = None`
  - in `build_command`, change the `cmd` build to append the cookie flag before `apply_egress`:
    ```python
        cmd: list[str] = [
            "whatweb",
            "-a", str(args.aggression),
            "--log-json=-",
            "--quiet",
            url,
        ]
        if args.cookie:
            cmd.append(f"--cookie={validate_cookie(args.cookie)}")
        return apply_egress(cmd, egress, proxy)
    ```

- [ ] **Step 4: Run → pass.**

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(whatweb): optional cookie for authed scanning"`

---

### Task 3: ffuf cookie

**Files:** Modify `src/pentk_runner/tools/ffuf.py`; Test `tests/test_ffuf_wrapper.py`

- [ ] **Step 1: Failing tests** — append to `tests/test_ffuf_wrapper.py`:

```python
def test_build_command_with_cookie(tmp_home):
    from pentk_runner.tools.ffuf import FfufArgs, FfufWrapper
    import os
    wl = tmp_home / "w.txt"; wl.write_text("a\n")
    (tmp_home / "wordlists").mkdir(exist_ok=True)
    cmd = FfufWrapper().build_command(
        FfufArgs(target_url="http://dvwa/FUZZ", wordlist=str(wl),
                 cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    i = cmd.index("-H")
    assert cmd[i + 1] == "Cookie: PHPSESSID=x; security=low"
```
> Note: ffuf validates the wordlist exists under an allowed root. `tmp_home` is `PENTK_HOME`; `validate_wordlist_path` allows `<home>/wordlists` AND files under it — but a file directly in `tmp_home` is NOT allowed. Put the wordlist under `tmp_home/wordlists`:
```python
def test_build_command_with_cookie(tmp_home):
    from pentk_runner.tools.ffuf import FfufArgs, FfufWrapper
    wd = tmp_home / "wordlists"; wd.mkdir(exist_ok=True)
    wl = wd / "w.txt"; wl.write_text("a\n")
    cmd = FfufWrapper().build_command(
        FfufArgs(target_url="http://dvwa/FUZZ", wordlist=str(wl),
                 cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    i = cmd.index("-H")
    assert cmd[i + 1] == "Cookie: PHPSESSID=x; security=low"
```
(Use only the second version. Delete the first.)

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Implement** — in `ffuf.py`:
  - import: add `validate_cookie` to the `from pentk_core.validators import (...)` block.
  - `FfufArgs`: add `cookie: str | None = None` (after `threads`).
  - in `build_command`, just before `return apply_egress(...)`, add:
    ```python
        if args.cookie:
            cmd += ["-H", f"Cookie: {validate_cookie(args.cookie)}"]
        return apply_egress(cmd, egress, proxy)
    ```
    (Read the file to confirm the exact `return apply_egress` line and insert above it.)

- [ ] **Step 4: Run → pass.**

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(ffuf): optional cookie header for authed fuzzing"`

---

### Task 4: gobuster cookie

**Files:** Modify `src/pentk_runner/tools/gobuster.py`; Test `tests/test_gobuster_wrapper.py`

- [ ] **Step 1: Failing test** — append to `tests/test_gobuster_wrapper.py`:

```python
def test_build_command_with_cookie(tmp_home):
    from pentk_runner.tools.gobuster import GobusterArgs, GobusterWrapper
    wd = tmp_home / "wordlists"; wd.mkdir(exist_ok=True)
    wl = wd / "w.txt"; wl.write_text("a\n")
    cmd = GobusterWrapper().build_command(
        GobusterArgs(mode="dir", target="http://dvwa/", wordlist=str(wl),
                     cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    i = cmd.index("-H")
    assert cmd[i + 1] == "Cookie: PHPSESSID=x; security=low"
```

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Implement** — in `gobuster.py`:
  - import: add `validate_cookie` to the validators import block.
  - `GobusterArgs`: add `cookie: str | None = None` (after `threads`).
  - in `build_command`, just before `return apply_egress(cmd, egress, proxy)`, add:
    ```python
        if args.cookie:
            cmd += ["-H", f"Cookie: {validate_cookie(args.cookie)}"]
        return apply_egress(cmd, egress, proxy)
    ```

- [ ] **Step 4: Run → pass.**

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(gobuster): optional cookie header for authed brute"`

---

### Task 5: httpx cookie

**Files:** Modify `src/pentk_runner/tools/httpx_tool.py`; Test `tests/test_httpx_wrapper.py`

- [ ] **Step 1: Failing test** — append to `tests/test_httpx_wrapper.py`:

```python
def test_build_command_with_cookie():
    from pentk_runner.tools.httpx_tool import HttpxArgs, HttpxWrapper
    cmd = HttpxWrapper().build_command(
        HttpxArgs(target="http://10.0.0.5", cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    # find the Cookie -H pair (there may also be a Host -H)
    pairs = [cmd[i + 1] for i, t in enumerate(cmd) if t == "-H"]
    assert "Cookie: PHPSESSID=x; security=low" in pairs
```

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Implement** — in `httpx_tool.py`:
  - import: change `from pentk_core.validators import validate_target_address` to `from pentk_core.validators import validate_cookie, validate_target_address`.
  - `HttpxArgs`: add `cookie: str | None = None`.
  - in `build_command`, just before `return apply_egress(cmd, egress, proxy)` (after the `if host_header:` block), add:
    ```python
        if args.cookie:
            cmd += ["-H", f"Cookie: {validate_cookie(args.cookie)}"]
        return apply_egress(cmd, egress, proxy)
    ```

- [ ] **Step 4: Run → pass.**

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(httpx): optional cookie header for authed probe"`

---

### Task 6: nuclei cookie

**Files:** Modify `src/pentk_runner/tools/nuclei.py`; Test `tests/test_nuclei_wrapper.py`

- [ ] **Step 1: Failing test** — append to `tests/test_nuclei_wrapper.py`:

```python
def test_build_command_with_cookie():
    from pentk_runner.tools.nuclei import NucleiArgs, NucleiWrapper
    cmd = NucleiWrapper().build_command(
        NucleiArgs(target="http://dvwa/", cookie="PHPSESSID=x; security=low"),
        egress="direct", proxy=None)
    i = cmd.index("-H")
    assert cmd[i + 1] == "Cookie: PHPSESSID=x; security=low"
```

- [ ] **Step 2: Run → fail.**

- [ ] **Step 3: Implement** — in `nuclei.py`:
  - import: change `from pentk_core.validators import validate_target_address` to `from pentk_core.validators import validate_cookie, validate_target_address`.
  - `NucleiArgs`: add `cookie: str | None = None` (after `severity`).
  - in `build_command`, change the cmd build:
    ```python
        cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-no-color", "-severity", severity]
        if args.cookie:
            cmd += ["-H", f"Cookie: {validate_cookie(args.cookie)}"]
        return apply_egress(cmd, egress, proxy)
    ```

- [ ] **Step 4: Run → pass.**

- [ ] **Step 5: Commit** — `git add -A && git commit -m "feat(nuclei): optional cookie header for authed scan"`

---

### Task 7: Frontend — recon Cookie field, store, propagation, autofill

**Files:** Modify `src/pentk_web/static/index.html`, `src/pentk_web/static/app.js`

- [ ] **Step 1: Add the Cookie field to `#recon-form`** — in `index.html`, immediately before the `<fieldset id="recon-stages"` line, insert:

```html
        <label class="block text-sm">
          <span class="font-medium">Cookie (optional — authenticated scan)</span>
          <input name="cookie" placeholder="PHPSESSID=...; security=low" class="block border rounded px-2 py-1 w-full font-mono">
          <span class="text-xs text-slate-500 block mt-0.5">Sent by whatweb/ffuf/gobuster/httpx/nuclei so they scan logged-in. Saved for this engagement + reused by sqlmap/dalfox/hydra.</span>
        </label>
```

- [ ] **Step 2: Cookie-store + autofill helpers** — in `app.js`, just above `function showTab(name) {`, add:

```javascript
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
```

- [ ] **Step 3: Hook autofill into `showTab`** — change the line added by the recon-prefill feature:
```javascript
  if (name === "sqlmap" || name === "dalfox" || name === "hydra") populateReconPicker(name);
```
to:
```javascript
  if (name === "sqlmap" || name === "dalfox" || name === "hydra") { populateReconPicker(name); autofillCookie(name); }
```

- [ ] **Step 4: Thread `cookie` through `runReconChain`** — change the signature:
```javascript
async function runReconChain({ target, ports, timing, egress, eid, stages }) {
```
to:
```javascript
async function runReconChain({ target, ports, timing, egress, eid, stages, cookie }) {
```
Immediately after the `const on = (s) => stages.has(s);` line near the top of the function, add:
```javascript
  saveEngagementCookie(eid, cookie || "");
  const ck = cookie ? { cookie } : {};
```
Then add `...ck` to the args of the five web stages (find each line and add `...ck` before the closing `}` of `args`):
- whatweb: `args: { target_url: url, aggression: 1, ...ck }`
- httpx: `args: { target: url, ...ck }`
- ffuf: `args: { target_url: \`${url}/FUZZ\`, wordlist: RECON_DEFAULT_WORDLIST, extensions: "php", ...ck }`
- gobuster: `args: { mode: "dir", target: \`${url}/\`, wordlist: RECON_DEFAULT_WORDLIST, extensions: "php", ...ck }`
- nuclei: `args: { target: url, severity: "medium,high,critical", ...ck }`

- [ ] **Step 5: Read the cookie at submit + pass it** — in the recon form submit handler, after `const egress = form.egress.value;`, add:
```javascript
    const cookie = form.cookie.value.trim();
```
and change `await runReconChain({ target, ports, timing, egress, eid, stages });` to:
```javascript
      await runReconChain({ target, ports, timing, egress, eid, stages, cookie });
```

- [ ] **Step 6: Syntax-check** — `node --check src/pentk_web/static/app.js` → exit 0.

- [ ] **Step 7: Commit** — `git add -A && git commit -m "feat(ui): authed-recon cookie field, per-engagement store, adversarial autofill"`

---

### Task 8: Push + deploy + verify

- [ ] **Step 1: Push** — `git push -u origin feat/authed-recon`

- [ ] **Step 2: Build + test (server)**

```bash
cd /home/kreature/projects/pentk
git fetch origin && git checkout feat/authed-recon && git pull --ff-only
docker compose up -d --build
docker compose exec pentk pentk test 2>&1 | tail -3
```
Expected: **~518 passed** (506 + 12 new).

- [ ] **Step 3: GUI smoke**

- Mint a DVWA cookie. On **Auto-recon**: target the DVWA host, paste the cookie, run. Confirm whatweb/ffuf/nuclei stages run (and reach authed pages — e.g. ffuf finds paths behind login).
- Open **sqlmap** → its Cookie field is pre-filled with the saved cookie. Same for dalfox/hydra.
- Clear the recon cookie + re-run → adversarial fields no longer auto-fill (store cleared).

- [ ] **Step 4: Finish** — mark task #39 complete, then finishing-a-development-branch (ff-merge, push, prune).

---

## Self-review notes

- **Spec coverage:** `validate_cookie` ✓ (Task 1); cookie on the 5 wrappers w/ correct flags ✓ (Tasks 2–6); recon Cookie field + propagation to the 5 stages ✓ (Task 7 Steps 1,4,5); per-engagement localStorage store ✓ (Task 7 Step 2); adversarial autofill on tab open ✓ (Task 7 Steps 2–3); nikto/gowitness untouched ✓.
- **No `ScanIn` change:** cookie rides in `args`; each `*Args` dataclass gains `cookie: str | None = None` (backward-compatible default).
- **Type consistency:** every wrapper uses `validate_cookie` + the field name `cookie`; the JS store keys on `pentk_cookie_<eid>`; `autofillCookie`/`saveEngagementCookie`/`loadEngagementCookie` names consistent across Task 7. `...ck` spread adds `cookie` only when set.
- **ffuf test gotcha** flagged: wordlist must live under `<PENTK_HOME>/wordlists`, not directly in `tmp_home`.
