# Recon-fed dropdowns on adversarial tabs — design

**Date:** 2026-06-04
**Status:** approved (design phase)

## Goal

Each adversarial tab (sqlmap, dalfox, hydra) offers a **"From recon ▾"** dropdown
of targets discovered in the current engagement, sourced from a new
engagement-wide findings endpoint. Picking an entry fills the tab's form fields.
Nothing auto-runs — the user reviews and clicks Run.

## Non-goals

- No auto-running of adversarial tools.
- No schema change (target comes from the existing `Scan.args_json`).
- Does not replace the recon-card hand-off buttons (those stay; complementary).

## Component A — backend endpoint

`GET /api/engagements/{eid}/findings` (add to `src/pentk_api/routers/scans.py`,
near the existing `/scans/{sid}/findings`).

- 404 if the engagement doesn't exist.
- Join `Finding` → `Scan` on `Finding.scan_id == Scan.id`, filter
  `Scan.engagement_id == eid`.
- For each row return `{kind, data, tool, target}`:
  - `data` = `json.loads(finding.data_json)` (`{}` on bad JSON).
  - `tool` = `scan.tool`.
  - `target` = `_scan_target(scan)` — parse `scan.args_json` for the first of
    `target` / `ip` / `domain`; else `target_url` → its hostname; else `None`.
- Response model `EngagementFindingOut(kind:str, data:dict, tool:str, target:Optional[str])`,
  endpoint `response_model=list[EngagementFindingOut]`.

```python
def _scan_target(scan) -> Optional[str]:
    try:
        a = json.loads(scan.args_json)
    except (ValueError, TypeError):
        return None
    for k in ("target", "ip", "domain"):
        if a.get(k):
            return a[k]
    u = a.get("target_url")
    if u:
        return urlparse(u).hostname or u
    return None
```

**Reuse:** the PDF-report branch consumes this same endpoint for its
server-side aggregation.

## Component B — candidate derivation (frontend helper)

`reconCandidates(findings)` in `app.js` → `{ webUrls: [...], shellTargets: [...] }`:

- **webUrls**: collect `data.url` from `archived_url`, `http_endpoint`,
  `http_probe`; plus, for `open_port` findings whose service is web
  (`http`/443/80/8080/8443/8000/8888), build `scheme://target[:port]` from the
  finding's `target`. De-dupe; sort URLs with a `?param=` first; cap 50.
- **shellTargets**: `open_port` findings whose `service_name` contains `ssh` or
  `ftp` → `{ host: target, port, service }` (service normalised to `ssh`/`ftp`).
  De-dupe by `host:port`.

(`findings` here are the endpoint rows, each carrying `target`.)

## Component C — tab dropdowns

- **index.html**: at the top of each of the `#sqlmap-form`, `#dalfox-form`,
  `#hydra-form`, add a labelled `<select>`:
  - sqlmap/dalfox: `<select id="<tool>-recon-pick">` first option
    `— from recon —`, then web URLs.
  - hydra: `<select id="hydra-recon-pick">` first option `— from recon —`, then
    ssh/ftp `host:port (svc)` entries.
- **app.js**:
  - `populateReconPicker(tool)`: if no active engagement, leave the placeholder.
    Else `fetch('/api/engagements/<eid>/findings')`, run `reconCandidates`, fill
    the tool's `<select>` (web URLs for sqlmap/dalfox, shellTargets for hydra).
    Each option's `value` carries what's needed (URL string, or
    `JSON.stringify({service,host,port})`).
  - Hook: in `showTab(name)`, if `name` ∈ {sqlmap, dalfox, hydra} call
    `populateReconPicker(name)` (fresh each open). Also call on engagement change
    if an adversarial tab is active.
  - On `<select>` change:
    - sqlmap/dalfox → set `[name=target_url]` to the chosen URL.
    - hydra → parse the JSON value, set `[name=service]`, `[name=host]`,
      `[name=port]`.
  - Never submits — only fills.

## Data flow

```
recon scans → Finding rows (DB) ──GET /api/engagements/{eid}/findings──▶
  reconCandidates() ─▶ tab <select> ─(change)▶ fill form ─(user clicks Run)▶ scan
```

## Error handling

- No engagement selected → picker shows only the placeholder (no fetch).
- Endpoint 404 / fetch error → picker stays at placeholder (swallow, console.warn).
- Empty findings → placeholder only.
- Malformed `data_json` / `args_json` → that row contributes `{}` / `null target`,
  never throws.

## Testing

- **Backend** (`tests/api/test_scans_findings_endpoint.py` or a new test):
  seed an engagement + a `Scan(tool="nmap", args_json='{"target":"10.0.0.5"}')`
  + two `Finding` rows → `GET /api/engagements/{eid}/findings` returns both, each
  with `tool="nmap"` and `target="10.0.0.5"`; 404 for a missing engagement;
  `target_url` arg → hostname parsed.
- **Frontend**: `node --check app.js` + GUI smoke (run recon, open sqlmap/dalfox/
  hydra tabs, confirm the dropdown lists discovered targets and selecting fills
  the form).

## Build / deploy

Single branch `feat/recon-prefill` (already carries the recon-card URL-picker).
Build → `pentk test` (one new backend test) → GUI smoke → ff-merge → prune.
