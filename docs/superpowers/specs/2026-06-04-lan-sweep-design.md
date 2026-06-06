# LAN sweep (nmap host discovery) — design

**Date:** 2026-06-04
**Status:** approved (design phase)

## Goal

Discover live hosts on a subnet (`nmap -sn`) and one-click any of them into the
Auto-recon chain — the bridge from "what's on my network" to IP recon. The
companion to the netsh WiFi import (wireless inventory) discussed alongside it.

## Non-goals

- No port scanning here (that's the existing nmap tool / Auto-recon); this is
  discovery only.
- No ARP-only reliance (the container runs non-root → TCP/ICMP ping discovery).
- Not a Tor operation (host discovery + LAN are local → forced direct).

## Component A — `lansweep` wrapper

`src/pentk_runner/tools/lansweep.py`:
- `LansweepArgs(target: str)` — a host or CIDR (e.g. `192.168.0.0/24`).
  Validated with `validate_target_address` (already accepts IPv4 + `/CIDR`).
- `build_command` → `["nmap", "-sn", "-oX", "-", target]`, then
  `apply_egress(cmd, "direct", None)` — **always direct** (host discovery can't
  traverse SOCKS; LAN is local).
- `parse_output` → lxml parse of the XML; for each `<host>` with
  `status state="up"`, emit `Finding(kind="live_host", data={ip, hostname, mac,
  vendor}, host_address=ip)`:
  - `ip` = `address[@addrtype='ipv4']/@addr`
  - `hostname` = first `hostnames/hostname/@name` (or `""`)
  - `mac` = `address[@addrtype='mac']/@addr` (or `""`); `vendor` = that address's
    `@vendor` (or `""`).
  - Skip hosts with no IPv4 address.

## Component B — register + finding kind

Add `"lansweep"` to `WRAPPERS`, `_ARGS_BUILDERS`, and the `ScanIn.tool` Literal.
New finding kind `live_host`. Add a `detailOf` case in the recon report renderer
and a `_detail` case in `report.py` (`<ip> — <hostname> (<vendor>)`).

## Component C — UI: "LAN sweep" tab

New nav tab **LAN sweep** (recon-active group). Pane:
- Target field (placeholder `192.168.0.0/24`), Origin fixed/implied direct,
  cmd-preview, Run button (wired via `wireToolForm`, tool `lansweep`,
  args `{target}`).
- Findings render via `renderLansweepFindings`: a table of IP / hostname /
  MAC+vendor, each row with a **"→ Auto-recon"** button.
- Button handler `handOffToRecon(ip)`: set the Auto-recon target field to the IP
  and `showTab("recon")` (no auto-run — user reviews stages then runs). Mirrors
  the existing recon→adversarial hand-off, in reverse.
- Teaching panel: what `-sn` does (ping sweep, no ports), why direct-only, that
  non-root misses ARP-only hosts.

## Component D — report

`live_host` rows flow into the engagement findings + PDF automatically (it's a
normal scan). Add a "Live hosts" count to the report exec summary.

## Data flow

```
LAN sweep tab: target 192.168.0.0/24 → POST /api/scans (tool=lansweep, direct)
  → nmap -sn → live_host findings → table (+ → Auto-recon per host)
  → click → Auto-recon target prefilled → run the chain on that host
```

## Error handling

- Bad target (not IPv4/CIDR/host) → `validate_target_address` raises → 400.
- Container can't reach LAN → sweep returns 0 hosts (not an error; teaching note
  says to check docker↔LAN routing).
- Malformed/empty XML → `parse_output` returns `[]`.

## Testing

- **Wrapper** (`tests/test_lansweep_wrapper.py`): `build_command` →
  `["nmap","-sn","-oX","-","192.168.0.0/24"]` and direct even when egress=privado
  (forced); rejects a bad target; `parse_output` on a sample `nmap -sn` XML →
  `live_host` with ip/hostname/mac/vendor; empty/garbage → `[]`.
- **Registration:** covered by the suite (Literal + dispatch).
- **Report:** `build_report_html` with a `live_host` row → "Live hosts" + the ip
  appears (extend `tests/test_report.py`).
- Frontend: `node --check` + GUI smoke (sweep the real subnet, hand off a host).

## Build / deploy

Single branch `feat/lan-sweep`. Build → `pentk test` → real sweep of the
server's subnet (confirms container↔LAN reach) → hand a host into Auto-recon →
ff-merge → prune.
