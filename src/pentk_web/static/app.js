// pentk minimal frontend.
const $ = (sel, root=document) => root.querySelector(sel);
const $$ = (sel, root=document) => Array.from(root.querySelectorAll(sel));

// --- tabs ----------------------------------------------------------------
function showTab(name) {
  $$("[data-pane]").forEach(p => p.classList.toggle("hidden", p.dataset.pane !== name));
  $$(".tab-btn").forEach(b => {
    b.classList.toggle("bg-slate-200", b.dataset.tab === name);
  });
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
    <div class="text-sm">Privado IP: <span class="font-mono">${escapeHtml(data.privado_ip ?? "—")}</span></div>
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
  // Also populate engagement dropdown on scan form.
  const sel = $("select[name=engagement_id]");
  sel.innerHTML = rows.map(e => `<option value="${e.id}">${escapeHtml(e.name)}</option>`).join("");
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
  const body = {
    engagement_id: parseInt(f.engagement_id.value, 10),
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
  if (!r.ok) { alert("Scan rejected: " + await r.text()); return; }
  const scan = await r.json();
  $("#cmd-preview").classList.remove("hidden");
  $("#cmd-preview").textContent = "$ " + scan.command;
  $("#scan-status").classList.remove("hidden");
  $("#scan-status").textContent = `Scan #${scan.id} ${scan.status} (egress: ${scan.egress})`;
  const out = $("#scan-output");
  out.classList.remove("hidden");
  out.textContent = "";
  attachWS(scan.id);
});

function attachWS(scanId) {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/scans/${scanId}`);
  const out = $("#scan-output");
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "done") {
      out.textContent += "\n[scan finished]\n";
      $("#scan-status").textContent += " — done";
      return;
    }
    out.textContent += msg.chunk + "\n";
    out.scrollTop = out.scrollHeight;
  };
  ws.onerror = () => out.textContent += "\n[ws error]\n";
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
}
