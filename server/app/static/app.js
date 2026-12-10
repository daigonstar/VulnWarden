"use strict";

const LABELS = {
  kev_patch_days: "Known-exploited patch deadline (days)",
  score_source_priority: "Score source priority (comma separated: distro, cna, nvd, osv)",
  feed_refresh_minutes: "Feed refresh interval (minutes)",
  stale_upgrade_days: "Flag Arch machines not fully upgraded for (days)",
  agent_interval_minutes: "Agent report interval (minutes)",
  label_scores: "Score for sources that only give a label",
  osv_ecosystems: "Extra OSV ecosystems (comma separated, e.g. Alpine, Rocky Linux)",
  ubuntu_releases: "Ubuntu releases to track (comma separated, e.g. 24.04, pro:20.04)",
  redhat_products: "Red Hat products to track (comma separated, e.g. enterprise_linux, rhel_eus)",
};
// An array, not an object: numeric-looking object keys would be reordered.
const DUE_COLUMNS = [["overdue", "Overdue"], ["7", "Within 7 days"], ["30", "8–30 days"], ["90", "31–90 days"], ["later", "Later"], ["none", "No deadline"]];
const PAGE_SIZE = 50;

const $ = (sel) => document.querySelector(sel);
let bandColours = {};
let page = 1;

async function api(path, options = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...options });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail));
  return body;
}

// Build an element; children may be strings or nodes. Text is never parsed as HTML.
function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "style") Object.assign(e.style, v);
    else if (k.startsWith("on")) e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...children.flat().filter((c) => c !== null && c !== undefined).map((c) => (c instanceof Node ? c : String(c))));
  return e;
}

const fmtDate = (d) => (d ? String(d).slice(0, 10) : "—");
const fmtScore = (s) => (s === null || s === undefined ? "—" : Number(s).toFixed(1));
const fmtEpss = (e) => (e === null || e === undefined ? "—" : `${(e * 100).toFixed(e < 0.01 ? 2 : 1)}%`);
const fmtWhen = (d) => (d ? new Date(d + "Z").toLocaleString() : "never");

function sevBadge(name) {
  const label = name || "Unscored";
  return el("span", { class: "badge", style: { background: bandColours[label] || "#6b7280" } }, label);
}

function status(msg, isError = false) {
  const s = $("#status");
  s.textContent = msg;
  s.className = isError ? "error" : "";
}

// ---------- routing ----------
function route() {
  const hash = location.hash.slice(1) || "overview";
  const [view, arg] = hash.split("/");
  document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== view));
  const navView = { detail: "vulns", device: "devices" }[view] || view;
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === navView));
  if (view === "overview") loadOverview();
  if (view === "vulns") loadVulns();
  if (view === "detail" && arg) loadDetail(decodeURIComponent(arg));
  if (view === "devices") loadDevices();
  if (view === "device" && arg) loadDevice(decodeURIComponent(arg));
  if (view === "settings") { loadBands(); loadGeneral(); loadFeeds(); }
}

function goToList(filters) {
  const form = $("#filters");
  form.reset();
  for (const [k, v] of Object.entries(filters)) {
    const input = form.elements[k];
    if (!input) continue;
    if (input.type === "checkbox") input.checked = Boolean(v);
    else input.value = v;
  }
  page = 1;
  location.hash = "#vulns";
  if (location.hash === "#vulns") loadVulns();
}

// ---------- overview ----------
function overviewScope() {
  const scope = $("#ov-scope").value;
  const days = $("#ov-days").value;
  const params = {};
  if (scope === "kev") params.kev = true;
  else if (scope === "devices") params.on_devices = true;
  else if (scope === "distro") params.ecosystem = "*";
  else if (scope) params.ecosystem = scope;
  if (days) params.published_days = days;
  return params;
}

async function loadOverview() {
  const scope = overviewScope();
  const [sum, feeds] = await Promise.all([api(`/api/vulns/summary?${new URLSearchParams(scope)}`), api("/api/feeds")]);
  sum.groups.forEach((g) => (bandColours[g.severity === "unscored" ? "Unscored" : g.severity] = g.colour));
  $("#ov-note").textContent = sum.last_sync
    ? `${sum.total.toLocaleString()} vulnerabilities in this view. Feeds last updated ${fmtWhen(sum.last_sync)}.`
    : "No feed has finished syncing yet. The first full download takes a while (NVD alone is about half an hour without an API key).";

  $("#sev-cards").replaceChildren(...sum.groups.filter((g) => g.total || g.severity !== "unscored").map((g) => {
    const sev = g.severity === "unscored" ? "unscored" : g.severity;
    return el("a", { class: "card", href: "#vulns", style: { borderColor: g.colour },
      onclick: (e) => { e.preventDefault(); goToList({ ...listScope(scope), severity: sev }); } },
      el("h3", {}, g.severity === "unscored" ? "Unscored" : g.severity),
      el("div", { class: "big" }, g.total.toLocaleString()),
      el("div", { class: "muted" }, g.patch_days !== null ? `patch within ${g.patch_days} days` : "no score from any source yet"),
      g.kev ? el("div", { class: "kev" }, `${g.kev.toLocaleString()} known exploited`) : null);
  }));

  const keys = DUE_COLUMNS.map(([k]) => k);
  const head = el("tr", {}, el("th", {}, "Severity"), DUE_COLUMNS.map(([, label]) => el("th", {}, label)));
  const rows = sum.groups.filter((g) => g.total).map((g) => {
    const sev = g.severity;
    return el("tr", {}, el("td", {}, sevBadge(sev === "unscored" ? null : sev)),
      keys.map((k) => el("td", { class: k === "overdue" && g.due[k] ? "hot" : "" },
        g.due[k] ? el("a", { href: "#vulns", onclick: (e) => { e.preventDefault(); goToList({ ...listScope(scope), severity: sev, due: k }); } }, g.due[k].toLocaleString()) : "·")));
  });
  const total = el("tr", { class: "total" }, el("td", {}, "Total"), keys.map((k) => el("td", {}, sum.due[k].toLocaleString())));
  $("#due-table").replaceChildren(el("thead", {}, head), el("tbody", {}, rows, total));

  $("#feed-summary").replaceChildren(el("tbody", {}, feeds.map((f) => el("tr", {},
    el("td", {}, el("a", { href: f.url, target: "_blank", rel: "noopener" }, f.title)),
    el("td", { class: "muted" }, f.enabled ? (f.running ? "syncing now…" : `updated ${fmtWhen(f.last_success)}`) : "disabled"),
    el("td", { class: "error" }, f.last_error ? "last run failed (see Settings)" : "")))));
}

function listScope(scope) {
  const out = {};
  if (scope.kev) out.kev = true;
  if (scope.on_devices) out.on_devices = true;
  if (scope.ecosystem) out.ecosystem = scope.ecosystem;
  if (scope.published_days) out.published_days = scope.published_days;
  return out;
}

// ---------- vulnerability list ----------
function listParams() {
  const form = $("#filters");
  const p = new URLSearchParams();
  for (const name of ["q", "severity", "due", "ecosystem", "published_days"]) {
    const v = form.elements[name].value.trim();
    if (v) p.set(name, v);
  }
  if (form.elements.kev.checked) p.set("kev", "true");
  if (form.elements.on_devices.checked) p.set("on_devices", "true");
  const [sort, order] = form.elements.sort.value.split(":");
  p.set("sort", sort);
  p.set("order", order);
  p.set("page", page);
  p.set("page_size", PAGE_SIZE);
  return p;
}

async function loadVulns() {
  const data = await api(`/api/vulns?${listParams()}`);
  const pages = Math.max(1, Math.ceil(data.total / PAGE_SIZE));
  $("#vuln-count").textContent = `${data.total.toLocaleString()} matching`;
  $("#page-info").textContent = `Page ${page} of ${pages.toLocaleString()}`;
  $("#prev").disabled = page <= 1;
  $("#next").disabled = page >= pages;
  const today = new Date().toISOString().slice(0, 10);
  $("#vuln-table tbody").replaceChildren(...data.items.map((v) => el("tr", {},
    el("td", {}, el("a", { href: `#detail/${encodeURIComponent(v.id)}` }, v.id), v.kev ? el("span", { class: "kev-tag", title: "Known exploited (CISA KEV)" }, "KEV") : null),
    el("td", {}, sevBadge(v.severity)),
    el("td", { title: v.score_source ? `from ${v.score_source}` : "" }, fmtScore(v.score)),
    el("td", {}, fmtEpss(v.epss)),
    el("td", {}, fmtDate(v.published)),
    el("td", { class: v.due_date && v.due_date < today ? "hot" : "" }, fmtDate(v.due_date)),
    el("td", { class: "summary" }, v.title || v.summary))));
}

// ---------- detail ----------
async function loadDetail(id) {
  const body = $("#detail-body");
  body.replaceChildren(el("p", { class: "muted" }, "Loading…"));
  let v;
  try { v = await api(`/api/vulns/${encodeURIComponent(id)}`); }
  catch (e) { body.replaceChildren(el("p", { class: "error" }, e.message)); return; }

  const facts = el("dl", { class: "facts" },
    el("dt", {}, "Severity"), el("dd", {}, sevBadge(v.severity), ` score ${fmtScore(v.score)}`, v.score_source ? el("span", { class: "muted" }, ` (from ${v.score_source})`) : ""),
    el("dt", {}, "Patch by"), el("dd", {}, fmtDate(v.due_date), v.patch_days !== null ? el("span", { class: "muted" }, ` (${v.patch_days} day window)`) : ""),
    el("dt", {}, "Published"), el("dd", {}, fmtDate(v.published)),
    el("dt", {}, "EPSS"), el("dd", {}, fmtEpss(v.epss), v.epss_percentile !== null ? el("span", { class: "muted" }, ` (percentile ${(v.epss_percentile * 100).toFixed(0)})`) : ""));

  const kev = v.kev ? el("div", { class: "callout" },
    el("strong", {}, "Known exploited (CISA KEV). "),
    `Added ${fmtDate(v.kev_added)}, CISA due date ${fmtDate(v.kev_due)}.`,
    v.kev_ransomware ? " Used in ransomware campaigns." : "",
    v.kev_action ? el("p", {}, v.kev_action) : null) : null;

  const scores = el("table", {},
    el("thead", {}, el("tr", {}, ["Source", "Kind", "CVSS", "Vector", "Label", "Score used"].map((h) => el("th", {}, h)))),
    el("tbody", {}, v.scores.map((s) => el("tr", { class: s.used ? "used" : "" },
      el("td", {}, s.source), el("td", {}, s.category), el("td", {}, s.base_score !== null ? `${s.base_score} (v${s.cvss_version})` : "—"),
      el("td", { class: "mono" }, s.vector || "—"), el("td", {}, s.label || "—"), el("td", {}, fmtScore(s.effective), s.used ? " ✓" : "")))));

  const fixes = v.affected.length ? el("table", {},
    el("thead", {}, el("tr", {}, ["Distro", "Package", "Status", "Fixed in", "How to fix"].map((h) => el("th", {}, h)))),
    el("tbody", {}, v.affected.map((a) => el("tr", {},
      el("td", {}, a.ecosystem), el("td", {}, a.package), el("td", {}, a.status), el("td", { class: "mono" }, a.fixed || "—"),
      el("td", {}, a.fix))))) : el("p", { class: "muted" }, "No distro has published package data for this one yet.");

  const onDevices = v.devices.length ? el("table", {},
    el("thead", {}, el("tr", {}, ["Device", "Package", "Installed", "Fixed in"].map((h) => el("th", {}, h)))),
    el("tbody", {}, v.devices.map((d) => el("tr", {},
      el("td", {}, el("a", { href: `#device/${d.device_id}` }, d.hostname)), el("td", {}, d.package),
      el("td", { class: "mono" }, d.installed), el("td", { class: "mono" }, d.fixed || (d.status === "wontfix" ? "won't fix" : "no fix yet")))))) : null;

  const refs = el("ul", { class: "refs" }, v.references.map((r) => el("li", {}, el("a", { href: r, target: "_blank", rel: "noopener noreferrer" }, r))));

  body.replaceChildren(...[
    el("h2", {}, v.id, v.kev ? el("span", { class: "kev-tag" }, "KEV") : null),
    v.title ? el("p", {}, el("strong", {}, v.title)) : null,
    facts, kev,
    onDevices ? el("div", { class: "callout" }, el("strong", {}, `Found on ${new Set(v.devices.map((d) => d.device_id)).size} of your devices.`)) : null,
    el("p", { class: "desc" }, v.description || "No description yet."),
    onDevices ? el("h3", {}, "On your devices") : null, onDevices,
    el("h3", {}, "Scores by source"), scores,
    el("h3", {}, "Affected packages and fixes"), fixes,
    v.references.length ? el("h3", {}, "References") : null, v.references.length ? refs : null,
  ].filter(Boolean));
}

// ---------- settings ----------
function bandRow(b = { name: "", min_score: 0, max_score: 0, patch_days: 30, colour: "#6b7280" }) {
  const tr = el("tr", {},
    el("td", {}, el("input", { name: "name", required: true })),
    el("td", {}, el("input", { name: "min_score", type: "number", step: "0.1", min: "0", max: "10" })),
    el("td", {}, el("input", { name: "max_score", type: "number", step: "0.1", min: "0", max: "10" })),
    el("td", {}, el("input", { name: "patch_days", type: "number", min: "0" })),
    el("td", {}, el("input", { name: "colour", type: "color" })),
    el("td", {}, el("button", { type: "button", onclick: () => tr.remove() }, "Remove")));
  for (const k of ["name", "min_score", "max_score", "patch_days", "colour"]) tr.querySelector(`[name=${k}]`).value = b[k];
  return tr;
}

async function loadBands() {
  const bands = await api("/api/severity-bands");
  bands.forEach((b) => (bandColours[b.name] = b.colour));
  $("#bands tbody").replaceChildren(...bands.map(bandRow));
  const sel = $("#filters").elements.severity;
  const current = sel.value;
  sel.replaceChildren(el("option", { value: "" }, "Any severity"), ...bands.map((b) => el("option", { value: b.name }, b.name)), el("option", { value: "unscored" }, "Unscored"));
  sel.value = current;
}

async function saveBands() {
  const bands = [...$("#bands tbody").rows].map((tr, i) => ({
    name: tr.querySelector("[name=name]").value.trim(),
    min_score: Number(tr.querySelector("[name=min_score]").value),
    max_score: Number(tr.querySelector("[name=max_score]").value),
    patch_days: Number(tr.querySelector("[name=patch_days]").value),
    colour: tr.querySelector("[name=colour]").value,
    rank: i + 1,
  }));
  try {
    await api("/api/severity-bands", { method: "PUT", body: JSON.stringify(bands) });
    status("Bands saved. Severities and deadlines are being recalculated.");
    loadBands();
  } catch (e) { status(e.message, true); }
}

async function saveSetting(key, value, label) {
  try {
    await api(`/api/settings/${key}`, { method: "PUT", body: JSON.stringify(value) });
    status(`Saved ${label}.`);
  } catch (e) { status(e.message, true); }
}

async function loadGeneral() {
  const settings = await api("/api/settings");
  const form = $("#general");
  form.replaceChildren();
  for (const [key, value] of Object.entries(settings)) {
    const label = LABELS[key] || key;
    let input;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      // Small key/number maps (label_scores) get one number box per key.
      input = el("div", { class: "kv" }, Object.entries(value).map(([k, n]) => {
        const box = el("input", { type: "number", step: "0.1", min: "0", max: "10", "data-key": k });
        box.value = n;
        return el("label", { class: "inline" }, k, box);
      }));
      input.onchange = () => {
        const next = {};
        input.querySelectorAll("input").forEach((b) => (next[b.dataset.key] = Number(b.value)));
        saveSetting(key, next, label);
      };
    } else {
      input = el("input");
      input.value = Array.isArray(value) ? value.join(", ") : value;
      input.onchange = () => saveSetting(key, Array.isArray(value)
        ? input.value.split(",").map((s) => s.trim()).filter(Boolean)
        : Number(input.value), label);
    }
    form.append(el("label", {}, el("span", {}, label), input));
  }
}

async function loadFeeds() {
  const feeds = await api("/api/feeds");
  $("#feeds tbody").replaceChildren(...feeds.map((f) => {
    const toggle = el("input", { type: "checkbox" });
    toggle.checked = f.enabled;
    toggle.onchange = async () => {
      try { await api(`/api/feeds/${f.source}`, { method: "PUT", body: JSON.stringify({ enabled: toggle.checked }) }); status(`${f.title} ${toggle.checked ? "enabled" : "disabled"}.`); }
      catch (e) { status(e.message, true); }
    };
    const sync = el("button", { type: "button", onclick: async () => {
      try { await api(`/api/feeds/${f.source}/sync`, { method: "POST" }); status(`${f.title} queued for sync.`); setTimeout(loadFeeds, 3000); }
      catch (e) { status(e.message, true); }
    } }, "Sync now");
    return el("tr", {},
      el("td", {}, el("a", { href: f.url, target: "_blank", rel: "noopener" }, f.title)),
      el("td", {}, toggle),
      el("td", {}, fmtWhen(f.last_success)),
      el("td", {}, f.last_count !== null ? f.last_count.toLocaleString() : "—"),
      el("td", { class: f.last_error ? "error" : "muted", title: f.last_error || "" }, f.running ? "syncing…" : f.last_error ? `failed: ${f.last_error.slice(0, 80)}` : "ok"),
      el("td", {}, sync));
  }));
}

// ---------- devices ----------
let agentInfo = null;

async function copyButton(text) {
  const b = el("button", { type: "button" }, "Copy");
  b.onclick = async () => {
    try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; }
    catch { b.textContent = "Select and copy"; }
    setTimeout(() => (b.textContent = "Copy"), 2000);
  };
  return b;
}

function cmdBlock(text) {
  const row = el("div", { class: "cmd-row" }, el("pre", { class: "cmd" }, text));
  copyButton(text).then((b) => row.append(b));
  return row;
}

function sevBadges(bySeverity, bands) {
  const order = [...bands.map((b) => b.name), "unscored"];
  return el("span", { class: "sevs" }, order.filter((s) => bySeverity[s]).map((s) =>
    el("span", { class: "badge", title: s, style: { background: bandColours[s === "unscored" ? "Unscored" : s] || "#6b7280" } }, `${bySeverity[s]} ${s}`)));
}

function deviceTags(d) {
  return [
    d.revoked ? el("span", { class: "tag bad" }, "revoked") : null,
    !d.revoked && d.stale ? el("span", { class: "tag warn", title: "Missed two check-ins" }, "not reporting") : null,
    d.reboot_required ? el("span", { class: "tag warn" }, "reboot needed") : null,
    d.upgrade_stale ? el("span", { class: "tag warn", title: `Last full upgrade ${fmtDate(d.last_full_upgrade)}` }, "not upgraded recently") : null,
    d.last_seen && !d.has_data ? el("span", { class: "tag", title: "No vulnerability feed covers this OS yet" }, "no data for this OS") : null,
  ];
}

async function loadDevices() {
  if (!agentInfo) agentInfo = await api("/api/agent-info");
  const form = $("#token-form");
  if (!form.elements.server_url.value) form.elements.server_url.value = `https://${location.hostname}:${agentInfo.port}`;
  const data = await api("/api/devices");
  data.bands.forEach((b) => (bandColours[b.name] = b.colour));
  $("#dev-note").textContent = data.devices.length
    ? `${data.devices.length} device${data.devices.length === 1 ? "" : "s"}. Agents report every ${data.interval_minutes} minutes (change it in Settings).`
    : "No devices yet. Click Add device to install the agent on one.";
  if (!data.devices.length) $("#enrol-panel").hidden = false;
  $("#device-table tbody").replaceChildren(...data.devices.map((d) => el("tr", { class: d.revoked ? "muted" : "" },
    el("td", {}, el("a", { href: `#device/${d.id}` }, d.hostname)),
    el("td", {}, d.os_name || d.os_id || "—"),
    el("td", { class: d.stale && !d.revoked ? "hot" : "" }, d.last_seen ? fmtWhen(d.last_seen) : "never"),
    el("td", {}, d.findings.total ? sevBadges(d.findings.by_severity, data.bands) : el("span", { class: "muted" }, d.last_seen ? "none found" : "—")),
    el("td", { class: d.findings.overdue ? "hot" : "" }, d.findings.overdue || "·"),
    el("td", {}, d.findings.fixable || "·"),
    el("td", {}, deviceTags(d)))));
  loadTokens();
}

async function loadTokens() {
  const tokens = await api("/api/enrolment-tokens");
  $("#tokens tbody").replaceChildren(...(tokens.length ? tokens.map((t) => el("tr", {},
    el("td", {}, t.label || el("span", { class: "muted" }, "—")),
    el("td", {}, fmtWhen(t.created_at)),
    el("td", {}, fmtWhen(t.expires_at)),
    el("td", {}, `${t.uses} of ${t.max_uses}`),
    el("td", {}, el("button", { type: "button", onclick: async () => { await api(`/api/enrolment-tokens/${t.id}`, { method: "DELETE" }); loadTokens(); } }, "Delete")))) :
    [el("tr", {}, el("td", { colspan: 5, class: "muted" }, "No active tokens."))]));
}

async function createToken(e) {
  e.preventDefault();
  const f = e.target.elements;
  const out = $("#enrol-result");
  try {
    const t = await api("/api/enrolment-tokens", { method: "POST", body: JSON.stringify({
      label: f.label.value.trim() || null, hours: Number(f.hours.value), max_uses: Number(f.max_uses.value),
      server_url: f.server_url.value.trim().replace(/\/$/, "") }) });
    const missing = ["x86_64", "aarch64"].filter((a) => !agentInfo.binaries.includes(a));
    out.replaceChildren(...[
      el("p", {}, el("strong", {}, "Run this on the device"), ` (as a user who can sudo). The token works for ${t.max_uses} device${t.max_uses === 1 ? "" : "s"} until ${fmtWhen(t.expires_at)} and is not shown again.`),
      cmdBlock(t.install_command),
      el("p", { class: "muted" }, "Needs curl (on Alpine: apk add curl). The pinned key makes curl and the agent refuse any server but this one."),
      missing.length ? el("p", { class: "error" }, `This server image has no agent build for ${missing.join(", ")}.`) : null,
      el("details", {}, el("summary", {}, "Already installed the agent another way (e.g. the Arch PKGBUILD)?"), cmdBlock(t.enrol_command))].filter(Boolean));
    loadTokens();
  } catch (err) { out.replaceChildren(el("p", { class: "error" }, err.message)); }
}

async function loadDevice(id) {
  const body = $("#device-body");
  body.replaceChildren(el("p", { class: "muted" }, "Loading…"));
  let d;
  try { d = await api(`/api/devices/${encodeURIComponent(id)}`); }
  catch (e) { body.replaceChildren(el("p", { class: "error" }, e.message)); return; }
  const today = new Date().toISOString().slice(0, 10);

  const facts = el("dl", { class: "facts" },
    el("dt", {}, "OS"), el("dd", {}, d.os_name || d.os_id || "—", d.ubuntu_pro ? " (Ubuntu Pro)" : ""),
    el("dt", {}, "Kernel"), el("dd", {}, d.kernel || "—", d.arch ? el("span", { class: "muted" }, ` (${d.arch})`) : ""),
    el("dt", {}, "Packages"), el("dd", {}, d.package_count ?? "—", d.pkg_format ? el("span", { class: "muted" }, ` (${d.pkg_format})`) : ""),
    el("dt", {}, "Last report"), el("dd", {}, fmtWhen(d.last_seen), d.last_ip ? el("span", { class: "muted" }, ` from ${d.last_ip}`) : ""),
    d.pkg_format === "pacman" ? el("dt", {}, "Last full upgrade") : null,
    d.pkg_format === "pacman" ? el("dd", {}, d.last_full_upgrade ? fmtWhen(d.last_full_upgrade) : "not found in pacman.log") : null,
    el("dt", {}, "Agent"), el("dd", {}, d.agent_version || "—", el("span", { class: "muted" }, ` enrolled ${fmtDate(d.enrolled_at)}`)),
    el("dt", {}, "Data used"), el("dd", {}, d.ecosystems.length ? d.ecosystems.join(", ") : "none: no feed covers this OS yet"));

  const fixes = d.fix_commands.length ? [el("h3", {}, "How to fix"),
    el("p", { class: "muted" }, "Run on the device. This fixes everything that has a fix; see the table for the rest."),
    ...d.fix_commands.map((c) => cmdBlock(c.command)),
    d.reboot_required ? el("p", {}, "This device also needs a reboot to finish an earlier upgrade.") : null] : [];

  const table = d.findings.length ? el("table", {},
    el("thead", {}, el("tr", {}, ["ID", "Severity", "Score", "Patch by", "Package", "Installed", "Fixed in"].map((h) => el("th", {}, h)))),
    el("tbody", {}, d.findings.map((f) => el("tr", {},
      el("td", {}, el("a", { href: `#detail/${encodeURIComponent(f.vuln_id)}` }, f.vuln_id), f.kev ? el("span", { class: "kev-tag" }, "KEV") : null),
      el("td", {}, sevBadge(f.severity)), el("td", {}, fmtScore(f.score)),
      el("td", { class: f.due_date && f.due_date < today ? "hot" : "" }, fmtDate(f.due_date)),
      el("td", { title: f.affected_package !== f.package ? `listed under ${f.affected_package}` : "" }, f.package),
      el("td", { class: "mono" }, f.installed),
      el("td", { class: "mono", title: f.fix }, f.fixed || (f.status === "wontfix" ? "won't fix" : "no fix yet")))))) :
    el("p", { class: "muted" }, d.last_seen ? "No known vulnerabilities in the installed packages." : "Waiting for the first report.");

  const revoke = el("button", { type: "button", class: "danger", hidden: d.revoked, onclick: async () => {
    if (!confirm(`Revoke ${d.hostname}? Its agent will be refused until it is enrolled again.`)) return;
    await api(`/api/devices/${d.id}/revoke`, { method: "POST" }); loadDevice(d.id);
  } }, "Revoke");
  const del = el("button", { type: "button", class: "danger", onclick: async () => {
    if (!confirm(`Delete ${d.hostname} and its history?`)) return;
    await api(`/api/devices/${d.id}`, { method: "DELETE" }); location.hash = "#devices";
  } }, "Delete");
  const pkgs = el("details", {}, el("summary", {}, "Installed packages"));
  pkgs.ontoggle = async () => {
    if (!pkgs.open || pkgs.dataset.loaded) return;
    pkgs.dataset.loaded = "1";
    const list = await api(`/api/devices/${d.id}/packages`);
    pkgs.append(el("table", {}, el("tbody", {}, list.map((p) => el("tr", {}, el("td", {}, p.name), el("td", { class: "mono" }, p.version), el("td", { class: "muted" }, p.source && p.source !== p.name ? `from ${p.source}` : ""))))));
  };

  body.replaceChildren(...[
    el("h2", {}, d.hostname, " ", ...deviceTags(d)),
    facts, ...fixes,
    el("h3", {}, `Vulnerabilities (${new Set(d.findings.map((f) => f.vuln_id)).size})`), table,
    pkgs,
    el("div", { class: "actions" }, revoke, del),
  ].filter(Boolean));
}

// ---------- wiring ----------
let debounce;
$("#filters").addEventListener("input", () => { clearTimeout(debounce); debounce = setTimeout(() => { page = 1; loadVulns(); }, 300); });
$("#filters").addEventListener("submit", (e) => e.preventDefault());
$("#prev").onclick = () => { page = Math.max(1, page - 1); loadVulns(); };
$("#next").onclick = () => { page += 1; loadVulns(); };
$("#ov-scope").onchange = loadOverview;
$("#ov-days").onchange = loadOverview;
$("#add-device").onclick = () => { $("#enrol-panel").hidden = !$("#enrol-panel").hidden; };
$("#token-form").addEventListener("submit", createToken);
$("#add-band").onclick = () => $("#bands tbody").append(bandRow());
$("#save-bands").onclick = saveBands;
window.addEventListener("hashchange", route);

api("/api/health").then((h) => ($("#version").textContent = `v${h.version}`));
api("/api/ecosystems").then((names) => $("#ecosystems").replaceChildren(...names.map((n) => el("option", { value: n }))));
loadBands().then(route);
