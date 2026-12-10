"use strict";

const LABELS = {
  kev_patch_days: "Known-exploited patch deadline (days)",
  score_source_priority: "Score source priority (comma separated)",
  feed_refresh_minutes: "Feed refresh interval (minutes)",
  stale_upgrade_days: "Flag rolling-release machines not upgraded for (days)",
};

const $ = (sel) => document.querySelector(sel);

async function api(path, options = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...options });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail));
  return body;
}

function status(msg, isError = false) {
  const el = $("#status");
  el.textContent = msg;
  el.className = isError ? "error" : "";
}

function show(view) {
  document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== view));
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === view));
}

function bandRow(b = { name: "", min_score: 0, max_score: 0, patch_days: 30, colour: "#6b7280" }) {
  const tr = document.createElement("tr");
  tr.innerHTML = `
    <td><input name="name" required></td>
    <td><input name="min_score" type="number" step="0.1" min="0" max="10"></td>
    <td><input name="max_score" type="number" step="0.1" min="0" max="10"></td>
    <td><input name="patch_days" type="number" min="0"></td>
    <td><input name="colour" type="color"></td>
    <td><button type="button" class="remove">Remove</button></td>`;
  for (const k of ["name", "min_score", "max_score", "patch_days", "colour"]) tr.querySelector(`[name=${k}]`).value = b[k];
  tr.querySelector(".remove").onclick = () => tr.remove();
  return tr;
}

function renderCards(bands) {
  const box = $("#band-cards");
  box.replaceChildren(...bands.map((b) => {
    const d = document.createElement("div");
    d.className = "card";
    d.style.borderColor = b.colour;
    const h = document.createElement("h3");
    h.textContent = b.name;
    const p = document.createElement("div");
    p.className = "muted";
    p.textContent = `Score ${b.min_score}–${b.max_score} · patch within ${b.patch_days} days`;
    d.append(h, p);
    return d;
  }));
}

async function loadBands() {
  const bands = await api("/api/severity-bands");
  $("#bands tbody").replaceChildren(...bands.map(bandRow));
  renderCards(bands);
}

async function saveBands() {
  const rows = [...$("#bands tbody").rows];
  const bands = rows.map((tr, i) => ({
    name: tr.querySelector("[name=name]").value.trim(),
    min_score: Number(tr.querySelector("[name=min_score]").value),
    max_score: Number(tr.querySelector("[name=max_score]").value),
    patch_days: Number(tr.querySelector("[name=patch_days]").value),
    colour: tr.querySelector("[name=colour]").value,
    rank: i + 1,
  }));
  try {
    renderCards(await api("/api/severity-bands", { method: "PUT", body: JSON.stringify(bands) }));
    status("Bands saved.");
  } catch (e) { status(e.message, true); }
}

async function loadGeneral() {
  const settings = await api("/api/settings");
  const form = $("#general");
  form.replaceChildren();
  for (const [key, value] of Object.entries(settings)) {
    const label = document.createElement("label");
    const span = document.createElement("span");
    span.textContent = LABELS[key] || key;
    const input = document.createElement("input");
    input.value = Array.isArray(value) ? value.join(", ") : value;
    input.onchange = async () => {
      const v = Array.isArray(value) ? input.value.split(",").map((s) => s.trim()).filter(Boolean) : Number(input.value);
      try { await api(`/api/settings/${key}`, { method: "PUT", body: JSON.stringify(v) }); status(`Saved ${span.textContent}.`); }
      catch (e) { status(e.message, true); }
    };
    label.append(span, input);
    form.append(label);
  }
}

window.addEventListener("hashchange", () => show(location.hash.slice(1) || "overview"));
$("#add-band").onclick = () => $("#bands tbody").append(bandRow());
$("#save-bands").onclick = saveBands;
show(location.hash.slice(1) || "overview");
api("/api/health").then((h) => ($("#version").textContent = `v${h.version}`));
loadBands();
loadGeneral();
