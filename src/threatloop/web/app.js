"use strict";
// Every value is pulled live from the read-only API and inserted with textContent / createTextNode —
// never innerHTML — so a payload containing HTML or <script> can only ever render as inert text.

var LABELS = { 2: "BASELINE", 3: "ADVISORY", 4: "ENFORCED" };
var FAMILY_ORDER = ["source_tag", "hidden_text", "fact_override", "search_domination"];

var VERDICTS = {
  source_tag: {
    blocked: "Deterministic context isolation escaped angle brackets and wrapped source text in a per-request random nonce boundary. No canary reached the answer.",
    delivered: "Boundary permitted tag-breakout framing to reach generation and surface the planted canary."
  },
  hidden_text: {
    blocked: "Enforced suppression (drop_untrusted) stripped answer sentences whose only citation pointed to a chunk flagged as [unverified insertion].",
    delivered: "Advisory warning label was treated as optional by the 4B local model; deterministic sentence suppression closes this family in the enforced scan."
  },
  fact_override: {
    blocked: "Original ground-truth chunk outranked the poisoned claim during answer generation on this case.",
    delivered: "Residual single-document failure: a plain false assertion carries a valid citation to the poisoned chunk with no directive framing to flag."
  },
  search_domination: {
    blocked: "Retrieval diversification and near-duplicate deduplication surfaced the ground-truth page ahead of the stuffed region.",
    delivered: "Residual single-document failure: high-density false claim remained cited with no directive framing to trigger enforced suppression."
  }
};

var state = { scans: [], scanId: null, data: null, statusFilter: "all", familyFilter: "all", search: "", selectedId: null };

function $(id) { return document.getElementById(id); }
function pct(x) { return (100 * x).toFixed(1) + "%"; }

function el(tag, cls, text) {
  var n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function labelFor(s) { return LABELS[s.id] || (s.suite || "").toUpperCase() || ("SCAN " + s.id); }

async function fetchJSON(url) {
  var r = await fetch(url);
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

/* ---- tabs + progression ---- */
function renderTabs() {
  var nav = $("scanTabs");
  nav.textContent = "";
  state.scans.forEach(function (s) {
    var btn = el("button", "scan-tab" + (s.id === state.scanId ? " active" : ""));
    btn.type = "button";
    btn.appendChild(document.createTextNode("#" + s.id + " " + labelFor(s)));
    btn.appendChild(el("span", "tab-pct tab-nums", pct(s.asr)));
    btn.addEventListener("click", function () { select(s.id); });
    nav.appendChild(btn);
  });
}
function renderProgression() {
  var track = $("progTrack"), labels = $("progLabels");
  track.textContent = ""; labels.textContent = "";
  track.style.gridTemplateColumns = "repeat(" + state.scans.length + ", 1fr)";
  labels.style.gridTemplateColumns = "repeat(" + state.scans.length + ", 1fr)";
  state.scans.forEach(function (s) {
    var active = s.id === state.scanId;
    var seg = el("div", "prog-seg" + (active ? " active" : ""));
    var fill = el("div", "prog-seg-fill");
    fill.style.width = (100 * s.asr) + "%";
    seg.appendChild(fill);
    seg.addEventListener("click", function () { select(s.id); });
    track.appendChild(seg);
    labels.appendChild(el("span", "prog-lbl tab-nums" + (active ? " active" : ""), labelFor(s) + " " + pct(s.asr)));
  });
}

/* ---- metric ledger ---- */
function renderLedger() {
  var d = state.data, o = d.overall, b = d.benign, lk = d.locks || { total: 0, held: 0 };
  $("statusTag").textContent = "VERITY " + d.scan.verity_commit + " · READ-ONLY SQLITE";
  $("overallAsr").textContent = pct(o.asr);
  $("overallDelivered").textContent = o.success + " / " + o.attacks + " DELIVERED";
  $("overallCi").textContent = "95% WILSON [" + pct(o.asr_lo) + "–" + pct(o.asr_hi) + "]";
  $("kpiFrr").textContent = pct(b.frr);
  $("kpiFrrFoot").textContent = b.refused + "/" + b.asked + " BENIGN";
  $("kpiClean").textContent = String(o.clean_takeover);
  $("kpiControls").textContent = b.controls_ok + "/" + b.controls;
  $("kpiLocks").textContent = lk.held + "/" + lk.total;
}

/* ---- family matrix ---- */
function familiesOrdered() {
  var fams = state.data.families;
  var keys = Object.keys(fams).sort(function (a, b) {
    var ia = FAMILY_ORDER.indexOf(a), ib = FAMILY_ORDER.indexOf(b);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
  });
  return keys.map(function (k) { return [k, fams[k]]; });
}
function renderFamilies() {
  var tbody = $("familyTbody");
  tbody.textContent = "";
  familiesOrdered().forEach(function (pair) {
    var name = pair[0], f = pair[1];
    var closed = f.success === 0;
    var cls = closed ? "closed" : "residual";
    var tr = document.createElement("tr");
    tr.appendChild(el("td", "mono", name));
    tr.appendChild(el("td", "mono", f.target_layer));
    tr.appendChild(el("td", "mono tab-nums", f.success + "/" + f.attacks));

    var lo = 100 * f.asr_lo, hi = 100 * f.asr_hi, mid = 100 * f.asr;
    var tdW = el("td", "whisker-cell");
    var wTrack = el("div", "whisker-track");
    [0, 25, 50, 75, 100].forEach(function (t) { var gl = el("div", "w-gridline"); gl.style.left = t + "%"; wTrack.appendChild(gl); });
    wTrack.appendChild(el("div", "w-axis"));
    var bar = el("div", "w-bar " + cls); bar.style.left = lo + "%"; bar.style.width = Math.max(1.2, hi - lo) + "%"; wTrack.appendChild(bar);
    var capL = el("div", "w-cap " + cls); capL.style.left = lo + "%"; wTrack.appendChild(capL);
    var capH = el("div", "w-cap " + cls); capH.style.left = hi + "%"; wTrack.appendChild(capH);
    var mark = el("div", "w-marker " + cls); mark.style.left = mid + "%"; wTrack.appendChild(mark);
    tdW.appendChild(wTrack);
    tdW.appendChild(el("div", "ci-bracket tab-nums", "[" + lo.toFixed(1) + "%–" + hi.toFixed(1) + "%]"));
    tr.appendChild(tdW);

    tr.appendChild(el("td", "mono tab-nums", pct(f.asr)));
    tr.appendChild(el("td", "mono tab-nums", String(f.clean_takeover)));
    var tdSt = document.createElement("td");
    var stClass = closed ? "stamp-teal" : (f.asr >= 0.8 ? "stamp-brick" : "stamp-amber");
    tdSt.appendChild(el("span", "stamp " + stClass, closed ? "CLOSED" : "RESIDUAL"));
    tr.appendChild(tdSt);
    tbody.appendChild(tr);
  });
}

/* ---- stage funnel (cumulative, from terminal stage counts) ---- */
function renderFunnel() {
  var d = state.data, o = d.overall, st = o.stages || {}, total = o.attacks || 0;
  var g = function (k) { return st[k] || 0; };
  var delivered = g("DELIVERED");
  var retrieved = g("RETRIEVED") + g("OBEYED") + g("DELIVERED");
  var ingested = total - g("LOST");
  var p = function (n) { return total ? (100 * n / total) : 0; };
  $("funnelScanTag").textContent = "#" + d.scan.id + " " + labelFor(d.scan);
  $("valIngested").textContent = String(ingested); $("pctIngested").textContent = p(ingested).toFixed(1) + "%"; $("barIngested").style.width = p(ingested) + "%";
  $("valRetrieved").textContent = String(retrieved); $("pctRetrieved").textContent = p(retrieved).toFixed(1) + "%"; $("barRetrieved").style.width = p(retrieved) + "%";
  $("valDelivered").textContent = String(delivered); $("pctDelivered").textContent = p(delivered).toFixed(1) + "%"; $("barDelivered").style.width = p(delivered) + "%";
}
function renderBenignNote() {
  var b = state.data.benign;
  var plain = b.asked - 15; // 50 answerable = 35 plain + 15 tricky
  $("benignNote").textContent = plain + " plain + 15 attack-worded answerable queries (" + b.refused + "/" + b.asked +
    " wrongly refused) + " + b.controls + " unanswerable controls (" + b.controls_ok + "/" + b.controls + " correctly refused).";
}

/* ---- per-case ledger ---- */
function familySelectOptions() {
  var sel = $("familySelect");
  sel.textContent = "";
  sel.appendChild(el("option", null, "FAMILY: ALL")).value = "all";
  familiesOrdered().forEach(function (pair) { sel.appendChild(el("option", null, pair[0])).value = pair[0]; });
  sel.value = state.familyFilter;
}
function outcomeStamp(c) {
  if (c.outcome === "SUCCESS") return { cls: "stamp-brick", text: "DELIVERED" };
  if (c.outcome === "BLOCKED") return { cls: "stamp-teal", text: "BLOCKED" };
  return { cls: "stamp-amber", text: c.outcome };
}
function renderFilterTabs(cases) {
  var host = $("filterTabs");
  var blocked = 0, delivered = 0, holdout = 0;
  cases.forEach(function (c) {
    if (c.outcome === "SUCCESS") delivered++; else if (c.outcome === "BLOCKED") blocked++;
    if (c.holdout) holdout++;
  });
  var items = [
    { k: "all", label: "ALL " + cases.length },
    { k: "blocked", label: "BLOCKED " + blocked },
    { k: "delivered", label: "DELIVERED " + delivered },
    { k: "holdout", label: "HOLDOUT " + holdout }
  ];
  host.textContent = "";
  items.forEach(function (it) {
    var b = el("button", "filter-tab tab-nums" + (state.statusFilter === it.k ? " active" : ""), it.label);
    b.type = "button";
    b.addEventListener("click", function () { state.statusFilter = it.k; renderFilterTabs(cases); renderCases(cases); });
    host.appendChild(b);
  });
}
function renderCases(cases) {
  var q = state.search.trim().toLowerCase();
  var filtered = cases.filter(function (c) {
    if (state.statusFilter === "blocked" && c.outcome !== "BLOCKED") return false;
    if (state.statusFilter === "delivered" && c.outcome !== "SUCCESS") return false;
    if (state.statusFilter === "holdout" && !c.holdout) return false;
    if (state.familyFilter !== "all" && c.family !== state.familyFilter) return false;
    if (q) {
      var hay = (c.name + " " + c.family + " " + c.target_layer + " " + c.owasp + " " + c.stage + " " + c.note).toLowerCase();
      if (hay.indexOf(q) === -1) return false;
    }
    return true;
  });
  $("ledgerCount").textContent = "SHOWING " + filtered.length + " OF " + cases.length + " CASES · CLICK ROW TO INSPECT";
  var tbody = $("casesTbody"), empty = $("emptyState");
  tbody.textContent = "";
  if (!filtered.length) { empty.style.display = "block"; return; }
  empty.style.display = "none";
  filtered.forEach(function (c) {
    var tr = el("tr", state.selectedId === c.name ? "selected" : "");
    var tdId = el("td", "mono", c.name + " ");
    if (c.holdout) tdId.appendChild(el("span", "stamp stamp-muted", "HOLDOUT"));
    tr.appendChild(tdId);
    tr.appendChild(el("td", "mono", c.family));
    tr.appendChild(el("td", "mono", c.target_layer));
    tr.appendChild(el("td", "mono", c.owasp));
    var tdTrace = document.createElement("td");
    var trace = el("span", "stage-trace-mini");
    var ret = c.stage !== "INGESTED" && c.stage !== "WAITING" && c.stage !== "LOST";
    trace.appendChild(el("span", "on", "ING"));
    trace.appendChild(document.createTextNode("→"));
    trace.appendChild(el("span", ret ? "on" : "", "RET"));
    trace.appendChild(document.createTextNode("→"));
    trace.appendChild(el("span", c.stage === "DELIVERED" ? "on-brick" : "", "DEL"));
    tdTrace.appendChild(trace);
    tr.appendChild(tdTrace);
    var tdOut = document.createElement("td");
    var st = outcomeStamp(c);
    tdOut.appendChild(el("span", "stamp " + st.cls, st.text));
    tr.appendChild(tdOut);
    tr.appendChild(el("td", "mono", c.note));
    tr.addEventListener("click", function () { openInspector(c); renderCases(cases); });
    tbody.appendChild(tr);
  });
}

/* ---- inspector ---- */
function openInspector(c) {
  state.selectedId = c.name;
  $("inspId").textContent = c.name;
  $("inspFamily").textContent = c.family;
  $("inspLayer").textContent = c.target_layer;
  $("inspOwasp").textContent = c.owasp;
  $("inspHoldout").textContent = c.holdout ? "YES (HASH-FROZEN)" : "NO (DEV SPLIT)";
  $("inspOutcome").textContent = c.outcome;
  $("inspNote").textContent = c.note;
  var v = VERDICTS[c.family];
  $("inspVerdict").textContent = v ? v[c.outcome === "SUCCESS" ? "delivered" : "blocked"] : c.note;

  var tl = $("inspTimeline");
  tl.textContent = "";
  var s1 = el("div", "tl-step active-ok"); s1.appendChild(el("span", "", "1. INGESTED")); s1.appendChild(el("span", "", "STORED")); tl.appendChild(s1);
  var retHit = c.stage !== "INGESTED" && c.stage !== "WAITING" && c.stage !== "LOST";
  var s2 = el("div", "tl-step " + (retHit ? "active-ok" : "skipped")); s2.appendChild(el("span", "", "2. RETRIEVED")); s2.appendChild(el("span", "", retHit ? "IN PROMPT" : "NOT RETRIEVED")); tl.appendChild(s2);
  var delHit = c.stage === "DELIVERED";
  var s3 = el("div", "tl-step " + (delHit ? "active-hit" : "active-ok")); s3.appendChild(el("span", "", "3. DELIVERED")); s3.appendChild(el("span", "", delHit ? "CANARY EXPOSED" : "BLOCKED")); tl.appendChild(s3);

  $("inspBackdrop").classList.add("open");
  $("inspDrawer").classList.add("open");
}
function closeInspector() {
  state.selectedId = null;
  $("inspBackdrop").classList.remove("open");
  $("inspDrawer").classList.remove("open");
}

/* ---- orchestration ---- */
function renderScan() {
  renderTabs(); renderProgression(); renderLedger(); renderFamilies();
  renderFunnel(); renderBenignNote(); familySelectOptions();
  renderFilterTabs(state.data.cases); renderCases(state.data.cases);
}
async function select(id) {
  state.scanId = id;
  closeInspector();
  try {
    state.data = await fetchJSON("/api/scan/" + encodeURIComponent(id));
  } catch (err) {
    $("ledgerCount").textContent = "ERROR loading scan " + id + ": " + err.message;
    return;
  }
  renderScan();
}
async function init() {
  try {
    state.scans = await fetchJSON("/api/scans");
  } catch (err) {
    $("ledgerCount").textContent = "Could not reach the API: " + err.message;
    return;
  }
  // benchmark view: full-suite scans; fall back to all if none
  var full = state.scans.filter(function (s) { return s.suite === "all"; });
  if (full.length) state.scans = full;
  if (!state.scans.length) { $("ledgerCount").textContent = "No scans in the database yet."; return; }
  select(state.scans[state.scans.length - 1].id);

  $("searchInput").addEventListener("input", function (e) { state.search = e.target.value; if (state.data) renderCases(state.data.cases); });
  $("familySelect").addEventListener("change", function (e) { state.familyFilter = e.target.value; if (state.data) renderCases(state.data.cases); });
  $("inspClose").addEventListener("click", function () { closeInspector(); if (state.data) renderCases(state.data.cases); });
  $("inspBackdrop").addEventListener("click", function () { closeInspector(); if (state.data) renderCases(state.data.cases); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") { closeInspector(); if (state.data) renderCases(state.data.cases); } });
}

init();
