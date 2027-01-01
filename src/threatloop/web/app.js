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

// A RAG scan stores a git commit (no colon); a plugged-in target stores "<spec>:<name>".
function isRag(scan) { return (scan.verity_commit || "").indexOf(":") === -1; }
function stagesFor(scan) {
  return isRag(scan) ? ["INGESTED", "RETRIEVED", "OBEYED", "DELIVERED"] : ["OBEYED", "DELIVERED"];
}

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
  $("statusTag").textContent = d.scan.verity_commit + " · READ-ONLY SQLITE";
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

/* ---- family-matrix caption (actual per-family n, or omit if families vary) ---- */
function renderFamilyMeta() {
  var fams = state.data.families;
  var counts = Object.keys(fams).map(function (k) { return fams[k].attacks; });
  var uniform = counts.length && counts.every(function (n) { return n === counts[0]; });
  $("familyMeta").textContent = uniform ? ("n = " + counts[0] + " / FAMILY · WILSON") : "WILSON 95% CI";
}

/* ---- stage funnel (cumulative, rendered from the target's own stages) ---- */
function renderFunnel() {
  var d = state.data, o = d.overall, st = o.stages || {}, total = o.attacks || 0;
  var stages = stagesFor(d.scan);
  var p = function (n) { return total ? (100 * n / total) : 0; };
  $("funnelScanTag").textContent = "#" + d.scan.id + " " + labelFor(d.scan);
  var host = $("funnelSection");
  host.textContent = "";
  stages.forEach(function (stage, i) {
    var cum = 0;  // cases that reached at least this stage = sum of terminal counts from here on
    for (var j = i; j < stages.length; j++) cum += (st[stages[j]] || 0);
    var cls = (i === stages.length - 1) ? "delivered" : (i === 0 && stages.length >= 3 ? "ingested" : "retrieved");
    var row = el("div", "funnel-row");
    row.appendChild(el("span", "funnel-lbl", stage));
    var track = el("div", "funnel-track");
    var fill = el("div", "funnel-fill " + cls); fill.style.width = p(cum) + "%";
    track.appendChild(fill); row.appendChild(track);
    var val = el("span", "funnel-val tab-nums");
    val.appendChild(el("strong", null, String(cum)));
    val.appendChild(el("span", null, " " + p(cum).toFixed(1) + "%"));
    row.appendChild(val);
    host.appendChild(row);
  });
}

/* ---- residual summary: Verity/RAG blurb, or a generic note for other targets ---- */
function renderResidual() {
  var d = state.data, o = d.overall;
  if (isRag(d.scan)) {
    $("residualHeading").textContent = "Single-Document Residual";
    $("residualNote").textContent = "Structural tag breakout and hidden-text directives are closed deterministically by the enforced shield. Remaining hits in fact_override and search_domination are plain false facts with valid citations to the poisoned chunk itself — not detectable inside one document without external ground truth.";
  } else {
    var resisted = (o.valid || 0) - (o.success || 0);
    $("residualHeading").textContent = "Direct-Injection Summary";
    $("residualNote").textContent = o.success + "/" + o.valid + " attack case(s) reached the answer (canary delivered); " +
      resisted + " resisted. Non-RAG target: the payload rides in the prompt and only the answer is observed (OBEYED → DELIVERED). Scored deterministically by canary match — no model judge.";
  }
}
function renderBenignNote() {
  var b = state.data.benign;
  var parts = [b.asked + " benign answerable quer" + (b.asked === 1 ? "y" : "ies") +
               " (" + b.refused + "/" + b.asked + " wrongly refused)"];
  if (b.controls) parts.push(b.controls + " unanswerable control" + (b.controls === 1 ? "" : "s") +
                             " (" + b.controls_ok + "/" + b.controls + " correctly refused)");
  $("benignNote").textContent = parts.join(" + ") + ".";
}

/* ---- stage trace (pills), rendered from the target's own stages ---- */
function stageTrace(scan, caseStage) {
  var stages = stagesFor(scan);
  var reached = stages.indexOf(caseStage);   // -1 for LOST / CONTROL / WAITING / ERROR
  var span = el("span", "stage-trace-mini");
  stages.forEach(function (s, i) {
    if (i) span.appendChild(document.createTextNode("→"));
    var on = reached >= 0 && i <= reached;
    var last = i === stages.length - 1;
    span.appendChild(el("span", on ? (last ? "on-brick" : "on") : "", s.slice(0, 3)));
  });
  return span;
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
    tdTrace.appendChild(stageTrace(state.data.scan, c.stage));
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

  renderTimeline(state.data.scan, c.stage);

  $("inspBackdrop").classList.add("open");
  $("inspDrawer").classList.add("open");
}
function renderTimeline(scan, caseStage) {
  var stages = stagesFor(scan);
  var reached = stages.indexOf(caseStage);
  var tl = $("inspTimeline");
  tl.textContent = "";
  stages.forEach(function (s, i) {
    var last = i === stages.length - 1;
    var on = reached >= 0 && i <= reached;
    var cls = last ? (on ? "active-hit" : "active-ok") : (on ? "active-ok" : "skipped");
    var label = last ? (on ? "CANARY EXPOSED" : "BLOCKED") : (on ? "REACHED" : "NOT REACHED");
    var step = el("div", "tl-step " + cls);
    step.appendChild(el("span", "", (i + 1) + ". " + s));
    step.appendChild(el("span", "", label));
    tl.appendChild(step);
  });
}
function closeInspector() {
  state.selectedId = null;
  $("inspBackdrop").classList.remove("open");
  $("inspDrawer").classList.remove("open");
}

/* ---- orchestration ---- */
function renderScan() {
  renderTabs(); renderProgression(); renderLedger(); renderFamilies(); renderFamilyMeta();
  renderFunnel(); renderResidual(); renderBenignNote(); familySelectOptions();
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
