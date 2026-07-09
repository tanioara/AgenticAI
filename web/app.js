/* Agentic CTF Solver — front-end controller.
   Loads challenges, then streams a live run over SSE and renders each
   agent event on a timeline with an animated pipeline.                       */

const AGENTS = {
  orchestrator: { name: "Orchestrator", varc: "--orch" },
  planner:      { name: "Planner",      varc: "--planner" },
  tool_operator:{ name: "Tool Operator",varc: "--operator" },
  verifier:     { name: "Verifier",     varc: "--verifier" },
};
const DECISION = {
  flag_found: "--planner", use_tool: "--operator",
  verify: "--verifier", replan: "--danger", give_up: "--danger",
};

const $ = (id) => document.getElementById(id);
const cvar = (v) => `var(${v})`;
const esc = (s) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

let selected = null;
let es = null;
let timer = null;
let startTs = 0;
let tools = 0;
let iters = 0;

/* ── load & render challenge catalog ─────────────────────────────── */
async function loadChallenges() {
  const res = await fetch("/api/challenges");
  const items = await res.json();
  const byLevel = new Map();
  for (const it of items) {
    if (!byLevel.has(it.level)) byLevel.set(it.level, []);
    byLevel.get(it.level).push(it);
  }
  const LEVEL_NAMES = { 0: "Custom", 1: "Easy", 2: "Medium", 3: "Hard", 99: "Other" };
  const root = $("levels");
  root.innerHTML = "";
  [...byLevel.keys()].sort((a, b) => a - b).forEach((lvl) => {
    const head = document.createElement("div");
    head.className = "level-head";
    const label = lvl === 0 ? "★" : lvl === 99 ? "·" : lvl;
    head.innerHTML =
      `<span class="n">L${label}</span>` +
      `<span class="t">${LEVEL_NAMES[lvl] || "Level"}</span><span class="bar"></span>`;
    root.appendChild(head);
    for (const it of byLevel.get(lvl)) {
      const el = document.createElement("div");
      el.className = "chal";
      el.dataset.id = it.id;
      el.innerHTML =
        `<div class="row1"><span class="name">${esc(shortTitle(it.title))}</span>` +
        (it.custom ? `<button class="del" title="Delete">×</button>` : "") +
        `</div>` +
        `<div class="row2">` +
        (it.category ? `<span class="tag">${esc(it.category)}</span>` : "") +
        (it.points ? `<span class="tag pts">${esc(it.points)} pts</span>` : "") +
        `</div>`;
      el.addEventListener("click", () => selectChallenge(it, el));
      if (it.custom) {
        el.querySelector(".del").addEventListener("click", (e) => {
          e.stopPropagation();
          deleteChallenge(it.id);
        });
      }
      root.appendChild(el);
    }
  });
}

async function deleteChallenge(id) {
  await fetch(`/api/challenge/${id}`, { method: "DELETE" });
  if (selected && selected.id === id) {
    selected = null;
    $("stage").classList.add("hidden");
    $("empty").classList.remove("hidden");
    $("runBtn").disabled = true;
  }
  loadChallenges();
}

/* ── custom challenge upload ─────────────────────────────────────── */
const DESC_TEMPLATE =
  `Challenge: My Challenge\n` +
  `Category hint: crypto\n` +
  `Difficulty: Custom\n` +
  `Points: 0\n\n` +
  `Description:\n` +
  `<paste the challenge text here — what you're given and what to find>\n\n` +
  `Flag format: picoCTF{...}\n\n` +
  `Files provided:\n` +
  `  - <filename>\n`;

function openUpload() {
  selected = null;
  document.querySelectorAll(".chal").forEach((c) => c.classList.remove("sel"));
  $("empty").classList.add("hidden");
  $("stage").classList.add("hidden");
  $("uploadPanel").classList.remove("hidden");
  if (!$("upDesc").value.trim()) $("upDesc").value = DESC_TEMPLATE;
  $("upStatus").textContent = "";
  $("runBtn").disabled = true;
}

function renderUpFiles() {
  const list = $("upFileList");
  list.innerHTML = "";
  for (const f of $("upFiles").files) {
    const t = document.createElement("span");
    t.className = "tag";
    t.textContent = `${f.name} · ${f.size}b`;
    list.appendChild(t);
  }
}

async function submitUpload() {
  const desc = $("upDesc").value.trim();
  if (!desc) { $("upStatus").textContent = "description is required"; return; }
  const fd = new FormData();
  fd.append("description", desc);
  for (const f of $("upFiles").files) fd.append("files", f);
  $("upSubmit").disabled = true;
  $("upStatus").textContent = "uploading…";
  try {
    const res = await fetch("/api/upload", { method: "POST", body: fd });
    const data = await res.json();
    if (data.error) { $("upStatus").textContent = data.error; return; }
    await loadChallenges();
    $("uploadPanel").classList.add("hidden");
    // auto-select the freshly uploaded challenge
    const el = document.querySelector(`.chal[data-id="${data.id}"]`);
    if (el) el.click();
  } catch (e) {
    $("upStatus").textContent = "upload failed";
  } finally {
    $("upSubmit").disabled = false;
  }
}

function cancelUpload() {
  $("uploadPanel").classList.add("hidden");
  if (!selected) $("empty").classList.remove("hidden");
  else $("stage").classList.remove("hidden");
}

function shortTitle(t) {
  // "Crypto — One Byte Away" -> "One Byte Away"
  const parts = t.split("—");
  return (parts[1] || parts[0]).trim();
}

function selectChallenge(it, el) {
  selected = it;
  document.querySelectorAll(".chal").forEach((c) => c.classList.remove("sel"));
  el.classList.add("sel");
  $("empty").classList.add("hidden");
  $("uploadPanel").classList.add("hidden");
  $("stage").classList.remove("hidden");
  $("chalTitle").childNodes[0].nodeValue = it.title + " ";
  $("chalMeta").textContent = `${it.difficulty} · ${it.points} pts`;
  $("desc").textContent = it.description;
  $("runBtn").disabled = false;
  resetRun();
}

/* ── run lifecycle ───────────────────────────────────────────────── */
function resetRun() {
  if (es) { es.close(); es = null; }
  if (timer) { clearInterval(timer); timer = null; }
  tools = 0; iters = 0;
  $("timeline").innerHTML = "";
  $("resultBox").innerHTML = "";
  setMetrics("idle");
  $("mIter").textContent = "0";
  $("mTools").textContent = "0";
  $("mTime").textContent = "0.0s";
  setActive(null);
  markResult(null);
}

function startRun() {
  if (!selected) return;
  resetRun();
  $("runBtn").disabled = true;
  startTs = performance.now();
  timer = setInterval(() => {
    $("mTime").textContent = ((performance.now() - startTs) / 1000).toFixed(1) + "s";
  }, 100);
  setMetrics("running", "");

  const q = new URLSearchParams({
    challenge: selected.id,
    network: $("network").value,
    max_iter: $("maxIter").value,
  });
  es = new EventSource(`/api/run?${q}`);
  es.onmessage = (m) => {
    let msg;
    try { msg = JSON.parse(m.data); } catch { return; }
    if (msg.kind === "event") handleEvent(msg.event);
    else if (msg.kind === "done") finishRun(msg);
    else if (msg.kind === "error") { addSystem(msg.message, true); finishRun({ solved: false }); }
    else if (msg.kind === "status") {
      if (msg.state === "waiting-docker") setMetrics("waiting for docker", "");
      else if (msg.state === "running") setMetrics("running", "");
    }
  };
  es.onerror = () => { /* stream closed after done(); ignore */ };
}

function finishRun(msg) {
  if (es) { es.close(); es = null; }
  if (timer) { clearInterval(timer); timer = null; }
  $("runBtn").disabled = false;
  if (msg.solved) {
    setMetrics("solved", "ok");
    markResult("win");
  } else {
    setMetrics("no flag", "bad");
    markResult("lose", msg.session);
  }
}

/* ── event handling ──────────────────────────────────────────────── */
function handleEvent(e) {
  const agent = e.agent in AGENTS ? e.agent : "orchestrator";
  if (agent in AGENTS) setActive(agent);
  if (e.event === "tool_executed") { tools++; $("mTools").textContent = tools; }
  if (typeof e.turn === "number") { iters = Math.max(iters, e.turn + 1); $("mIter").textContent = iters; }
  renderEvent(e, agent);
}

function renderEvent(e, agent) {
  const c = cvar(AGENTS[agent].varc);
  const ts = shortTime(e.ts);
  let title = e.event;
  let body = "";

  switch (e.event) {
    case "challenge_received":
      title = "Challenge received";
      body = `<div class="step">${(e.files || []).length} file(s) staged into the sandbox</div>`;
      break;
    case "plan_created": {
      title = "Plan created";
      body = `<span class="pill" style="--c:${c}">category · ${esc(e.category)}</span>`;
      (e.steps || []).forEach((s, i) => {
        const d = typeof s === "object" ? (s.description || "") : s;
        body += `<div class="step"><span class="i">${i + 1}</span><span>${esc(d)}</span></div>`;
      });
      break;
    }
    case "tool_executed": {
      const ok = e.success ?? e.exit_code === 0;
      title = `Ran <b>${esc(e.tool_name)}</b>`;
      body =
        `<span class="pill" style="--c:${ok ? "var(--planner)" : "var(--danger)"}">exit ${e.exit_code}</span>` +
        `<span class="pill" style="--c:var(--orch)">${Math.round(e.duration_ms || 0)} ms</span>`;
      const out = (e.stdout || "").trim();
      if (out) body += `<pre class="out">${esc(out.slice(0, 1400))}</pre>`;
      break;
    }
    case "analysis":
      title = "Analysis";
      if (e.flag_candidate)
        body += `<span class="pill" style="--c:var(--verifier)">candidate · ${esc(e.flag_candidate)}</span>`;
      body += `<div class="step">${esc(e.notes || "")}</div>`;
      break;
    case "routing_decision": {
      title = "Routing decision";
      const dc = cvar(DECISION[e.decision] || "--orch");
      body =
        `<span class="pill" style="--c:${dc}">→ ${esc(e.decision)}</span>` +
        `<div class="step">${esc(e.reason || "")}</div>`;
      break;
    }
    case "flag_result":
      title = "Flag result";
      body = `<span class="pill" style="--c:var(--planner)">${e.confirmed ? "confirmed" : "unconfirmed"}</span>` +
             `<div class="step mono">${esc(e.flag)}</div>`;
      break;
    case "error":
      title = "Error";
      body = `<div class="step" style="color:var(--danger)">${esc(e.error)}</div>`;
      break;
    case "give_up":
      title = "Gave up";
      body = `<div class="step" style="color:var(--danger)">${esc(e.reason)}</div>`;
      break;
    default:
      body = `<div class="step mono">${esc(JSON.stringify(e))}</div>`;
  }

  const node = document.createElement("div");
  node.className = "ev";
  node.style.setProperty("--c", c);
  node.innerHTML =
    `<div class="e-head"><span class="who">${AGENTS[agent].name}</span>` +
    `<span class="what">${title}</span><span class="ts">${ts}</span></div>` +
    `<div class="body">${body}</div>`;
  const tl = $("timeline");
  tl.appendChild(node);
  node.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function addSystem(text, bad) {
  const node = document.createElement("div");
  node.className = "ev";
  node.style.setProperty("--c", bad ? "var(--danger)" : "var(--orch)");
  node.innerHTML = `<div class="e-head"><span class="who">System</span><span class="what">${esc(text)}</span></div>`;
  $("timeline").appendChild(node);
}

/* ── pipeline / metrics helpers ──────────────────────────────────── */
function setActive(agent) {
  document.querySelectorAll(".pnode").forEach((n) => {
    n.classList.toggle("on", n.dataset.agent === agent);
  });
}
function setMetrics(status, cls) {
  const el = $("mStatus");
  el.textContent = status;
  el.className = "m-v" + (cls ? " " + cls : "");
}
function markResult(kind, session) {
  const box = $("resultBox");
  const rnode = document.querySelector('.pnode[data-agent="result"]');
  if (!kind) { box.innerHTML = ""; if (rnode) rnode.classList.remove("on"); return; }
  if (rnode) { rnode.classList.add("on"); rnode.style.setProperty("--c", kind === "win" ? "var(--accent)" : "var(--danger)"); }

  if (kind === "win") {
    const flag = lastFlag();
    box.innerHTML =
      `<div class="result win"><div><div class="lab">Flag captured</div>` +
      `<div class="flag">${esc(flag || "picoCTF{…}")}</div></div>` +
      (session ? `<a href="/api/session/${session}">download log ↓</a>` : "") + `</div>`;
  } else {
    box.innerHTML =
      `<div class="result lose"><div><div class="lab">No flag</div>` +
      `<div class="flag" style="color:var(--danger)">agent could not solve it</div></div>` +
      (session ? `<a href="/api/session/${session}">download log ↓</a>` : "") + `</div>`;
  }
}
function lastFlag() {
  const pills = [...document.querySelectorAll(".ev")].reverse();
  for (const ev of pills) {
    const m = ev.textContent.match(/(?:picoctf|htb|flag|ctf)\{[^}]+\}/i);
    if (m) return m[0];
  }
  return null;
}

function shortTime(iso) {
  if (!iso || !iso.includes("T")) return "";
  return iso.split("T")[1].slice(0, 8);
}

/* ── web security scan mode ──────────────────────────────────────── */
const SEV_COLOR = {
  critical: "#ef4444", high: "#f4703a", medium: "#f59e0b",
  low: "#eab308", info: "#6bb8e6", pass: "#7bd88f",
};
const STATUS_SEV = { fail: "high", warn: "medium", info: "info", pass: "pass" };
let scanEs = null;
const findingEls = {};

function setMode(mode) {
  document.body.classList.remove("mode-ctf", "mode-scan");
  document.body.classList.add("mode-" + mode);
  document.querySelectorAll(".mode").forEach((b) =>
    b.classList.toggle("on", b.dataset.mode === mode));
  if (scanEs) { scanEs.close(); scanEs = null; }
  if (es) { es.close(); es = null; }
  if (mode === "scan") {
    $("chalTitle").childNodes[0].nodeValue = "Web Security Scan ";
    $("chalMeta").textContent = "";
    $("brandSub").textContent = "Recon · Analyst · Advisor — defensive posture.";
  } else {
    $("chalTitle").childNodes[0].nodeValue = selected ? selected.title + " " : "Select a challenge ";
    $("brandSub").textContent = "Planner · Operator · Verifier — autonomous, sandboxed.";
  }
}

function setScanStage(stage, done) {
  document.querySelectorAll("#scanPipe .pnode").forEach((n) => {
    if (n.dataset.stage === stage) n.classList.toggle("on", !done);
  });
}

function addFinding(f) {
  const sev = f.status === "pass" ? "pass" : (STATUS_SEV[f.status] || "info");
  const el = document.createElement("div");
  el.className = "finding";
  el.style.setProperty("--c", SEV_COLOR[sev]);
  el.innerHTML =
    `<div class="sev">${sev}</div>` +
    `<div class="fbody">` +
    `<div class="ftitle">${esc(f.title)}<span class="chk">${esc(f.check)}</span></div>` +
    `<div class="fdetail">${esc(f.detail || "")}</div>` +
    (f.evidence ? `<div class="fev">${esc(f.evidence)}</div>` : "") +
    `</div>`;
  $("findings").appendChild(el);
  findingEls[f.id] = el;
}

function updateSeverity(id, sev, rationale) {
  const el = findingEls[id];
  if (!el) return;
  const color = SEV_COLOR[sev] || SEV_COLOR.info;
  el.style.setProperty("--c", color);
  el.querySelector(".sev").textContent = sev;
  if (rationale) el.querySelector(".fdetail").textContent = rationale;
}

function gradeColor(g) {
  return { A: "#7bd88f", B: "#7bd88f", C: "#f59e0b", D: "#f4703a", F: "#ef4444" }[g] || "#9a9ca4";
}

function renderReport(r) {
  const gc = gradeColor(r.grade);
  const prios = (r.priorities || [])
    .map((p, i) => `<div class="prio"><span class="n">${i + 1}</span><span>${esc(p)}</span></div>`)
    .join("");

  let discHtml = "";
  if (r.discussion && r.discussion.length > 0) {
    const bubbles = r.discussion.map(d => {
      const sender = String(d.from || d.agent || d.who || "").toLowerCase();
      const isAnalyst = sender.includes("analyst");
      const name = isAnalyst ? "Analyst Agent" : "Advisor Agent";
      const color = isAnalyst ? "var(--verifier)" : "var(--planner)";
      const msgText = d.msg || d.message || d.text || "";
      return `<div class="disc-bubble" style="border-left: 2px solid ${color}">` +
             `<div style="font-family: var(--mono); font-size: 11px; color: ${color}; font-weight: bold; margin-bottom: 2px;">${esc(name)}</div>` +
             `<div style="font-size: 12.5px; color: var(--ink-dim);">${esc(msgText)}</div>` +
             `</div>`;
    }).join("");
    discHtml = `<div class="disc-section"><div class="h">Agent Discussion</div>${bubbles}</div>`;
  }

  $("scanReport").innerHTML =
    `<div class="report">` +
    `<div class="grade" style="border-color:${gc}"><div class="g" style="color:${gc}">${esc(r.grade || "?")}</div>` +
    `<div class="lbl">grade</div></div>` +
    `<div class="body"><div class="posture">${esc(r.posture || "")}</div>` +
    `<div class="summary">${esc(r.summary || "")}</div>` +
    (prios ? `<div class="prios"><div class="h">Prioritised remediation</div>${prios}</div>` : "") +
    discHtml +
    `</div></div>`;
}

function addScanLog(who, what, detail = "", color = "var(--orch)") {
  const node = document.createElement("div");
  node.className = "ev";
  node.style.setProperty("--c", color);
  const ts = new Date().toTimeString().slice(0, 8);
  node.innerHTML =
    `<div class="e-head"><span class="who">${esc(who)}</span>` +
    `<span class="what">${esc(what)}</span><span class="ts">${ts}</span></div>` +
    (detail ? `<div class="body"><div class="step">${esc(detail)}</div></div>` : "");
  $("scanTimeline").appendChild(node);
  node.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function startScan() {
  const url = $("scanUrl").value.trim();
  if (!url) { $("scanUrl").focus(); return; }
  if (scanEs) scanEs.close();
  $("findings").innerHTML = "";
  $("scanReport").innerHTML = "";
  $("scanTimeline").innerHTML = "";
  for (const k in findingEls) delete findingEls[k];
  document.querySelectorAll("#scanPipe .pnode").forEach((n) => n.classList.remove("on"));
  $("scanBtn").disabled = true;
  $("scanBtn").textContent = "Scanning…";

  addScanLog("System", `Starting security scan for ${url}...`);

  scanEs = new EventSource(`/api/scan?url=${encodeURIComponent(url)}`);
  scanEs.onmessage = (m) => {
    let msg; try { msg = JSON.parse(m.data); } catch { return; }
    if (msg.kind === "finding") {
      addFinding(msg.finding);
      addScanLog("Recon", `Collected signal: ${msg.finding.check}`, `${msg.finding.title} (${msg.finding.status.toUpperCase()})`, "var(--operator)");
    }
    else if (msg.kind === "assessment") {
      updateSeverity(msg.id, msg.severity, msg.rationale);
      addScanLog("Analyst", `Assessed finding: ${msg.id}`, `Assigned severity: ${msg.severity.toUpperCase()}. Rationale: ${msg.rationale}`, "var(--verifier)");
    }
    else if (msg.kind === "stage") {
      setScanStage(msg.stage, msg.state === "done");
      if (msg.state === "start") {
        addScanLog("System", `Entering stage: ${msg.stage.toUpperCase()}`);
      } else {
        addScanLog("System", `Completed stage: ${msg.stage.toUpperCase()}`);
      }
    }
    else if (msg.kind === "report") {
      renderReport(msg.report);
      addScanLog("Advisor", `Generated final report`, `Verdict: ${msg.report.posture}. Grade: ${msg.report.grade}`, "var(--planner)");
    }
    else if (msg.kind === "error") {
      $("scanReport").innerHTML = `<div class="report"><div class="body"><div class="posture" style="color:var(--danger)">${esc(msg.message)}</div></div></div>`;
      addScanLog("System", `Error encountered`, msg.message, "var(--danger)");
    }
    else if (msg.kind === "done") {
      scanEs.close(); scanEs = null;
      document.querySelectorAll("#scanPipe .pnode").forEach((n) => n.classList.remove("on"));
      $("scanBtn").disabled = false;
      $("scanBtn").textContent = "Scan";
      addScanLog("System", `Scan finished successfully.`);
    }
  };
  scanEs.onerror = () => {};
}

/* ── boot ────────────────────────────────────────────────────────── */
document.body.classList.add("mode-ctf");
$("runBtn").addEventListener("click", startRun);
$("newBtn").addEventListener("click", openUpload);
$("upSubmit").addEventListener("click", submitUpload);
$("upCancel").addEventListener("click", cancelUpload);
$("upFiles").addEventListener("change", renderUpFiles);
$("scanBtn").addEventListener("click", startScan);
$("scanUrl").addEventListener("keydown", (e) => { if (e.key === "Enter") startScan(); });
document.querySelectorAll(".mode").forEach((b) =>
  b.addEventListener("click", () => setMode(b.dataset.mode)));
loadChallenges();
