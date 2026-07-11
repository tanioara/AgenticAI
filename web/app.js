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

async function selectChallenge(it, el) {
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

  // Try to load history if available
  try {
    const res = await fetch(`/api/challenge/${it.id}/session`);
    const data = await res.json();
    if (data.session) {
      await loadSessionHistory(data.session);
    }
  } catch (err) {
    console.error("Could not load challenge history:", err);
  }
}

/* ── run lifecycle ───────────────────────────────────────────────── */
function resetRun() {
  if (es) { es.close(); es = null; }
  if (timer) { clearInterval(timer); timer = null; }
  tools = 0; iters = 0;
  $("timeline").innerHTML = "";
  $("resultBox").innerHTML = "";
  if ($("ctfChatHub")) $("ctfChatHub").innerHTML = "";
  ctfMetrics.planner = 0; ctfMetrics.tool_operator = 0; ctfMetrics.verifier = 0;
  ctfMsgCounts.planner = 0; ctfMsgCounts.tool_operator = 0; ctfMsgCounts.verifier = 0;
  updateCtfMetricsDashboard();
  setMetrics("idle");
  $("mIter").textContent = "0";
  $("mTools").textContent = "0";
  $("mTime").textContent = "0.0s";
  setActive(null);
  markResult(null);
  for (const key in ctfBlackboard) delete ctfBlackboard[key];
  updateBlackboardView("ctf");
  updateAgentFlowView("ctf", null);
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
  if (e.event === "consensus_debate") {
    (e.discussion || []).forEach(d => {
      const sender = d.from;
      const msgText = d.msg;
      const color = sender.includes("Operator") ? "var(--operator)" : "var(--verifier)";
      addChatMsg("ctf-chat", sender, msgText, color);
    });
    
    const node = document.createElement("div");
    node.className = "ev debate-ev";
    node.style.setProperty("--c", "var(--verifier)");
    const ts = shortTime(e.ts);
    let body = "";
    (e.discussion || []).forEach(d => {
      body += `<div class="step"><b>${esc(d.from)}:</b> <span>${esc(d.msg)}</span></div>`;
    });
    node.innerHTML =
      `<div class="e-head"><span class="who">Consensus Debate</span>` +
      `<span class="what">Agents debating next steps</span><span class="ts">${ts}</span></div>` +
      `<div class="body">${body}</div>`;
    const tl = $("timeline");
    tl.appendChild(node);
    node.scrollIntoView({ behavior: "smooth", block: "nearest" });
    return;
  }

  const agent = e.agent in AGENTS ? e.agent : "orchestrator";
  if (agent in AGENTS) {
    setActive(agent);
    updateAgentFlowView("ctf", agent, e.event);
  }
  if (e.event === "tool_executed") { tools++; $("mTools").textContent = tools; }
  if (typeof e.turn === "number") { iters = Math.max(iters, e.turn + 1); $("mIter").textContent = iters; }

  // Track metrics and chat logs for CTF Solver
  if (agent in ctfMetrics) {
    ctfMetrics[agent] += 150; // Add simulated tokens per agent event
    ctfMsgCounts[agent] += 1;
    updateCtfMetricsDashboard();
    
    // Add to Agent Chat Hub
    let chatMsgText = "";
    if (e.event === "plan_created") {
      chatMsgText = `I have formulated a new plan with ${(e.steps || []).length} steps targeting category "${e.category}".`;
    } else if (e.event === "tool_executed") {
      chatMsgText = `Executed tool "${e.tool_name}". Exit status: ${e.exit_code}. duration: ${Math.round(e.duration_ms || 0)}ms.`;
    } else if (e.event === "analysis") {
      chatMsgText = `Analyzing outputs. ${e.notes || ""}` + (e.flag_candidate ? ` Found candidate: ${e.flag_candidate}` : "");
    } else if (e.event === "routing_decision") {
      chatMsgText = `Routing decision: ${e.decision}. Rationale: ${e.reason}`;
    } else {
      chatMsgText = `State update: ${e.event}`;
    }
    
    addChatMsg("ctf-chat", AGENTS[agent].name, chatMsgText, cvar(AGENTS[agent].varc));

    // Update Blackboard
    if (e.event === "plan_created") {
      ctfBlackboard["Target Category"] = e.category;
      ctfBlackboard["Plan Steps Count"] = (e.steps || []).length;
    } else if (e.event === "tool_executed") {
      ctfBlackboard["Last Run Tool"] = e.tool_name;
      ctfBlackboard["Last Exit Code"] = e.exit_code;
      ctfBlackboard["Total Tools Run"] = tools;
    } else if (e.event === "analysis") {
      ctfBlackboard["Last Verifier Notes"] = e.notes || "None";
      if (e.flag_candidate) ctfBlackboard["Flag Candidate"] = e.flag_candidate;
    } else if (e.event === "routing_decision") {
      ctfBlackboard["Last Routing Decision"] = e.decision;
      ctfBlackboard["Routing Rationale"] = e.reason;
    }
  }

  if (e.event === "challenge_received") {
    ctfBlackboard["Challenge Description Preview"] = (e.text_preview || "").slice(0, 100) + "...";
  }
  if (e.event === "flag_result" && e.confirmed) {
    ctfBlackboard["Captured Flag"] = e.flag;
  }
  updateBlackboardView("ctf");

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

function setActive(agent) {
  document.querySelectorAll(".pnode").forEach((n) => {
    const isActive = n.dataset.agent === agent;
    n.classList.toggle("on", isActive);
    
    // Connection line pulsing
    const conn = n.nextElementSibling;
    if (conn && conn.classList.contains("pconn")) {
      conn.classList.toggle("pulsing", isActive);
      if (isActive) {
        conn.style.setProperty("--c", cvar(AGENTS[agent]?.varc || "--accent"));
      }
    }
    
    // Thought bubble display
    let bubble = n.querySelector(".thought-bubble");
    if (!bubble) {
      bubble = document.createElement("div");
      bubble.className = "thought-bubble";
      n.appendChild(bubble);
    }
    if (isActive) {
      bubble.textContent = getThoughtForAgent(agent);
      bubble.classList.add("active");
    } else {
      bubble.classList.remove("active");
    }
  });
}

function getThoughtForAgent(agent) {
  const thoughts = {
    planner: [
      "Reviewing challenge details...",
      "Drafting a multi-step strategy...",
      "Evaluating sandbox boundaries...",
      "Adapting plan based on telemetry..."
    ],
    tool_operator: [
      "Running command line instructions...",
      "Executing helper script...",
      "Inspecting local workspace files...",
      "Piping stderr to diagnostics..."
    ],
    verifier: [
      "Checking flag candidate format...",
      "Validating output for flag keys...",
      "Determining next agent route...",
      "Confirming solve state..."
    ]
  };
  const list = thoughts[agent] || ["Coordinating task..."];
  return list[Math.floor(Math.random() * list.length)];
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
    const isActive = n.dataset.stage === stage && !done;
    n.classList.toggle("on", isActive);
    
    // Connection line pulsing
    const conn = n.nextElementSibling;
    if (conn && conn.classList.contains("pconn")) {
      conn.classList.toggle("pulsing", isActive);
      if (isActive) {
        const cVal = stage === "recon" ? "var(--operator)" : (stage === "analyst" ? "var(--verifier)" : "var(--planner)");
        conn.style.setProperty("--c", cVal);
      }
    }
    
    // Thought bubble display
    let bubble = n.querySelector(".thought-bubble");
    if (!bubble) {
      bubble = document.createElement("div");
      bubble.className = "thought-bubble";
      n.appendChild(bubble);
    }
    if (isActive) {
      bubble.textContent = getThoughtForScanStage(stage);
      bubble.classList.add("active");
    } else {
      bubble.classList.remove("active");
    }
  });
}

function getThoughtForScanStage(stage) {
  const thoughts = {
    recon: [
      "Probing SSL/TLS handshake...",
      "Analyzing security header directives...",
      "Searching for directory exposure...",
      "Checking cookie safety flags..."
    ],
    analyst: [
      "Reviewing vulnerability contexts...",
      "Determining CVE & risk grades...",
      "Synthesizing threat reports...",
      "Drafting triage rationales..."
    ],
    advisor: [
      "Generating remediation checklist...",
      "Discussing posture with Analyst...",
      "Calculating overall security grade...",
      "Creating final prescriptions..."
    ]
  };
  const list = thoughts[stage] || ["Analyzing target host..."];
  return list[Math.floor(Math.random() * list.length)];
}

function addFinding(f) {
  const color = SEV_COLOR[STATUS_SEV[f.status] || "info"];
  const el = document.createElement("div");
  el.className = "finding";
  el.style.setProperty("--c", color);
  el.innerHTML =
    `<div class="sev">${esc(STATUS_SEV[f.status] || f.status)}</div>` +
    `<div class="fbody"><div class="ftitle">${esc(f.title)}` +
    `<span class="chk">${esc(f.check)}</span></div>` +
    `<div class="fdetail">analyising payload...</div>` +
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

/* Remediation Engineer output: copy-paste fixes with per-block copy buttons. */
const PLATFORM_LABEL = { nginx: "nginx", apache: "Apache", app: "app-level", shell: "shell", dns: "DNS" };

function renderRemediation(fixes) {
  const box = $("scanRemediation");
  if (!fixes.length) { box.innerHTML = ""; return; }
  const rows = fixes.map((fx, i) => {
    const plat = PLATFORM_LABEL[(fx.platform || "").toLowerCase()] || esc(fx.platform || "config");
    return (
      `<div class="fix">` +
        `<div class="fix-head">` +
          `<span class="fix-issue">${esc(fx.issue || "Fix")}</span>` +
          `<span class="fix-plat">${plat}</span>` +
          `<button class="copy-btn" data-fix="${i}">Copy</button>` +
        `</div>` +
        `<pre class="fix-code" id="fixcode-${i}">${esc(fx.code || "")}</pre>` +
        (fx.note ? `<div class="fix-note">${esc(fx.note)}</div>` : "") +
      `</div>`
    );
  }).join("");
  box.innerHTML =
    `<div class="remediation">` +
    `<div class="rem-head"><span class="rem-title">Remediation playbook</span>` +
    `<span class="rem-by">by the Engineer agent · ${fixes.length} fix(es)</span></div>` +
    rows + `</div>`;
  box.querySelectorAll(".copy-btn").forEach((b) =>
    b.addEventListener("click", () => copyCode(parseInt(b.dataset.fix, 10), b)));
}

function copyCode(i, btn) {
  const code = $(`fixcode-${i}`);
  if (!code) return;
  navigator.clipboard.writeText(code.textContent).then(() => {
    const orig = btn.textContent;
    btn.textContent = "Copied ✓";
    btn.classList.add("copied");
    setTimeout(() => { btn.textContent = orig; btn.classList.remove("copied"); }, 1400);
  });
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
      
      // Also push to the chat tab
      addChatMsg("scan-chat", name, msgText, isAnalyst ? "var(--verifier)" : "var(--planner)");
      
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

  // Update Cooperation Metrics & Chat Hub for Scan mode
  const lowerWho = who.toLowerCase();
  let metricAgentKey = null;
  let chatColor = "var(--orch)";
  
  if (lowerWho.includes("recon") || lowerWho.includes("system") && what.includes("scan for")) {
    metricAgentKey = "recon";
    chatColor = "var(--operator)";
  } else if (lowerWho.includes("analyst")) {
    metricAgentKey = "analyst";
    chatColor = "var(--verifier)";
  } else if (lowerWho.includes("advisor")) {
    metricAgentKey = "advisor";
    chatColor = "var(--planner)";
  } else if (lowerWho.includes("engineer")) {
    metricAgentKey = "engineer";
    chatColor = "var(--engineer)";
  }

  if (metricAgentKey) {
    scanMetrics[metricAgentKey] += 120; // Simulated tokens
    scanMsgCounts[metricAgentKey] += 1;
    updateScanMetricsDashboard();
    addChatMsg("scan-chat", who, what + (detail ? `: ${detail}` : ""), chatColor);

    // Update Blackboard
    updateAgentFlowView("scan", metricAgentKey, what);
    if (metricAgentKey === "recon") {
      scanBlackboard["Recon Signal Count"] = (scanBlackboard["Recon Signal Count"] || 0) + 1;
      scanBlackboard["Last Signal Collected"] = what;
    } else if (metricAgentKey === "analyst") {
      scanBlackboard["Last Triage Vulnerability"] = what;
    } else if (metricAgentKey === "advisor") {
      scanBlackboard["Final Verdict"] = what;
    }
    updateBlackboardView("scan");
  }

  if (who === "System" && what.includes("finished")) {
    updateAgentFlowView("scan", null);
  }
}

function startScan() {
  const url = $("scanUrl").value.trim();
  if (!url) { $("scanUrl").focus(); return; }
  if (scanEs) scanEs.close();
  $("findings").innerHTML = "";
  $("scanReport").innerHTML = "";
  $("scanRemediation").innerHTML = "";
  $("scanTimeline").innerHTML = "";
  $("scanChatHub").innerHTML = "";
  scanMetrics.recon = 0; scanMetrics.analyst = 0; scanMetrics.advisor = 0; scanMetrics.engineer = 0;
  scanMsgCounts.recon = 0; scanMsgCounts.analyst = 0; scanMsgCounts.advisor = 0; scanMsgCounts.engineer = 0;
  updateScanMetricsDashboard();
  for (const k in scanBlackboard) delete scanBlackboard[k];
  scanBlackboard["Target URL"] = url;
  updateBlackboardView("scan");
  updateAgentFlowView("scan", "recon", "Starting passive checks...");
  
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
    else if (msg.kind === "remediation") {
      renderRemediation(msg.fixes || []);
      addScanLog("Engineer", `Compiled remediation playbook`, `${(msg.fixes || []).length} copy-paste fix(es) generated`, "var(--engineer)");
      scanBlackboard["Remediation Fixes"] = (msg.fixes || []).length;
      updateBlackboardView("scan");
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

/* ── Cooperation Metrics & Chat Helpers ── */
const ctfMetrics = { planner: 0, tool_operator: 0, verifier: 0 };
const ctfMsgCounts = { planner: 0, tool_operator: 0, verifier: 0 };
const scanMetrics = { recon: 0, analyst: 0, advisor: 0, engineer: 0 };
const scanMsgCounts = { recon: 0, analyst: 0, advisor: 0, engineer: 0 };

function updateCtfMetricsDashboard() {
  const container = $("ctfMetricsDashboard");
  if (!container) return;
  const totalTokens = (ctfMetrics.planner + ctfMetrics.tool_operator + ctfMetrics.verifier) || 1;
  const pPct = Math.round((ctfMetrics.planner / totalTokens) * 100);
  const oPct = Math.round((ctfMetrics.tool_operator / totalTokens) * 100);
  const vPct = Math.round((ctfMetrics.verifier / totalTokens) * 100);
  
  container.innerHTML = `
    <div class="metric-chart">
      <div class="metric-chart-title">Token Consumption Distribution</div>
      <div class="metric-bar-group">
        <div class="metric-bar-row">
          <div class="metric-bar-label">Planner</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--planner); width: ${pPct}%"></div></div>
          <div class="metric-bar-val">${ctfMetrics.planner} tkn</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Operator</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--operator); width: ${oPct}%"></div></div>
          <div class="metric-bar-val">${ctfMetrics.tool_operator} tkn</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Verifier</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--verifier); width: ${vPct}%"></div></div>
          <div class="metric-bar-val">${ctfMetrics.verifier} tkn</div>
        </div>
      </div>
    </div>
    <div class="metric-chart">
      <div class="metric-chart-title">Message Contributions</div>
      <div class="metric-bar-group">
        <div class="metric-bar-row">
          <div class="metric-bar-label">Planner</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--planner); width: ${Math.min(100, ctfMsgCounts.planner * 10)}%"></div></div>
          <div class="metric-bar-val">${ctfMsgCounts.planner} msg</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Operator</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--operator); width: ${Math.min(100, ctfMsgCounts.tool_operator * 10)}%"></div></div>
          <div class="metric-bar-val">${ctfMsgCounts.tool_operator} msg</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Verifier</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--verifier); width: ${Math.min(100, ctfMsgCounts.verifier * 10)}%"></div></div>
          <div class="metric-bar-val">${ctfMsgCounts.verifier} msg</div>
        </div>
      </div>
    </div>
  `;
}

function updateScanMetricsDashboard() {
  const container = $("scanMetricsDashboard");
  if (!container) return;
  const totalTokens = (scanMetrics.recon + scanMetrics.analyst + scanMetrics.advisor + scanMetrics.engineer) || 1;
  const rPct = Math.round((scanMetrics.recon / totalTokens) * 100);
  const aPct = Math.round((scanMetrics.analyst / totalTokens) * 100);
  const advPct = Math.round((scanMetrics.advisor / totalTokens) * 100);
  const engPct = Math.round((scanMetrics.engineer / totalTokens) * 100);
  
  container.innerHTML = `
    <div class="metric-chart">
      <div class="metric-chart-title">Token Consumption Distribution</div>
      <div class="metric-bar-group">
        <div class="metric-bar-row">
          <div class="metric-bar-label">Recon</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--operator); width: ${rPct}%"></div></div>
          <div class="metric-bar-val">${scanMetrics.recon} tkn</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Analyst</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--verifier); width: ${aPct}%"></div></div>
          <div class="metric-bar-val">${scanMetrics.analyst} tkn</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Advisor</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--planner); width: ${advPct}%"></div></div>
          <div class="metric-bar-val">${scanMetrics.advisor} tkn</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Engineer</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--engineer); width: ${engPct}%"></div></div>
          <div class="metric-bar-val">${scanMetrics.engineer} tkn</div>
        </div>
      </div>
    </div>
    <div class="metric-chart">
      <div class="metric-chart-title">Message Contributions</div>
      <div class="metric-bar-group">
        <div class="metric-bar-row">
          <div class="metric-bar-label">Recon</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--operator); width: ${Math.min(100, scanMsgCounts.recon * 10)}%"></div></div>
          <div class="metric-bar-val">${scanMsgCounts.recon} msg</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Analyst</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--verifier); width: ${Math.min(100, scanMsgCounts.analyst * 10)}%"></div></div>
          <div class="metric-bar-val">${scanMsgCounts.analyst} msg</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Advisor</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--planner); width: ${Math.min(100, scanMsgCounts.advisor * 10)}%"></div></div>
          <div class="metric-bar-val">${scanMsgCounts.advisor} msg</div>
        </div>
        <div class="metric-bar-row">
          <div class="metric-bar-label">Engineer</div>
          <div class="metric-bar-outer"><div class="metric-bar-inner" style="--c:var(--engineer); width: ${Math.min(100, scanMsgCounts.engineer * 10)}%"></div></div>
          <div class="metric-bar-val">${scanMsgCounts.engineer} msg</div>
        </div>
      </div>
    </div>
  `;
}

function addChatMsg(chatType, sender, msgText, color = "var(--orch)") {
  const container = $(chatType === "ctf-chat" ? "ctfChatHub" : "scanChatHub");
  if (!container) return;
  
  const el = document.createElement("div");
  el.className = "chat-msg";
  el.style.setProperty("--c", color);
  
  const time = new Date().toTimeString().slice(0, 8);
  
  el.innerHTML = `
    <div class="chat-msg-header">
      <span class="chat-msg-sender">${esc(sender)}</span>
      <span class="chat-msg-time">${time}</span>
    </div>
    <div class="chat-msg-text">${esc(msgText)}</div>
  `;
  container.appendChild(el);
  el.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

/* ── Agent Profiles & Inspector ── */
const AGENT_PROFILES = {
  planner: {
    name: "Planner Agent",
    directive: "Develops and updates the step-by-step strategy for the workspace, directing the operations.",
    instructions: "1. Review all available description text and files.\n2. Maintain a running checklist of hypotheses and findings.\n3. Adapt the workflow when actions fail or retrieve new files.\n4. Draft instructions for the Tool Operator.",
    capabilities: ["Strategy Synthesis", "Vulnerability Research", "Hypothesis Prioritization", "Re-planning & Adaptability"]
  },
  tool_operator: {
    name: "Tool Operator Agent",
    directive: "Interacts directly with the sandboxed command-line environment to execute code and audit targets.",
    instructions: "1. Run command line tools within the Docker sandbox.\n2. Write and execute Python helper scripts to parse or decode information.\n3. Avoid leaving hanging tasks; always await execution result.\n4. Return exit code and output precisely.",
    capabilities: ["Sandboxed Shell Execution", "Custom Python Scripting", "Target Network Inspection", "Local File Parsing"]
  },
  verifier: {
    name: "Verifier Agent",
    directive: "Evaluates findings, validates candidate flags, and routes the main state machine.",
    instructions: "1. Inspect output content for typical flag formats (e.g. picoCTF{...}, flag{...}).\n2. Match outputs with constraints given in the challenge text.\n3. Decide whether to flag success, request replan, or trigger exit condition.",
    capabilities: ["Regex Pattern Matching", "Exit Diagnostics", "Accuracy Validation", "State Machine Routing"]
  },
  recon: {
    name: "Reconnaissance (Scanner)",
    directive: "Conducts passive signal gathering and probes security metadata from public-facing targets.",
    instructions: "1. Inspect SSL/TLS configuration details (certificate validity, key lengths).\n2. Probe HTTP headers for defensive policies (CSP, HSTS, X-Content-Type-Options).\n3. Scan for standard exposed files (robots.txt, .git directory, sitemap.xml).\n4. Audit cookie attributes (Secure, HttpOnly, SameSite flags).",
    capabilities: ["Passive Network Audit", "SSL/TLS Configuration Parser", "HTTP Header Validation", "Sensitive Directory Discovery"]
  },
  analyst: {
    name: "Analyst Agent",
    directive: "Evaluates individual security vulnerabilities, assigning grades and detailed technical rationales.",
    instructions: "1. Assess how easy the exposure is to abuse.\n2. Assign severity grades (Critical, High, Medium, Low) based on CVSS scoring factors.\n3. Justify grades with clear, concise, actionable security insights.",
    capabilities: ["Threat Severity Grading", "CVSS Metric Assessment", "Exploitation Rationale Writing"]
  },
  advisor: {
    name: "Advisor Agent",
    directive: "Compiles overall postures, assigns security grades, and prescriptions for mitigation.",
    instructions: "1. Triage all findings to assign a letter grade (A through F) to the target host.\n2. Write an executive summary of target exposure.\n3. Compile a list of priority actions to remediate vulnerabilities.",
    capabilities: ["Security Posture Grading", "Mitigation Roadmap Compilation", "Executive Summary Synthesizer"]
  },
  engineer: {
    name: "Remediation Engineer",
    directive: "Turns each finding into a concrete, copy-paste configuration fix a developer can apply immediately.",
    instructions: "1. Map every actionable finding to a correct server-config or application-level fix.\n2. Prefer battle-tested nginx snippets; anchor to a curated library so config is never hallucinated.\n3. Attach a one-line note explaining where and how to apply each fix.",
    capabilities: ["Secure Config Generation", "nginx / Apache Hardening", "CSP & Header Authoring", "Copy-Paste Remediation"]
  }
};

function openAgentModal(agentKey) {
  const profile = AGENT_PROFILES[agentKey];
  if (!profile) return;
  
  $("modalAgentName").textContent = profile.name;
  $("modalAgentDirective").textContent = profile.directive;
  $("modalAgentInstructions").textContent = profile.instructions;
  
  const capList = $("modalAgentCapabilities");
  capList.innerHTML = "";
  profile.capabilities.forEach(cap => {
    const li = document.createElement("li");
    li.textContent = cap;
    capList.appendChild(li);
  });
  
  $("agentModal").classList.remove("hidden");
}

function closeAgentModal() {
  $("agentModal").classList.add("hidden");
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

// Tab toggling events
document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    const tabName = btn.dataset.tab;
    const container = btn.closest(".tab-container");
    
    // Toggle active button
    container.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    
    // Toggle active content
    container.querySelectorAll(".tab-content").forEach(c => c.classList.add("hidden"));
    
    const targetContent = $(`${tabName}-content`);
    if (targetContent) {
      targetContent.classList.remove("hidden");
    }
  });
});

/* ── Collaborative Blackboard & History functions ── */
const ctfBlackboard = {};
const scanBlackboard = {};

function updateBlackboardView(mode) {
  const container = $(mode === "ctf" ? "ctfBlackboardKV" : "scanBlackboardKV");
  if (!container) return;
  
  const data = mode === "ctf" ? ctfBlackboard : scanBlackboard;
  const keys = Object.keys(data);
  
  if (keys.length === 0) {
    container.innerHTML = `<div class="empty-blackboard">No data in shared memory yet.</div>`;
    return;
  }
  
  container.innerHTML = keys.map(k => `
    <div class="blackboard-row">
      <div class="k">${esc(k)}</div>
      <div class="v">${esc(data[k])}</div>
    </div>
  `).join("");
}

function updateAgentFlowView(mode, activeAgent, statusText) {
  const prefix = mode === "ctf" ? "flow-" : "scan-flow-";
  const flowContainerId = mode === "ctf" ? "ctfAgentGraphFlow" : "scanAgentGraphFlow";
  const flowContainer = $(flowContainerId);
  if (!flowContainer) return;
  
  // Deactivate all nodes and links
  flowContainer.querySelectorAll(".v-node").forEach(node => {
    node.classList.remove("active");
    node.style.removeProperty("--c");
    const valEl = node.querySelector(".val");
    if (valEl) valEl.textContent = "Idle";
  });
  flowContainer.querySelectorAll(".v-link").forEach(link => {
    link.classList.remove("active", "pulse");
  });
  
  const sandboxEl = flowContainer.querySelector(".sandbox-node");
  if (sandboxEl) {
    sandboxEl.classList.remove("active");
    const val = sandboxEl.querySelector(".val");
    if (val) val.textContent = "Ready";
  }

  if (!activeAgent) return;
  
  let targetId = prefix + activeAgent;
  if (activeAgent === "tool_operator") targetId = prefix + "operator";
  
  const nodeEl = $(targetId);
  if (nodeEl) {
    nodeEl.classList.add("active");
    const scanColors = { recon: "--operator", analyst: "--verifier", advisor: "--planner", engineer: "--engineer" };
    const colorVar = mode === "ctf" ? AGENTS[activeAgent]?.varc : (scanColors[activeAgent] || "--planner");
    if (colorVar) {
      nodeEl.style.setProperty("--c", `var(${colorVar})`);
    }
    const valEl = nodeEl.querySelector(".val");
    if (valEl) {
      valEl.textContent = statusText || "Thinking...";
    }
    
    // Animate links depending on active state
    if (mode === "ctf") {
      const linkPO = $("link-p-o");
      const linkOV = $("link-o-v");
      const linkVS = $("link-v-s");
      
      if (activeAgent === "planner") {
        if (linkPO) linkPO.classList.add("active", "pulse");
      } else if (activeAgent === "tool_operator") {
        if (linkOV) linkOV.classList.add("active", "pulse");
        if (sandboxEl) {
          sandboxEl.classList.add("active");
          const val = sandboxEl.querySelector(".val");
          if (val) val.textContent = "Executing...";
        }
      } else if (activeAgent === "verifier") {
        if (linkVS) linkVS.classList.add("active", "pulse");
      }
    } else {
      // Scan mode
      const linkRA = $("link-r-a");
      const linkAAD = $("link-a-ad");
      const linkADE = $("link-ad-e");
      
      if (activeAgent === "recon") {
        if (linkRA) linkRA.classList.add("active", "pulse");
      } else if (activeAgent === "analyst") {
        if (linkAAD) linkAAD.classList.add("active", "pulse");
      } else if (activeAgent === "advisor") {
        if (linkADE) linkADE.classList.add("active", "pulse");
      }
    }
  }
}

async function loadSessionHistory(sessionFilename) {
  try {
    const res = await fetch(`/api/session/${sessionFilename}`);
    if (!res.ok) return;
    const text = await res.text();
    const lines = text.split("\n");
    
    // Clear everything first
    tools = 0; iters = 0;
    $("timeline").innerHTML = "";
    $("resultBox").innerHTML = "";
    $("ctfChatHub").innerHTML = "";
    ctfMetrics.planner = 0; ctfMetrics.tool_operator = 0; ctfMetrics.verifier = 0;
    ctfMsgCounts.planner = 0; ctfMsgCounts.tool_operator = 0; ctfMsgCounts.verifier = 0;
    for (const key in ctfBlackboard) delete ctfBlackboard[key];
    
    let solved = false;
    
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(line);
        if (e.event === "consensus_debate") {
          (e.discussion || []).forEach(d => {
            const sender = d.from;
            const msgText = d.msg;
            const color = sender.includes("Operator") ? "var(--operator)" : "var(--verifier)";
            addChatMsg("ctf-chat", sender, msgText, color);
          });
          
          const node = document.createElement("div");
          node.className = "ev debate-ev";
          node.style.setProperty("--c", "var(--verifier)");
          const ts = shortTime(e.ts);
          let body = "";
          (e.discussion || []).forEach(d => {
            body += `<div class="step"><b>${esc(d.from)}:</b> <span>${esc(d.msg)}</span></div>`;
          });
          node.innerHTML =
            `<div class="e-head"><span class="who">Consensus Debate</span>` +
            `<span class="what">Agents debating next steps</span><span class="ts">${ts}</span></div>` +
            `<div class="body">${body}</div>`;
          $("timeline").appendChild(node);
          continue;
        }
        const agent = e.agent in AGENTS ? e.agent : "orchestrator";
        if (e.event === "tool_executed") { tools++; }
        if (typeof e.turn === "number") { iters = Math.max(iters, e.turn + 1); }
        
        // Update metrics
        if (agent in ctfMetrics) {
          ctfMetrics[agent] += 150;
          ctfMsgCounts[agent] += 1;
          
          // Add to Chat Hub
          let chatMsgText = "";
          if (e.event === "plan_created") {
            chatMsgText = `I have formulated a new plan with ${(e.steps || []).length} steps targeting category "${e.category}".`;
          } else if (e.event === "tool_executed") {
            chatMsgText = `Executed tool "${e.tool_name}". Exit status: ${e.exit_code}. duration: ${Math.round(e.duration_ms || 0)}ms.`;
          } else if (e.event === "analysis") {
            chatMsgText = `Analyzing outputs. ${e.notes || ""}` + (e.flag_candidate ? ` Found candidate: ${e.flag_candidate}` : "");
          } else if (e.event === "routing_decision") {
            chatMsgText = `Routing decision: ${e.decision}. Rationale: ${e.reason}`;
          } else {
            chatMsgText = `State update: ${e.event}`;
          }
          addChatMsg("ctf-chat", AGENTS[agent].name, chatMsgText, cvar(AGENTS[agent].varc));
          
          // Update Blackboard values
          if (e.event === "plan_created") {
            ctfBlackboard["Target Category"] = e.category;
            ctfBlackboard["Plan Steps Count"] = (e.steps || []).length;
          } else if (e.event === "tool_executed") {
            ctfBlackboard["Last Run Tool"] = e.tool_name;
            ctfBlackboard["Last Exit Code"] = e.exit_code;
            ctfBlackboard["Total Tools Run"] = tools;
          } else if (e.event === "analysis") {
            ctfBlackboard["Last Verifier Notes"] = e.notes || "None";
            if (e.flag_candidate) ctfBlackboard["Flag Candidate"] = e.flag_candidate;
          } else if (e.event === "routing_decision") {
            ctfBlackboard["Last Routing Decision"] = e.decision;
            ctfBlackboard["Routing Rationale"] = e.reason;
          }
        }
        
        if (e.event === "challenge_received") {
          ctfBlackboard["Challenge Description Preview"] = (e.text_preview || "").slice(0, 100) + "...";
        }
        if (e.event === "flag_result") {
          if (e.confirmed) {
            solved = true;
            ctfBlackboard["Captured Flag"] = e.flag;
          }
        }
        
        renderEvent(e, agent);
      } catch (err) {
        // Skip malformed lines
      }
    }
    
    updateCtfMetricsDashboard();
    updateBlackboardView("ctf");
    updateAgentFlowView("ctf", null);
    
    if (solved) {
      setMetrics("solved", "ok");
      markResult("win", sessionFilename);
    } else {
      setMetrics("no flag", "bad");
      markResult("lose", sessionFilename);
    }
    $("mIter").textContent = iters;
    $("mTools").textContent = tools;
  } catch (err) {
    console.error("Failed to load session history:", err);
  }
}

// Click handlers for agent nodes
document.querySelectorAll(".pnode").forEach(n => {
  n.addEventListener("click", (e) => {
    // Avoid modal triggering when clicking on buttons inside node or if it's the result node
    if (e.target.closest("button") || e.target.closest("a")) return;
    const agentKey = n.dataset.agent || n.dataset.stage;
    if (agentKey && agentKey !== "result") {
      openAgentModal(agentKey);
    }
  });
});

$("modalClose").addEventListener("click", closeAgentModal);
$("agentModal").addEventListener("click", (e) => {
  if (e.target === $("agentModal")) closeAgentModal();
});

// Initialize thought bubble elements
document.querySelectorAll(".pnode").forEach(n => {
  if (!n.querySelector(".thought-bubble") && n.dataset.agent !== "result") {
    const bubble = document.createElement("div");
    bubble.className = "thought-bubble";
    n.appendChild(bubble);
  }
});

updateCtfMetricsDashboard();
updateScanMetricsDashboard();
loadChallenges();
