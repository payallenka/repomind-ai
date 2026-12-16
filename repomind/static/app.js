// RepoMind AI dashboard. Plain ES modules, no build step.
// Every string that comes from an audited repository is untrusted: it is only
// ever inserted with textContent or through esc().

const $ = (sel, root = document) => root.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const STAGES = [
  ["ingest", "Repository ingestion", "Cloning the repository"],
  ["index", "Code intelligence", "Parsing files and mapping how they import each other"],
  ["classify", "Classification", "Working out what kind of project this is"],
  ["knowledge", "Knowledge indexing", "Indexing the code so agents can look things up"],
  ["plan", "Supervisor plan", "Choosing agents and scanning for secrets"],
  ["agents", "Multi-agent review", "Specialist agents review the code, each with one AI pass"],
  ["verify", "Evidence verification", "Checking that every cited file, line and quote exists"],
  ["critic", "Critic", "Challenging serious findings and merging duplicates"],
  ["reproduce", "Reproduction", "Running tests for suspected bugs, when the sandbox is on"],
  ["score", "Scoring", "Turning measurements and findings into scores"],
  ["report", "Report", "Writing the report"],
];
const seconds = (s) => (s < 60 ? `${Math.round(s)}s` : `${Math.floor(s / 60)}m ${String(Math.round(s % 60)).padStart(2, "0")}s`);
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = ["verified", "potential", "unverified", "refuted"];
// "verified" means a tool or check found the cited evidence in the code, not that a person confirmed the problem.
const STATUS_LABELS = { verified: "evidence found" };
const statusLabel = (s) => STATUS_LABELS[s] || s;

const signedOutState = () => ({ token: null, me: null, audits: [], selected: null, poll: null, tab: "overview", filters: {} });
const state = { ...signedOutState(), token: localStorage.getItem("rm_token") };
const WELCOME = $("#main").innerHTML;

async function api(path, opts = {}) {
  const token = state.token;
  const headers = { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  const res = await fetch(path, { ...opts, headers });
  // The user signed out, or someone else signed in, while this was in flight: the reply is not theirs to see.
  if (state.token !== token) throw new Error("Signed out");
  if (res.status === 401 && token) { signOut(); throw new Error("Session expired"); }
  if (!res.ok) {
    let msg = `${res.status}`;
    try { const body = await res.json(); msg = Array.isArray(body.detail) ? body.detail.map((d) => d.msg.replace(/^Value error, /, "")).join("; ") : body.detail || msg; } catch {}
    throw new Error(msg);
  }
  const data = res.status === 204 ? null : await res.json();
  if (state.token !== token) throw new Error("Signed out");
  return data;
}

// ---------------------------------------------------------------- auth
let authMode = "login";
document.querySelectorAll("[data-auth]").forEach((b) => b.addEventListener("click", () => {
  authMode = b.dataset.auth;
  document.querySelectorAll("[data-auth]").forEach((x) => { x.classList.toggle("active", x === b); x.setAttribute("aria-selected", x === b); });
  $("#auth-error").textContent = "";
  document.querySelectorAll(".register-only").forEach((el) => el.classList.toggle("hidden", authMode !== "register"));
  $("#auth-submit").textContent = authMode === "login" ? "Sign in" : "Create account";
  $("#auth-form [name=password]").autocomplete = authMode === "login" ? "current-password" : "new-password";
}));

async function startSession(mode, body) {
  const out = await api(`/api/v1/auth/${mode}`, { method: "POST", body: JSON.stringify(body) });
  state.token = out.token;
  localStorage.setItem("rm_token", out.token);
  $("#auth-form").reset();
  await boot();
}

async function offerGuest() {
  // Not api(): that drops replies when the session changes, and an expired one is cleared while this is in flight.
  const guest = await fetch("/api/v1/auth/guest").then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (!guest) return;
  $("#guest-email").textContent = guest.email; $("#guest-password").textContent = guest.password;
  document.querySelectorAll(".guest-only").forEach((el) => el.classList.remove("hidden"));
  $("#guest-signin").addEventListener("click", async (e) => {
    $("#auth-error").textContent = "";
    e.target.disabled = true;
    try { await startSession("login", guest); } catch (err) { $("#auth-error").textContent = err.message; }
    e.target.disabled = false;
  });
}
// The homepage links to /app#guest and /app#register.
const entry = location.hash.slice(1);
if (entry) history.replaceState(null, "", location.pathname);
if (entry === "register") $("[data-auth=register]").click();
offerGuest().then(() => { if (entry === "guest" && !state.token) $("#guest-signin").click(); });

$("#auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  $("#auth-error").textContent = "";
  try {
    const body = { email: f.get("email"), password: f.get("password") };
    if (authMode === "register") Object.assign(body, { name: f.get("name") || f.get("email").split("@")[0], organisation: f.get("organisation") || "Personal" });
    await startSession(authMode, body);
  } catch (err) { $("#auth-error").textContent = err.message; }
});

function signOut() {
  if (state.token) fetch("/api/v1/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${state.token}` } }).catch(() => {});
  clearInterval(state.poll);
  localStorage.removeItem("rm_token");
  Object.assign(state, signedOutState());
  // Hiding the page is not enough: the next person to sign in here would find it still filled in.
  $("#main").innerHTML = WELCOME;
  for (const sel of ["#audit-list", "#org-select", "#user-name", "#audit-error", "#mode-note"]) $(sel).replaceChildren();
  $("#audit-form").reset(); $("#auth-form").reset();
  $("#app-view").classList.add("hidden"); $("#session").classList.add("hidden"); $("#auth-view").classList.remove("hidden");
}
$("#logout").addEventListener("click", signOut);
$("#knowledge-open").addEventListener("click", () => openKnowledge());
$("#main").addEventListener("click", (e) => {
  const sample = e.target.closest("[data-sample]");
  if (!sample) return;
  $("#repo-url").value = sample.dataset.sample;
  $("#audit-form").requestSubmit();
});

// ---------------------------------------------------------------- audits
$("#audit-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = e.target.querySelector("button");
  $("#audit-error").textContent = ""; btn.disabled = true;
  try {
    const out = await api("/api/v1/audits", { method: "POST", body: JSON.stringify({ repo_url: $("#repo-url").value.trim(), org_id: $("#org-select").value }) });
    // Serverless hosts stop work once a response is sent, so the audit runs inside a second request that stays
    // open until it finishes. Progress is polled separately; the run's own reply is not needed.
    if (out.run) api(out.run, { method: "POST" }).catch(() => loadAudits().catch(() => {}));
    $("#repo-url").value = "";
    await loadAudits();
    select(out.id);
  } catch (err) { $("#audit-error").textContent = err.message; }
  finally { btn.disabled = false; }
});

async function loadAudits() {
  state.audits = await api("/api/v1/audits?limit=50");
  const ul = $("#audit-list"); ul.replaceChildren();
  for (const a of state.audits) {
    const li = document.createElement("li");
    const b = document.createElement("button");
    b.className = a.id === state.selected ? "selected" : "";
    const repo = document.createElement("span"); repo.className = "repo"; repo.textContent = a.repo_url.replace("https://github.com/", "");
    const sc = document.createElement("b");
    sc.textContent = a.status === "completed" ? `${a.overall ?? "–"} ${a.grade}` : a.status;
    if (a.status !== "completed") sc.className = "muted small";
    const when = document.createElement("span"); when.className = "when"; when.textContent = new Date(a.created_at * 1000).toLocaleString();
    b.append(repo, sc, when);
    b.addEventListener("click", () => select(a.id));
    li.append(b); ul.append(li);
  }
}

async function select(id) {
  state.selected = id; clearInterval(state.poll);
  document.querySelectorAll("#audit-list button").forEach((b, i) => b.classList.toggle("selected", state.audits[i]?.id === id));
  const tick = async () => {
    let audit;
    try { audit = await api(`/api/v1/audits/${id}`); } catch (err) { if (state.selected === id) $("#main").textContent = err.message; return; }
    if (state.selected !== id) return;
    if (audit.status === "completed") { clearInterval(state.poll); renderReport(audit); loadAudits().catch(() => {}); }
    else if (audit.status === "failed") { clearInterval(state.poll); renderProgress(audit); loadAudits().catch(() => {}); }
    else renderProgress(audit);
  };
  await tick();
  if (state.selected !== id) return;  // another audit was opened, or the user signed out, while this loaded
  const a = state.audits.find((x) => x.id === id);
  if (!a || a.status === "queued" || a.status === "running") state.poll = setInterval(tick, 1500);
}

function renderProgress(audit) {
  const started = {}, last = {};
  for (const ev of audit.progress) { started[ev.stage] ??= ev.t; last[ev.stage] = ev; }
  const failed = audit.status === "failed";
  const done = STAGES.filter(([k]) => last[k]?.state === "done").length;
  const current = STAGES.find(([k]) => last[k]?.state === "running")?.[0];
  const t0 = audit.progress[0]?.t ?? audit.created_at;
  const end = failed ? (audit.finished_at ?? audit.progress.at(-1)?.t ?? t0) : Date.now() / 1000;

  // Agents report as they finish; the plan's detail lists all of them, in waves.
  const planned = (last.plan?.state === "done" ? last.plan.detail : "").match(/[a-z_]+/g) || [];
  const finished = Object.fromEntries(audit.progress.map((ev) => ev.detail.match(/^([a-z_]+) finished: (\d+) findings/)).filter(Boolean).map((m) => [m[1], m[2]]));
  const agents = planned.length && last.agents ? `<ul class="agent-chips">${planned.map((n) =>
    `<li class="${n in finished ? "done" : ""}">${esc(n.replace("_", " "))}${n in finished ? ` <span>${finished[n]}</span>` : ""}</li>`).join("")}</ul>` : "";

  const status = failed ? "Failed" : audit.status === "queued" ? "Waiting for a free worker" : `Step ${Math.min(done + 1, STAGES.length)} of ${STAGES.length}`;
  $("#main").innerHTML = `<div class="card progress-card">
    <div class="progress-head">
      <div><h2>${esc(audit.repo_url.replace("https://github.com/", ""))}</h2><p class="muted small">${esc(audit.repo_url)}</p></div>
      <div class="progress-meta"><b class="${failed ? "error" : ""}">${status}</b><span class="muted small">${seconds(Math.max(0, end - t0))} elapsed</span></div>
    </div>
    <div class="progress-bar ${failed ? "failed" : ""}" role="progressbar" aria-valuemin="0" aria-valuemax="${STAGES.length}" aria-valuenow="${done}"><i style="width:${(100 * done) / STAGES.length}%"></i></div>
    ${failed ? `<p class="notice failed">${esc(audit.error)}</p>` : ""}
    <ol class="timeline">${STAGES.map(([k, label, what]) => {
      const ev = last[k];
      const cls = !ev ? (failed ? "skipped" : "pending") : ev.state === "done" ? "done" : failed ? "failed" : "running";
      const took = ev?.state === "done" ? seconds(ev.t - started[k]) : cls === "running" ? seconds(Date.now() / 1000 - started[k]) : "";
      let detail = cls === "done" ? ev.detail : cls === "running" ? (ev.detail && k !== "ingest" ? ev.detail : what) : what;
      if (k === "plan" && cls === "done" && planned.length) detail = `${planned.length} agents, in ${ev.detail.split("->").length} waves; secret scan done`;
      if (k === "agents" && cls === "running" && planned.length) detail = `${Object.keys(finished).length} of ${planned.length} agents finished`;
      return `<li class="${cls}" ${k === current ? 'aria-current="step"' : ""}>
        <span class="mark" aria-hidden="true"></span>
        <div class="step"><b>${label}</b><span class="detail">${esc(detail)}</span>${k === "agents" ? agents : ""}</div>
        <span class="took">${took}</span></li>`;
    }).join("")}</ol>
    ${failed ? "" : `<p class="muted small">You can leave this page: the audit keeps running and appears under Audits when it is done.</p>`}
  </div>`;
}

// ---------------------------------------------------------------- report
function color(score) {
  if (score == null) return "var(--line-2)";
  return score >= 85 ? "var(--ok)" : score >= 70 ? "#84cc16" : score >= 55 ? "var(--warn)" : score >= 40 ? "#f97316" : "var(--bad)";
}

function renderReport(audit) {
  state.current = audit;
  const r = audit.report;
  const s = r.scores;
  const main = $("#main");
  const commit = r.repository.commit ? r.repository.commit.slice(0, 8) : "working tree";
  main.innerHTML = `
    <section class="card report-head">
      <div class="ring" style="--v:${s.overall ?? 0};--ring-color:${color(s.overall)}"><div><div><div class="num">${s.overall ?? "–"}</div><div class="grade">Grade ${esc(s.grade)}</div><div class="muted small">${s.overall == null ? "Not scored" : `${esc(s.assessment_scope)} coverage`}</div></div></div></div>
      <div>
        <h2>${esc(r.repository.name)} <span class="muted small">@ ${esc(commit)}</span></h2>
        <div class="muted small">${esc(r.repository.url)}</div>
        <div class="chips"><span class="chip primary">${esc(r.classification.label)}</span>${r.classification.traits.map((t) => `<span class="chip" title="${esc((r.classification.evidence[t] || []).join("; "))}">${esc(t)}</span>`).join("")}</div>
        <div class="kpis">
          <div class="kpi"><b>${r.repository.loc.toLocaleString()}</b><span>lines of code</span></div>
          <div class="kpi"><b>${r.finding_stats.total - r.finding_stats.by_status.refuted}</b><span>findings</span></div>
          <div class="kpi"><b>${r.finding_stats.by_status.verified}</b><span>evidence found</span></div>
          <div class="kpi"><b>${Math.round(s.parameter_coverage * 100)}%</b><span>parameters assessed</span></div>
          <div class="kpi"><b>${r.duration_s}s</b><span>audit time</span></div>
          <div class="kpi"><b>${llmKpi(r.llm)}</b><span>LLM reviews done</span></div>
        </div>
      </div>
    </section>
    <section class="card"><h3>Category scores</h3>${s.score_reason ? `<p class="notice">${esc(s.score_reason)} The findings below still apply.</p>` : ""}
      <p class="muted small">Weights of categories that do not apply are redistributed; the second number is the effective weight.</p>
      <div class="cats">${s.categories.map((c) => `
        <div class="cat ${c.score == null ? "na" : ""}" title="${esc(c.reason || "")}">
          <span>${esc(c.name)}${c.score != null ? `<small class="assessed">${Math.round(c.coverage * 100)}% of checks assessed</small>` : ""}</span><div class="bar"><i style="width:${c.score ?? 0}%;background:${color(c.score)}"></i></div>
          <span class="score">${c.score ?? "N/A"}</span><span class="w">${c.weight}% → ${c.effective_weight}%</span>
        </div>`).join("")}</div>
    </section>
    <div class="tabs" role="tablist">${["overview", "findings", "architecture", "parameters", "agents"].map((t) =>
      `<button class="tab ${state.tab === t ? "active" : ""}" data-tab="${t}" role="tab">${t[0].toUpperCase() + t.slice(1)}</button>`).join("")}</div>
    <section id="tab-body"></section>`;
  main.querySelectorAll("[data-tab]").forEach((b) => b.addEventListener("click", () => { state.tab = b.dataset.tab; renderReport(audit); }));
  ({ overview, findings, architecture, parameters, agents })[state.tab](r, $("#tab-body"));
}

function overview(r, el) {
  el.innerHTML = `<div class="grid2">
    <div class="card"><h3>Highest-impact fixes</h3><ul class="plain">${r.top_fixes.map((f) => `
      <li><span class="sev ${f.severity}">${f.severity}</span> <span class="status ${f.status}">${statusLabel(f.status)}</span> <b>${esc(f.title)}</b>
      ${f.location ? `<div class="muted small"><code>${esc(f.location)}</code></div>` : ""}<div class="small">${esc(f.recommendation)}</div></li>`).join("") || "<li class='muted'>No actionable findings.</li>"}</ul></div>
    <div class="card"><h3>Strengths</h3><ul class="plain">${r.strengths.map((x) => `<li class="good"><b>${esc(x.parameter)}</b> <span class="muted small">${esc(x.category)} · ${x.score}</span><div class="small muted">${esc(x.rationale)}</div></li>`).join("") || "<li class='muted'>None above 85.</li>"}</ul></div>
  </div>
  ${r.memory && r.memory.downgraded && r.memory.downgraded.length ? `<p class="notice" style="margin-top:1rem">${r.memory.downgraded.length} finding${r.memory.downgraded.length === 1 ? "" : "s"} matched past false alarms and ${r.memory.downgraded.length === 1 ? "is" : "are"} shown at info severity, with the reason, in Findings.</p>` : ""}
  <div class="card" style="margin-top:1rem"><h3>Limitations of this audit</h3><ul class="plain">${r.limitations.map((l) => `<li class="small">${esc(l)}</li>`).join("")}</ul></div>`;
}

// People's verdicts on findings: recalled by later audits in the same workspace (see repomind/memory.py).
function verdictBox(x) {
  const wrap = document.createElement("div");
  wrap.className = "verdict";
  const given = (state.current.verdicts || {})[x.id];
  if (given) {
    wrap.textContent = `You marked this as ${given.verdict === "true" ? "a real issue" : "a false alarm"}. Later audits in this workspace remember it.`;
    wrap.classList.add("muted", "small");
    return wrap;
  }
  if (state.me && state.me.guest) {
    wrap.textContent = "Create a free account to mark findings as real or false alarms; RepoMind remembers them in later audits.";
    wrap.classList.add("muted", "small");
    return wrap;
  }
  const label = document.createElement("span"); label.className = "small muted"; label.textContent = "Is this right?";
  const real = document.createElement("button"); real.type = "button"; real.className = "ghost"; real.textContent = "Real issue";
  const fa = document.createElement("button"); fa.type = "button"; fa.className = "ghost"; fa.textContent = "False alarm";
  const form = document.createElement("form"); form.className = "hidden verdict-form";
  const reason = document.createElement("textarea"); reason.required = true; reason.minLength = 5; reason.maxLength = 500; reason.rows = 2;
  const save = document.createElement("button"); save.type = "submit"; save.textContent = "Save";
  const err = document.createElement("span"); err.className = "error small";
  form.append(reason, save, err);
  let verdict = null;
  const open = (v) => {
    verdict = v; form.classList.remove("hidden");
    reason.placeholder = v === "true" ? "Why it is a real problem (helps RepoMind keep similar findings)" : "Why it is not a problem, e.g. \"sample password in a test fixture\"";
    reason.focus();
  };
  real.addEventListener("click", () => open("true"));
  fa.addEventListener("click", () => open("false"));
  form.addEventListener("submit", async (e) => {
    e.preventDefault(); err.textContent = ""; save.disabled = true;
    try {
      const out = await api(`/api/v1/audits/${state.current.id}/findings/${x.id}/verdict`, { method: "POST", body: JSON.stringify({ verdict, reason: reason.value }) });
      state.current.verdicts = { ...(state.current.verdicts || {}), [x.id]: { verdict: out.verdict, case_id: out.case_id } };
      wrap.replaceWith(verdictBox(x));
    } catch (ex) { err.textContent = ex.message; save.disabled = false; }
  });
  wrap.append(label, real, fa, form);
  return wrap;
}

function findings(r, el) {
  const cats = Object.fromEntries(r.scores.categories.map((c) => [c.key, c.name]));
  const f = state.filters;
  const sel = (name, values, labels = {}) => `<select data-f="${name}"><option value="">All ${name}</option>${values.map((v) => `<option value="${esc(v)}" ${f[name] === v ? "selected" : ""}>${esc(labels[v] || v)}</option>`).join("")}</select>`;
  el.innerHTML = `<div class="card"><div class="filters">${sel("category", Object.keys(cats), cats)}${sel("severity", SEVERITIES)}${sel("status", STATUSES, STATUS_LABELS)}
    <span class="muted small" id="fcount"></span></div><div id="flist"></div></div>`;
  el.querySelectorAll("[data-f]").forEach((s) => s.addEventListener("change", () => { f[s.dataset.f] = s.value; findings(r, el); }));
  const list = r.findings.filter((x) => (!f.category || x.category === f.category) && (!f.severity || x.severity === f.severity) && (!f.status || x.status === f.status));
  $("#fcount", el).textContent = `${list.length} of ${r.findings.length}`;
  const tpl = $("#finding-tpl");
  const box = $("#flist", el);
  for (const x of list) {
    const node = tpl.content.firstElementChild.cloneNode(true);
    node.classList.toggle("refuted", x.status === "refuted");
    $(".sev", node).textContent = x.severity; $(".sev", node).classList.add(x.severity);
    $(".status", node).textContent = statusLabel(x.status); $(".status", node).classList.add(x.status);
    $(".ftitle", node).textContent = x.title;
    const ev0 = x.evidence[0];
    $(".floc", node).textContent = ev0 ? `${ev0.file}${ev0.line_start ? ":" + ev0.line_start : ""}` : "repository-wide";
    const body = $(".fbody", node);
    const add = (tag, text, cls) => { const n = document.createElement(tag); n.textContent = text; if (cls) n.className = cls; body.append(n); return n; };
    add("div", `${cats[x.category] || x.category} · ${x.parameter} · ${x.agent} agent · source: ${x.source} · ${x.kind} · confidence ${Math.round(x.confidence * 100)}%`, "muted small");
    add("p", x.description);
    if (x.recommendation) { const p = add("p", ""); const b = document.createElement("b"); b.textContent = "Recommendation: "; p.append(b, x.recommendation); }
    for (const ev of x.evidence) {
      add("div", `${ev.file}${ev.line_start ? `:${ev.line_start}${ev.line_end && ev.line_end !== ev.line_start ? "-" + ev.line_end : ""}` : ""}${ev.note ? " — " + ev.note : ""}`, "small");
      if (ev.snippet) add("pre", ev.snippet);
    }
    if (x.memory) {
      const m = add("div", "", "notice memory-note");
      const b = document.createElement("b"); b.textContent = "Remembered: likely a false alarm. ";
      m.append(b, `${x.memory.reason} Shown at info severity (was ${x.memory.original_severity}); it no longer affects the score.`);
    }
    if (x.corroborated_by.length) add("div", "Corroborated by: " + x.corroborated_by.join("; "), "notes");
    if (x.critic_notes.length) add("div", "Verification and critic: " + x.critic_notes.join("; "), "notes");
    if (x.status !== "refuted") body.append(verdictBox(x));
    box.append(node);
  }
}

let mermaidMod = null;
async function architecture(r, el) {
  const a = r.architecture;
  el.innerHTML = `<div class="card"><h3>Generated architecture</h3><div class="diagram" id="diagram"><span class="muted">Rendering…</span></div></div>
    <div class="grid2" style="margin-top:1rem">
      <div class="card"><h3>Components</h3><ul class="plain">${Object.values(a.components).map((c) => `<li>${esc(c)}</li>`).join("") || "<li class='muted'>None detected</li>"}</ul>
        <h3 style="margin-top:1rem">Layers</h3><p>${a.layers.map(esc).join(", ") || "<span class='muted'>No layering detected</span>"}</p>
        <h3>Single instances without replication</h3><p>${a.single_points_of_failure.map(esc).join(", ") || "<span class='muted'>None detected</span>"}</p></div>
      <div class="card"><h3>Package dependencies</h3><table><tbody>${Object.entries(a.package_edges).map(([k, v]) => `<tr><td><code>${esc(k)}</code></td><td class="num">${v}</td></tr>`).join("") || "<tr><td class='muted'>No cross-package imports</td></tr>"}</tbody></table></div>
    </div>`;
  const box = $("#diagram", el);
  try {
    mermaidMod = mermaidMod || (await import("https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs")).default;
    mermaidMod.initialize({ startOnLoad: false, theme: "dark", securityLevel: "strict" });
    const { svg } = await mermaidMod.render(`m${Date.now()}`, a.diagram);
    box.innerHTML = svg;
  } catch {
    box.replaceChildren(Object.assign(document.createElement("pre"), { textContent: a.diagram }));
  }
}

function parameters(r, el) {
  el.innerHTML = r.scores.categories.map((c) => `<div class="card" style="margin-bottom:1rem">
    <h3>${esc(c.name)} <span class="muted small">${c.score ?? "N/A"}${c.coverage != null && c.parameters.length ? ` · ${Math.round(c.coverage * 100)}% of parameters assessed` : ""}</span></h3>
    ${c.parameters.length ? `<table><thead><tr><th>Parameter</th><th>Method</th><th class="num">Base</th><th class="num">Penalty</th><th class="num">Score</th><th>Evidence</th></tr></thead><tbody>
    ${c.parameters.map((p) => `<tr><td>${esc(p.name)}</td><td class="muted small">${esc(p.method)}${p.source ? ` · ${esc(p.source)}` : ""}</td>
      <td class="num">${p.base ?? "–"}</td><td class="num">${p.penalty ? "−" + p.penalty : ""}</td><td class="num"><b style="color:${color(p.score)}">${p.score ?? "n/a"}</b></td><td class="small">${esc(p.rationale)}</td></tr>`).join("")}
    </tbody></table>` : `<p class="muted">${esc(c.reason || "")}</p>`}</div>`).join("");
}

// "5/7" = reviews completed out of those attempted. Reports saved before coverage existed only say on/off.
function llmKpi(llm) {
  if (!llm.enabled) return "off";
  const c = llm.coverage;
  return c ? `${c.reviewed}/${c.reviewed + c.failed}` : "on";
}

function agents(r, el) {
  const u = r.llm.usage;
  el.innerHTML = `<div class="card"><h3>Agents</h3><table><thead><tr><th>Agent</th><th>Category</th><th class="num">Findings</th><th class="num">Time</th><th>LLM</th><th>Notes</th></tr></thead><tbody>
    ${r.agents.map((a) => `<tr><td>${esc(a.agent)}</td><td>${esc(a.category)}</td><td class="num">${a.findings}</td><td class="num">${a.duration_s}s</td><td>${a.llm === true ? "yes" : a.llm && a.llm !== "off" ? esc(a.llm) : "–"}</td><td class="small muted">${esc(a.errors.join("; "))}</td></tr>`).join("")}
    </tbody></table>
    ${r.plan.skipped.length ? `<p class="muted small">Skipped by the supervisor: ${r.plan.skipped.map((s) => `${esc(s.agent)} (${esc(s.reason)})`).join("; ")}</p>` : ""}</div>
    <div class="grid2" style="margin-top:1rem">
      <div class="card"><h3>Pipeline timings</h3><table><tbody>${Object.entries(r.timings).map(([k, v]) => `<tr><td>${esc(k)}</td><td class="num">${v}s</td></tr>`).join("")}</tbody></table></div>
      <div class="card"><h3>Verification</h3><ul class="plain small">${[...r.verification.reproduction, ...r.verification.critic.slice(0, 12)].map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
        ${u ? `<h3 style="margin-top:1rem">LLM usage</h3><p class="small">${esc(r.llm.provider || "")} · ${esc(r.llm.model)}${u.fallback_model ? ` → ${esc(u.fallback_model)} (daily quota spent)` : ""} · ${u.calls} calls · ${u.input_tokens.toLocaleString()} input / ${u.output_tokens.toLocaleString()} output tokens · ${u.seconds}s</p>` : ""}</div>
    </div>`;
}

// ---------------------------------------------------------------- boot
async function boot() {
  if (!state.token) { $("#auth-view").classList.remove("hidden"); return; }
  try { state.me = await api("/api/v1/me"); } catch { signOut(); return; }
  $("#auth-view").classList.add("hidden"); $("#app-view").classList.remove("hidden"); $("#session").classList.remove("hidden");
  $("#user-name").textContent = state.me.email;
  const orgSel = $("#org-select"); orgSel.replaceChildren();
  for (const o of state.me.orgs) orgSel.append(new Option(`${o.name} (${o.role})`, o.id));
  $("#mode-note").textContent = `LLM review ${state.me.llm_enabled ? "on" : "off"} · sandboxed test execution ${state.me.sandbox_enabled ? "on" : "off"}${state.me.guest ? " · other guests can see your audits" : ""}`;
  await loadAudits();
  if (state.audits[0]) select(state.audits[0].id);
}
boot();


// ---------------------------------------------------------------- knowledge: what the reviewers work from
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text != null) n.textContent = text; if (cls) n.className = cls; return n; };

async function openKnowledge(tab) {
  state.selected = null; clearInterval(state.poll);
  document.querySelectorAll("#audit-list button").forEach((b) => b.classList.remove("selected"));
  state.ktab = tab || state.ktab || "memory";
  const main = $("#main");
  main.replaceChildren(el("p", "Loading…", "muted"));
  try {
    state.knowledge = await api(`/api/v1/knowledge?org_id=${encodeURIComponent($("#org-select").value)}`);
  } catch (err) { main.replaceChildren(el("p", err.message, "error")); return; }
  renderKnowledge();
}

function renderKnowledge() {
  const k = state.knowledge, main = $("#main");
  const head = el("section", null, "card");
  head.append(el("h2", "Knowledge"), el("p",
    "Everything RepoMind's reviewers work from: what it remembers from people's verdicts, what each agent checks, how scores are " +
    "weighted, and the exact instructions the model receives.", "muted"));
  const tabs = el("div", null, "tabs");
  tabs.setAttribute("role", "tablist");
  const names = { memory: "Memory", agents: "Agents", rubric: "Rubric", model: "Model and rules" };
  for (const [key, label] of Object.entries(names)) {
    const b = el("button", label, `tab ${state.ktab === key ? "active" : ""}`);
    b.type = "button"; b.setAttribute("role", "tab");
    b.addEventListener("click", () => { state.ktab = key; renderKnowledge(); });
    tabs.append(b);
  }
  const body = el("section");
  main.replaceChildren(head, tabs, body);
  ({ memory: kMemory, agents: kAgents, rubric: kRubric, model: kModel })[state.ktab](k, body);
}

function kMemory(k, body) {
  const mine = k.memory.workspace, shared = k.memory.shared;
  const intro = el("div", null, "card");
  intro.append(el("p", `${mine.length} verdict${mine.length === 1 ? "" : "s"} from your workspace and ${shared.length} built-in cases. ` +
    "In every audit, a finding that repeats a past one on the same code takes its verdict; a similar finding is judged by the model " +
    "against up to four past verdicts on the same check. A match is never removed, only shown at info severity with the reason."));
  intro.append(el("p", "Built-in cases ship with RepoMind: every finding it reported on seven public repositories was checked " +
    "by hand against the code and labelled. Your workspace's cases are the findings you mark as Real issue or False alarm in " +
    "an audit's Findings tab; they apply only to this workspace.", "muted small"));
  if (!k.memory.can_teach) intro.append(el("p", "Guests cannot add verdicts, because the guest workspace is shared.", "muted small"));
  const filters = el("div", null, "filters");
  const q = el("input"); q.type = "search"; q.placeholder = "Search title, reason, file or code"; q.setAttribute("aria-label", "Search memory");
  const verdict = el("select"); verdict.setAttribute("aria-label", "Verdict");
  for (const [v, t] of [["", "All verdicts"], ["false", "False alarms"], ["true", "Real issues"]]) verdict.append(new Option(t, v));
  const source = el("select"); source.setAttribute("aria-label", "Source");
  for (const [v, t] of [["", "All cases"], ["workspace", "Your workspace"], ["shared", "Built in"]]) source.append(new Option(t, v));
  const count = el("span", "", "muted small");
  filters.append(q, verdict, source, count);
  intro.append(filters);
  const list = el("div", null, "kcases");
  body.append(intro, list);
  const all = [...mine.map((c) => ({ ...c, scope: "workspace" })), ...shared.map((c) => ({ ...c, scope: "shared" }))];
  const role = (state.me.orgs.find((o) => o.id === $("#org-select").value) || {}).role;
  const draw = () => {
    const term = q.value.trim().toLowerCase();
    const shown = all.filter((c) => (!verdict.value || c.verdict === verdict.value) && (!source.value || c.scope === source.value) &&
      (!term || [c.title, c.reason, c.file, c.code, c.agent, c.parameter, c.repo, c.repo_url].join(" ").toLowerCase().includes(term)));
    count.textContent = `${shown.length} of ${all.length}`;
    list.replaceChildren();
    for (const c of shown.slice(0, 200)) {
      const d = el("details", null, "kcase");
      const sum = el("summary");
      sum.append(el("span", c.verdict === "false" ? "False alarm" : "Real issue", `chip ${c.verdict === "false" ? "fa" : "real"}`),
        el("b", c.title), el("span", `${c.agent} · ${c.parameter} · ${c.scope === "shared" ? "built in" : "your workspace"} · ${repoName(c)}`, "muted small"));
      d.append(sum, el("p", c.reason));
      const where = el("div", null, "small");
      where.append(linkOrText(repoName(c), c.repo_url));
      if (c.file) where.append(" · ", linkOrText(c.file, c.repo_url && c.repo_url.replace("/tree/", "/blob/") + "/" + c.file));
      if (c.repo_url && /\/tree\/[0-9a-f]{7,}/.test(c.repo_url)) where.append(el("span", ` · commit ${c.repo_url.split("/tree/")[1].slice(0, 7)}`, "muted"));
      d.append(where);
      if (c.code) d.append(el("pre", c.code));
      if (c.scope === "workspace" && (c.mine || role === "owner" || role === "admin")) {
        const del = el("button", "Forget this verdict", "ghost"); del.type = "button";
        del.addEventListener("click", async () => {
          del.disabled = true;
          try {
            await api(`/api/v1/memory/${c.id}?org_id=${encodeURIComponent($("#org-select").value)}`, { method: "DELETE" });
            openKnowledge("memory");
          } catch (err) { del.disabled = false; del.after(el("span", err.message, "error small")); }
        });
        d.append(del);
      }
      list.append(d);
    }
    if (shown.length > 200) list.append(el("p", `Showing 200 of ${shown.length}; search to narrow down.`, "muted small"));
    if (!shown.length) list.append(el("p", source.value === "workspace" && !mine.length
      ? "Your workspace has no verdicts yet. Open an audit, go to Findings, and mark a finding as Real issue or False alarm with a reason; it will appear here and be used in this workspace's next audits."
      : "No cases match.", "muted"));
  };
  for (const c of [q, verdict, source]) c.addEventListener("input", draw);
  draw();
}

function repoName(c) {
  const m = (c.repo_url || "").match(/^https?:\/\/[^/]+\/([^/]+\/[^/]+)/);
  return m ? m[1] : c.repo;
}

function linkOrText(text, href) {
  if (!href || !/^https?:\/\//.test(href)) return el("span", text);
  const a = el("a", text); a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer";
  return a;
}

function kAgents(k, body) {
  const grid = el("div", null, "kgrid");
  for (const a of k.agents) {
    const card = el("div", null, "card");
    card.append(el("h3", a.name.replace(/_/g, " ")), el("div", `Category: ${a.category}`, "muted small"), el("p", a.about));
    if (a.ai_focus) {
      const p = el("p", null, "small"); p.append(el("b", "AI review: "), a.ai_focus); card.append(p);
      if (a.ai_scores.length) card.append(el("div", `The model scores: ${a.ai_scores.join(", ")}`, "muted small"));
    } else card.append(el("p", "Rules only: no AI review.", "muted small"));
    if (a.depends_on.length) card.append(el("div", `Runs after: ${a.depends_on.join(", ")}`, "muted small"));
    grid.append(card);
  }
  body.append(grid);
}

function kRubric(k, body) {
  const wrap = el("div", null, "card");
  wrap.append(el("p", "Weights add up to 100. A category that does not apply to a repository is marked N/A and its weight is shared " +
    "among the others.", "muted small"));
  for (const c of k.rubric.categories) {
    const d = el("details", null, "kcase");
    const sum = el("summary");
    sum.append(el("b", c.name), el("span", `${c.weight}%`, "chip"),
      el("span", c.applies_when && c.applies_when.length ? `only for: ${c.applies_when.join(", ")}` : "always applies", "muted small"));
    d.append(sum);
    const ul = el("ul", null, "plain");
    for (const p of c.parameters) {
      const li = el("li", null, "small");
      li.append(el("b", p.name), ` · ${p.method}`);
      if (p.applies_when && p.applies_when.length) li.append(el("span", ` (only for: ${p.applies_when.join(", ")})`, "muted"));
      ul.append(li);
    }
    d.append(ul);
    wrap.append(d);
  }
  body.append(wrap);
}

function kModel(k, body) {
  const m = el("div", null, "card");
  m.append(el("h3", "Model"), el("p", k.model.enabled ? `AI review is on: ${k.model.model} via ${k.model.provider}.` :
    "AI review is off on this server: only the rule-based checks and exact-repeat memory run."));
  const s = el("div", null, "card");
  s.append(el("h3", "Safeguards"));
  const ul = el("ul", null, "plain");
  for (const g of k.safeguards) ul.append(el("li", g, "small"));
  s.append(ul);
  const i = el("div", null, "card");
  i.append(el("h3", "Instructions the model receives"),
    el("p", "Sent with every review, before the code excerpts and the agent's focus.", "muted small"), el("pre", k.instructions));
  body.append(m, s, i);
}
