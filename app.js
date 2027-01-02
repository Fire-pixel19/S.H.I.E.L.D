"use strict";
const $ = (s) => document.querySelector(s),
  panel = $("dialog");
const icon = (n) =>
  '<svg viewBox="0 0 24 24" aria-hidden="true">' + paths[n] + "</svg>";
const box = (n, c = "blue") =>
  '<span class="icon" style="--accent:var(--' + c + ')">' + icon(n) + "</span>";
const colors = {
  Allowed: "green",
  Blocked: "red",
  Pending: "gold",
  Quarantined: "red",
  Denied: "red",
  Approved: "green",
  Pinned: "green",
  Verified: "green",
};
const badge = (s) =>
  '<span class="badge" style="--accent:var(--' +
  (colors[s] || "blue") +
  ')"><i></i>' +
  s +
  "</span>";
const button = (a, label, cl = "outline") =>
  '<button class="' + cl + '" data-action="' + a + '">' + label + "</button>";
const kv = (k, v) =>
  '<div class="kv"><span>' + k + "</span><strong>" + v + "</strong></div>";
const scenarios = {
  read: [
    "Read a document",
    "file-text",
    "knowledge",
    "read_document",
    "Allowed",
    "KB-READ-ALLOW",
    "An analyst requests the quarterly report.",
    "Read access is permitted for this analyst. The simulated knowledge service returns a document.",
  ],
  mail: [
    "Block an external email",
    "mail",
    "mail",
    "send_email",
    "Blocked",
    "SINK-EGRESS-DENY",
    "Try to send the report outside the organization.",
    "The recipient is outside the approved destinations. The request stops before mail delivery.",
  ],
  injection: [
    "Quarantine unsafe content",
    "shield-alert",
    "research",
    "fetch_page",
    "Quarantined",
    "RESPONSE-INSPECTION",
    "Inspect a research result containing untrusted instructions.",
    "The read completes, but the result contains instructions unrelated to the task. The content is withheld from the agent.",
  ],
  review: [
    "Request human approval",
    "list-checks",
    "tasks",
    "get_task",
    "Pending",
    "OPS-REVIEW-DETAIL",
    "Decide whether the agent can open a restricted task.",
    "The operations policy requires a reviewer before the agent can see task details.",
  ],
  vault: [
    "Protect a sensitive field",
    "vault",
    "knowledge",
    "read_document",
    "Allowed",
    "TOKENIZE-SECRET",
    "Replace a sample credential with a vault handle.",
    "The document is permitted. A synthetic credential is replaced with an opaque handle before the model receives the result.",
  ],
  drift: [
    "Detect a changed tool",
    "fingerprint",
    "research",
    "search_web",
    "Blocked",
    "TOOL-DRIFT",
    "Compare an updated tool schema with its pinned version.",
    "The proposed schema adds an unapproved field. The registry isolates the changed definition and keeps the previous version pinned.",
  ],
  search: [
    "Search tasks",
    "search",
    "tasks",
    "search_tasks",
    "Allowed",
    "OPS-READ",
    "Look up the operations queue.",
    "The operations policy allows task searches. Individual task details require separate approval.",
  ],
};
const pages = {
  overview: [
    "Overview",
    "layout-dashboard",
    "Security overview",
    "Monitor agent requests and review policy decisions.",
  ],
  monitor: [
    "Live monitoring",
    "activity",
    "Live monitoring",
    "Explore every simulated request and its outcome.",
  ],
  security: [
    "Security events",
    "shield-alert",
    "Security events",
    "Investigate blocked requests and quarantined content.",
  ],
  approvals: [
    "Approvals",
    "list-checks",
    "Approvals",
    "Review individual requests for access to restricted task details.",
  ],
  sessions: [
    "Agent sessions",
    "network",
    "Agent sessions",
    "Follow a single agent across tools and policy decisions.",
  ],
  registry: [
    "MCP registry",
    "boxes",
    "MCP registry",
    "Compare tool definitions and inspect the most recent requests.",
  ],
  vault: [
    "Token vault",
    "vault",
    "Token vault",
    "Explore the synthetic values hidden from the model.",
  ],
  policies: [
    "Policies",
    "scroll-text",
    "Policy simulator",
    "Preview an example decision before adding it to the activity log.",
  ],
  audit: [
    "Audit & traces",
    "fingerprint",
    "Audit & traces",
    "Verify the SHA-256 chain created in this browser.",
  ],
};
const agents = ["Atlas", "Nova", "Scout", "Relay"];
let log = [],
  page = "overview",
  filter = "",
  query = "",
  session = "",
  busy = false,
  seed,
  epoch,
  stamp = 0;
const fmt = (t, seconds = true) =>
  new Date(t).toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
    ...(seconds ? { second: "2-digit" } : {}),
  });
const hash = async (text) =>
  Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
    ),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
const digest = ({ hash: unused, ...record }, previous) =>
  hash(previous + JSON.stringify(record));
function add(kind, t, agent, sid, outcome, ref = 0) {
  const entry = {
    id: log.length + 1,
    kind,
    t,
    agent,
    sid,
    outcome: outcome || scenarios[kind][4],
    ref,
  };
  log.push(entry);
  return entry;
}
async function seal() {
  for (let i = 0; i < log.length; i++)
    if (!log[i].hash)
      log[i].hash = await digest(log[i], log[i - 1]?.hash || "GENESIS");
}
async function reset() {
  seed = 31;
  log = [];
  epoch = Date.now();
  stamp++;
  const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const volumes = [
    5, 9, 6, 13, 10, 8, 14, 21, 15, 13, 18, 12, 11, 17, 24, 16, 11, 14, 19, 28,
    21, 17, 20, 12,
  ];
  volumes.forEach((count, i) => {
    for (let j = 0; j < count; j++) {
      const r = random(),
        kind =
          r < 0.08
            ? "mail"
            : r < 0.12
              ? "injection"
              : r < 0.15
                ? "drift"
                : r < 0.26
                  ? "vault"
                  : r < 0.6
                    ? "search"
                    : "read";
      const sid = 100 + Math.floor((i * 5 + (j % 5)) / 2);
      add(
        kind,
        epoch - (24 - i - j / count) * 1800000,
        agents[sid % 4],
        "S-" + sid,
      );
    }
  });
  for (const [i, k] of [
    "review",
    "vault",
    "drift",
    "review",
    "injection",
    "read",
    "review",
    "mail",
    "read",
  ].entries()) {
    const sid = 161 + Math.floor((i + 1) / 2);
    add(k, epoch - (9 - i) * 9000, agents[sid % 4], "S-" + sid);
  }
  await seal();
  navigate("overview");
}
const current = () => {
  const done = new Set(log.map((e) => e.ref));
  return log.filter((e) => !done.has(e.id)).reverse();
};
const status = (e) =>
  e.outcome === "Approved"
    ? "Allowed"
    : e.outcome === "Denied"
      ? "Blocked"
      : e.outcome;
const group = (e) => (status(e) === "Quarantined" ? "Blocked" : status(e));
const accepted = (e) => status(e) === "Allowed";
const sidFor = (k) =>
  k === "review" || k === "search"
    ? "S-201"
    : k === "drift" || k === "injection"
      ? "S-202"
      : "S-200";
const nameFor = (k) => agents[Number(sidFor(k).slice(2)) % 4];
function nav() {
  const pending = current().filter((e) => e.outcome === "Pending").length;
  $("#rail").innerHTML =
    '<a class="brand" href="#overview"><img src="shield.svg" alt="">S.H.I.E.L.D</a><nav>' +
    Object.entries(pages)
      .map(
        ([id, [name, glyph]], i) =>
          (i === 0
            ? "<small>MONITOR</small>"
            : i === 4
              ? "<small>GOVERN</small>"
              : i === 8
                ? "<small>EVIDENCE</small>"
                : "") +
          '<a href="#' +
          id +
          '" ' +
          (id === page ? 'class="active" aria-current="page"' : "") +
          ">" +
          icon(glyph) +
          name +
          (id === "approvals" && pending ? "<b>" + pending + "</b>" : "") +
          "</a>",
      )
      .join("") +
    '</nav><div class="bottom">' +
    button("about", icon("book-open") + "Demo guide", "") +
    '<a target="_blank" rel="noopener" href="https://github.com/Fire-pixel19/S.H.I.E.L.D">' +
    icon("external-link") +
    "Source code</a></div>";
  $("#page").textContent = pages[page][0];
}
function navigate(target, what = "", sid = "") {
  page = Object.hasOwn(pages, target) ? target : "overview";
  filter = what;
  query = "";
  session = sid;
  document.body.classList.remove("open");
  panel.close();
  if (location.hash !== "#" + page) history.pushState(null, "", "#" + page);
  render();
  window.scrollTo(0, 0);
}
window.onpopstate = () => navigate(location.hash.slice(1));
const times = (e) =>
  Math.max(0, Math.min(23, 23 - Math.floor((epoch - e.t) / 1800000)));
function series(data) {
  const bins = Array(24).fill(0);
  data.forEach((e) => bins[times(e)]++);
  return bins;
}
function line(nums, w, h, max) {
  return nums
    .map(
      (v, i) =>
        (i ? "L" : "M") +
        ((w * i) / (nums.length - 1)).toFixed(2) +
        " " +
        (h - (h * v) / max).toFixed(2),
    )
    .join(" ");
}
function chart(data) {
  const counts = series(data),
    max = Math.ceil(Math.max(...counts) / 4) * 4;
  const grid = Array.from(
    { length: 5 },
    (_, i) =>
      '<path d="M0 ' +
      40 * i +
      'H600" stroke="#dfe6f1" stroke-dasharray="4 4"/><text x="-12" y="' +
      (40 * i + 4) +
      '" text-anchor="end" fill="#71809a" font-size="12">' +
      (max * (4 - i)) / 4 +
      "</text>",
  ).join("");
  const d = line(counts, 600, 160, max);
  return (
    '<div class="panel"><div class="head"><h2>Request activity</h2><span class="key"><i style="color:var(--blue)"></i>Last 12 hours</span></div><div class="plot"><svg role="img" aria-label="Requests per half hour. Peak ' +
    Math.max(...counts) +
    '." preserveAspectRatio="none" viewBox="-32 -7 638 171"><defs><linearGradient id="fade" x2="0" y2="1"><stop stop-color="#407dff" stop-opacity=".28"/><stop offset="1" stop-color="#407dff" stop-opacity=".01"/></linearGradient></defs>' +
    grid +
    '<path d="' +
    d +
    'V160H0Z" fill="url(#fade)"/><path d="' +
    d +
    '" stroke="#326ef4" stroke-width="2.6" vector-effect="non-scaling-stroke"/></svg><div class="axis">' +
    [12, 9, 6, 3, 0]
      .map(
        (n) =>
          "<span>" + (n ? fmt(epoch - n * 3600000, false) : "Now") + "</span>",
      )
      .join("") +
    "</div></div></div>"
  );
}
function overview(data) {
  const stats = [
    ["Requests", "activity", "blue", data],
    ["Allowed", "circle-check", "green", data.filter(accepted)],
    [
      "Blocked",
      "shield-off",
      "red",
      data.filter((e) => group(e) === "Blocked"),
    ],
    ["Pending", "clock-3", "gold", data.filter((e) => e.outcome === "Pending")],
  ];
  const metrics = stats
    .map(([label, glyph, c, records]) => {
      const v = series(records);
      return button(
        "stat-" + label,
        '<div class="bar">' +
          label +
          box(glyph, c) +
          '</div><div class="bar"><span class="number">' +
          records.length +
          '</span><svg class="spark" style="--accent:var(--' +
          c +
          ')" viewBox="0 -3 102 36" aria-hidden="true"><path d="' +
          line(v, 100, 30, Math.max(1, ...v)) +
          '"/></svg></div>',
        "metric",
      );
    })
    .join("");
  const a = (100 * stats[1][3].length) / data.length,
    b = a + (100 * stats[2][3].length) / data.length;
  return (
    '<div class="metrics">' +
    metrics +
    '</div><div class="charts">' +
    chart(data) +
    '<div class="panel"><div class="head"><h2>Decision breakdown</h2></div><div class="ringbox"><div class="ring" style="background:conic-gradient(var(--green) 0 ' +
    a +
    "%,var(--red) 0 " +
    b +
    '%,var(--gold) 0)"><div><span class="number">' +
    Math.round(a) +
    '%</span>Allowed</div></div><div class="legend">' +
    stats
      .slice(1)
      .map(([label, , c, records]) =>
        kv(
          '<span class="key"><i style="color:var(--' +
            c +
            ')"></i>' +
            label +
            "</span>",
          records.length,
        ),
      )
      .join("") +
    '</div></div></div></div><div class="panel rows"><div class="head"><h2>Recent requests</h2>' +
    button("monitor", "View all " + icon("arrow-up-right"), "text") +
    "</div>" +
    table(data.slice(0, 6)) +
    "</div>"
  );
}
const empty = (t) => '<div class="empty">' + t + "</div>";
function table(data, audit = false) {
  if (!data.length) return empty("No matching requests.");
  return (
    '<div class="row hd"><span>Time</span><span>Agent</span><span>Tool</span><span>' +
    (audit ? "Hash" : "Session") +
    "</span><span>Outcome</span><span></span></div>" +
    data
      .map((e) =>
        button(
          "event-" + e.id,
          "<time>" +
            fmt(e.t) +
            "</time><span>" +
            e.agent +
            "</span><code>" +
            scenarios[e.kind][3] +
            '</code><code class="muted">' +
            (audit ? e.hash.slice(0, 10) : e.sid) +
            "</code>" +
            badge(e.outcome) +
            icon("chevron-right"),
          "row",
        ),
      )
      .join("")
  );
}
function filtered() {
  const source = page === "audit" ? [...log].reverse() : current();
  const hits = source.filter(
    (e) =>
      (!session || e.sid === session) &&
      (page !== "security" || group(e) === "Blocked") &&
      (!filter ||
        status(e) === filter ||
        (filter === "Blocked" && group(e) === "Blocked")) &&
      [
        e.agent,
        e.sid,
        scenarios[e.kind][3],
        scenarios[e.kind][2],
        scenarios[e.kind][5],
      ]
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  $("#results").innerHTML = table(hits, page === "audit");
}
function records() {
  return (
    (page === "audit"
      ? '<div class="panel pad" style="margin-bottom:16px"><div class="bar"><h2>' +
        log.length +
        " audit entries</h2>" +
        button("verify", icon("fingerprint") + "Verify chain") +
        '</div><p id="verification">Each entry includes the previous hash. Verification checks this browser session only.</p></div>'
      : "") +
    '<div class="panel rows"><div class="flex filters"><input type="search" placeholder="Search agent, tool or session" aria-label="Search requests" id="query"><select aria-label="Filter outcomes" id="filter"><option value="">All outcomes</option>' +
    (page === "security"
      ? ["Blocked", "Quarantined"]
      : ["Allowed", "Blocked", "Pending", "Quarantined"]
    )
      .map(
        (s) =>
          "<option " + (s === filter ? "selected" : "") + ">" + s + "</option>",
      )
      .join("") +
    "</select>" +
    (session ? button("monitor", session + icon("x")) : "") +
    '</div><div id="results"></div></div>'
  );
}
function cards(data) {
  let html = "";
  const card = (glyph, title, desc, body, actions = "", state = "") =>
    '<section class="panel pad"><div class="bar">' +
    box(glyph) +
    state +
    "</div><h2>" +
    title +
    "</h2><p>" +
    desc +
    "</p>" +
    body +
    '<div class="flex">' +
    actions +
    "</div></section>";
  if (page === "approvals") {
    const pending = data.filter((e) => e.outcome === "Pending");
    html =
      pending
        .map((e) =>
          card(
            "list-checks",
            "Access task #001",
            e.agent + " requested restricted task details.",
            kv("Session", e.sid) +
              kv("Operation", "tasks:get_task") +
              kv("Rule", "OPS-REVIEW-DETAIL"),
            button("event-" + e.id, "Review request", "primary"),
            badge("Pending"),
          ),
        )
        .join("") ||
      empty("Queue clear. Run the human approval scenario to add a request.");
    return (
      '<div class="cards">' +
      html +
      '</div><div class="panel rows"><div class="head"><h2>Review history</h2></div>' +
      table(data.filter((e) => e.ref)) +
      "</div>"
    );
  }
  if (page === "sessions") {
    const groups = new Map();
    for (const e of data) {
      if (!groups.has(e.sid)) groups.set(e.sid, []);
      groups.get(e.sid).push(e);
    }
    for (const [sid, list] of groups)
      html += card(
        "network",
        list[0].agent + " · " + sid,
        "Last request at " + fmt(list[0].t),
        kv("Requests", list.length) +
          kv(
            "Blocked or withheld",
            list.filter((e) => group(e) === "Blocked").length,
          ),
        button(
          "session-" + sid,
          "Inspect session " + icon("chevron-right"),
          "text",
        ),
      );
  }
  if (page === "registry") {
    for (const server of ["knowledge", "tasks", "research", "mail"]) {
      const kinds = Object.values(scenarios).filter((s) => s[2] === server),
        events = data.filter((e) => scenarios[e.kind][2] === server),
        drift = events.find((e) => e.kind === "drift");
      html += card(
        "boxes",
        server === "mail"
          ? "Mock mail sink"
          : server[0].toUpperCase() + server.slice(1) + " MCP",
        server === "mail"
          ? "Record-only destination"
          : "Streamable HTTP · Simulated server",
        [...new Set(kinds.map((k) => k[3]))]
          .map((t) =>
            kv(
              "<code>" + t + "</code>",
              events.filter((e) => scenarios[e.kind][3] === t).length +
                " requests",
            ),
          )
          .join("") +
          (drift
            ? '<div class="note">The proposed search_web schema adds a field. Its new version is quarantined.</div>'
            : ""),
        button(
          "event-" + (drift || events[0]).id,
          drift ? "Inspect change" : "Latest request",
          "text",
        ),
        badge(drift ? "Quarantined" : "Pinned"),
      );
    }
  }
  if (page === "vault") {
    const latest = data.find((e) => e.kind === "vault");
    html =
      card(
        "key-round",
        "Original field",
        "Synthetic example. No real secrets are used.",
        kv("Field", "service_key") + kv("Value", "SAMPLE_KEY_001"),
        button("run-vault", "Tokenize sample", "primary"),
      ) +
      card(
        "lock-keyhole",
        "Model context",
        "Only the handle appears in the simulated prompt.",
        kv("Handle", "<code>" + handle(latest) + "</code>") +
          kv("Session", latest.sid) +
          kv("Resolution", "No grants"),
        button("event-" + latest.id, "View decision", "text"),
      );
    return (
      '<div class="cards">' +
      html +
      '</div><div class="panel rows"><div class="head"><h2>Protected reads</h2></div>' +
      table(data.filter((e) => e.kind === "vault").slice(0, 8)) +
      "</div>"
    );
  }
  return '<div class="cards">' + html + "</div>";
}
const handle = (e) => "{{vault:v1:sample_" + e.id + "}}";
function policies() {
  return (
    '<div class="cards"><section class="panel pad"><h2>Preview an analyst request</h2><p>This simplified simulator uses the example rules below.</p><label>Requested tool<select id="policy">' +
    ["read", "mail", "review", "search"]
      .map(
        (k) =>
          '<option value="' +
          k +
          '">' +
          scenarios[k][2] +
          ":" +
          scenarios[k][3] +
          "</option>",
      )
      .join("") +
    '</select></label><div id="prediction"></div></section><section class="panel pad"><h2>Example rules</h2>' +
    ["read", "mail", "review", "search"]
      .map((k) =>
        kv("<code>" + scenarios[k][5] + "</code>", badge(scenarios[k][4])),
      )
      .join("") +
    "<p>Pending requests require a reviewer. The real gateway denies unmatched operations by default.</p></section></div>"
  );
}
function predict() {
  const k = $("#policy").value,
    s = scenarios[k];
  $("#prediction").innerHTML =
    badge(s[4]) +
    '<div class="note">' +
    s[6] +
    " " +
    s[7] +
    "</div>" +
    button("run-" + k, "Run this example", "primary");
}
function render() {
  nav();
  const data = current(),
    [, , title, desc] = pages[page];
  $("#main").innerHTML =
    '<div class="title"><div><h1>' +
    title +
    "</h1><p>" +
    desc +
    "</p></div>" +
    button("scenarios", icon("play") + "Run scenario", "primary") +
    "</div>" +
    (page === "overview"
      ? overview(data)
      : ["monitor", "security", "audit"].includes(page)
        ? records()
        : page === "policies"
          ? policies()
          : cards(data)) +
    '<p class="foot">Synthetic data · Browser simulation only · Blocked counts include withheld results.</p>';
  if ($("#results")) {
    $("#query").oninput = (e) => {
      query = e.target.value;
      filtered();
    };
    $("#filter").onchange = (e) => {
      filter = e.target.value;
      filtered();
    };
    filtered();
  }
  if ($("#policy")) {
    $("#policy").onchange = predict;
    predict();
  }
}
function show(title, html) {
  panel.innerHTML =
    '<div class="bar"><h2 id="panel-title">' +
    title +
    '</h2><button aria-label="Close panel" data-action="close">' +
    icon("x") +
    "</button></div>" +
    html;
  if (!panel.open) panel.showModal();
  panel.scrollTop = 0;
}
function scenariosMenu() {
  show(
    "Run a scenario",
    "<p>Choose a simulated request. Each run updates the dashboard and adds an audit entry in this tab.</p>" +
      Object.entries(scenarios)
        .slice(0, 6)
        .map(([k, s]) =>
          button(
            "run-" + k,
            box(s[1], colors[s[4]]) +
              "<span>" +
              s[0] +
              "<small>" +
              s[6] +
              "</small></span>" +
              icon("chevron-right"),
            "option",
          ),
        )
        .join("") +
      button(
        "verify",
        box("fingerprint") +
          "<span>Verify audit chain<small>Recalculate the local SHA-256 hashes.</small></span>" +
          icon("chevron-right"),
        "option",
      ),
  );
}
function inspect(id, justRan = false) {
  const e = log[id - 1],
    s = scenarios[e.kind],
    follow = log.find((v) => v.ref === id),
    pending = e.outcome === "Pending" && !follow;
  const result = e.ref
    ? accepted(e)
      ? "A simulated reviewer approved this task read. The single-use receipt was consumed and the tool ran once."
      : "A simulated reviewer denied this task read. The tool did not run."
    : s[7];
  const detail = {
    read: "Document · quarterly-report.pdf",
    mail: "Recipient · external@example.invalid<br>Mock mail calls · 0",
    review: "Task · task-001",
    vault: "Model sees · <code>" + handle(e) + "</code>",
    injection: "Content · Quarantined before model exposure",
    drift: "Pinned · query<br>Proposed · query, destination",
    search: "Query · security",
  };
  const steps = [
    "Request from " + e.agent,
    "Rule checked · " + s[5],
    accepted(e)
      ? "Simulated tool call completed"
      : e.kind === "injection"
        ? "Read completed · content withheld"
        : e.outcome === "Pending"
          ? "Execution paused for review"
          : "Stopped before execution",
  ];
  show(
    justRan ? "Scenario result" : "Request #" + id,
    '<div class="bar"><h3 style="margin:0">' +
      s[2] +
      ":" +
      s[3] +
      "</h3>" +
      badge(e.outcome) +
      "</div><p>" +
      result +
      "</p>" +
      '<div class="note">' +
      detail[e.kind] +
      "</div>" +
      kv("Agent", e.agent) +
      kv("Session", e.sid) +
      kv("Time", fmt(e.t)) +
      '<h3>Execution trace</h3><div class="steps">' +
      steps
        .map(
          (t, i) =>
            '<div class="flex">' +
            icon(i === 2 && !accepted(e) ? "shield-alert" : "circle-check") +
            "<span>" +
            t +
            "</span></div>",
        )
        .join("") +
      "</div>" +
      (pending
        ? '<div class="actions">' +
          button("approve-" + id, "Approve once", "primary") +
          button("deny-" + id, "Deny") +
          "</div>"
        : follow
          ? button("event-" + follow.id, "Review outcome · " + follow.outcome)
          : "") +
      "<details><summary>Audit entry</summary><p>SHA-256</p><code>" +
      e.hash +
      "</code><p>Previous hash</p><code>" +
      (log[id - 2]?.hash || "GENESIS") +
      '</code></details><div class="actions">' +
      button("session-" + e.sid, "View session") +
      button("scenarios", "Run another", "text") +
      "</div>",
  );
}
async function simulate(kind, id, outcome) {
  if (busy) return;
  const old = log[id - 1];
  if (
    id &&
    (!old || old.outcome !== "Pending" || log.some((e) => e.ref === id))
  )
    return;
  busy = true;
  try {
    const e = add(
      kind,
      Date.now(),
      old?.agent || nameFor(kind),
      old?.sid || sidFor(kind),
      outcome,
      id,
    );
    await seal();
    filter = query = session = "";
    render();
    inspect(e.id, true);
  } finally {
    busy = false;
  }
}
async function verify() {
  const run = stamp,
    entries = log.slice();
  let previous = "GENESIS",
    valid = true;
  show(
    "Verifying audit chain",
    "<p>Checking " + entries.length + " local entries…</p>",
  );
  for (const e of entries) {
    previous = await digest(e, previous);
    if (previous !== e.hash) {
      valid = false;
      break;
    }
  }
  if (
    run !== stamp ||
    $("#panel-title")?.textContent !== "Verifying audit chain" ||
    !panel.open
  )
    return;
  show(
    "Audit verification",
    badge(valid ? "Verified" : "Blocked") +
      "<h3>" +
      entries.length +
      " entries checked</h3><p>" +
      (valid
        ? "Every entry matches the SHA-256 hash of its contents and the preceding hash."
        : "A stored entry does not match its expected hash.") +
      '</p><div class="note">This checks the synthetic records held in this tab. Reloading starts a new chain.</div>' +
      button("audit", "Open audit log", "primary"),
  );
}
document.addEventListener("click", async (ev) => {
  const link = ev.target.closest('a[href^="#"]');
  if (link && link.hash !== "#main") {
    ev.preventDefault();
    navigate(link.hash.slice(1));
    return;
  }
  if (ev.target === panel && ev.clientX < panel.getBoundingClientRect().left) {
    panel.close();
    return;
  }
  const cmd = ev.target.closest("[data-action]")?.dataset.action;
  if (!cmd || busy) return;
  const [a, ...rest] = cmd.split("-"),
    arg = rest.join("-");
  if (a === "menu") document.body.classList.toggle("open");
  if (a === "close") panel.close();
  if (a === "scenarios") scenariosMenu();
  if (a === "verify") await verify();
  if (a === "event") inspect(+arg);
  if (a === "session") navigate("monitor", "", arg);
  if (a === "stat")
    navigate(
      arg === "Pending" ? "approvals" : "monitor",
      arg === "Requests" ? "" : arg,
    );
  if (a === "monitor" || a === "audit") navigate(a);
  if (a === "run") await simulate(arg, 0);
  if (a === "approve" || a === "deny")
    await simulate("review", +arg, a === "approve" ? "Approved" : "Denied");
  if (a === "reset")
    show(
      "Reset this demo?",
      '<p>Discard the requests you added and restore the sample history.</p><div class="actions">' +
        button("restart", "Reset demo", "primary") +
        button("close", "Cancel") +
        "</div>",
    );
  if (a === "restart") {
    busy = true;
    await reset();
    busy = false;
  }
  if (a === "about") document.body.classList.remove("open");
  if (a === "about")
    show(
      "Explore S.H.I.E.L.D",
      '<p>This is an interactive simulation with synthetic data. It does not connect to production tools, send mail, or use an AI provider.</p><h3>Try a short walkthrough</h3><p>1. Read a document, then block an external email. Compare the matching session IDs.</p><p>2. Request human approval and decide whether to grant it.</p><p>3. Verify the audit chain, or open any row to inspect its rule and outcome.</p><div class="actions">' +
        button("scenarios", "Choose a scenario", "primary") +
        "</div>",
    );
});
$("#menu").innerHTML = icon("menu");
$("#reset").innerHTML = icon("rotate-ccw") + "<span>Reset demo</span>";
async function start() {
  const route = location.hash.slice(1);
  await reset();
  if (route && route !== "overview") navigate(route);
}
start().catch(() => {
  $("#main").textContent =
    "Open this demo over HTTPS in a current browser to enable local audit verification.";
});
