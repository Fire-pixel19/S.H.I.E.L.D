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
  chip(
    {
      Allowed: "ALLOW",
      Approved: "APPROVED",
      Blocked: "BLOCK",
      Pending: "PENDING",
      Denied: "REJECT",
      Quarantined: "QUARANTINE",
    }[s] || s.toUpperCase(),
  );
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
    "Security Overview",
    "Runtime enforcement telemetry from S.H.I.E.L.D gateway, MCP registry, audit chain, and Approval Service. Policy operations-demo.",
  ],
  monitor: [
    "Live Monitoring",
    "activity",
    "Live Monitoring",
    "Real-time view of tool executions simulated by the S.H.I.E.L.D interceptor.",
  ],
  security: [
    "Security Events",
    "shield-alert",
    "Security Events",
    "Review blocked operations and quarantined tool responses.",
  ],
  approvals: [
    "Approvals",
    "check-square",
    "Human Approvals",
    "Review pending requests for restricted task details.",
  ],
  sessions: [
    "Agent Sessions",
    "users",
    "Agent Sessions",
    "Inspect identity, session activity and security decisions.",
  ],
  registry: [
    "MCP Registry",
    "server",
    "MCP Registry",
    "Registered MCP servers, tool fingerprints and quarantined changes.",
  ],
  audit: [
    "Audit & Traces",
    "file-check-2",
    "Audit & Execution Traces",
    "SHA-256 hash-linked records for this synthetic browser session.",
  ],
  policies: [
    "Policies",
    "scroll-text",
    "Policy Management",
    "Test sample authorization rules without executing a tool.",
  ],
  settings: [
    "Settings",
    "settings",
    "Settings & Architecture Topology",
    "Read-only view of the original Docker architecture. This demo has no connection to the services shown.",
  ],
  vault: [
    "Token Vault",
    "vault",
    "Token Vault",
    "Explore how a synthetic field is hidden from the model.",
  ],
};
let hours = 24,
  disposition = "";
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
async function reset(target = "overview") {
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
        epoch - (24 - i - j / count) * 3600000,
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
  navigate(target);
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
  $("#pending").textContent = pending + " pending";
  $("#rail").innerHTML =
    '<div class="sidebar-brand"><a class="brand-link" href="#overview"><span class="brand-shield">' +
    icon("shield-check") +
    '</span><span class="brand-text">S.H.I.E.L.D</span></a></div><nav class="sidebar-nav">' +
    Object.entries(pages)
      .map(
        ([id, [name, glyph]]) =>
          '<a class="nav-item ' +
          (page === id ? "active" : "") +
          '" href="#' +
          id +
          '" title="' +
          name +
          '">' +
          icon(glyph) +
          '<span class="nav-label">' +
          name +
          "</span></a>",
      )
      .join("") +
    '</nav><div class="sidebar-footer"><span class="sidebar-footer-text mono">v1.0.0</span><button class="sidebar-footer-text" data-action="about">Demo guide</button><a href="https://github.com/Fire-pixel19/S.H.I.E.L.D" rel="noopener" target="_blank">GitHub</a></div>';
  document.title = pages[page][0] + " — S.H.I.E.L.D SOC Demo";
}
function setMenu(open) {
  document.body.classList.toggle("open", open);
  $("#menu").setAttribute(
    "aria-expanded",
    String(
      innerWidth <= 960 ? open : !$("#rail").classList.contains("collapsed"),
    ),
  );
  if (open) $("#rail .active")?.focus();
  else if ($("#rail").contains(document.activeElement) && innerWidth <= 960)
    $("#menu").focus();
}
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !panel.open) setMenu(false);
});
function navigate(target, what = "", sid = "") {
  disposition = "";
  page = Object.hasOwn(pages, target) ? target : "overview";
  filter = what;
  query = "";
  session = sid;
  setMenu(false);
  panel.close();
  if (location.hash !== "#" + page) history.pushState(null, "", "#" + page);
  render();
  window.scrollTo(0, 0);
}
window.onpopstate = () => navigate(location.hash.slice(1));
function heading(title, meta = "") {
  return (
    '<div class="panel-header"><h2 class="panel-title">' +
    title +
    '</h2><span class="panel-meta">' +
    meta +
    "</span></div>"
  );
}
function block(title, body, meta = "") {
  return '<section class="panel">' + heading(title, meta) + body + "</section>";
}
const auth = (e) =>
  e.outcome === "Pending"
    ? "REQUIRE_APPROVAL"
    : status(e) === "Blocked"
      ? "BLOCK"
      : "ALLOW";
const disp = (e) =>
  e.kind === "injection"
    ? "QUARANTINE"
    : e.kind === "vault"
      ? "RESTRICT"
      : auth(e) === "BLOCK"
        ? "REJECT"
        : "ACCEPT";
const chip = (v) =>
  '<span class="badge badge-' +
  (["BLOCK", "REJECT", "QUARANTINE", "BLOCKED"].includes(v)
    ? "red"
    : ["PENDING", "REQUIRE_APPROVAL", "RESTRICT"].includes(v)
      ? "amber"
      : "blue") +
  '">' +
  v +
  "</span>";
const date = (t) => new Date(t).toLocaleDateString("sv-SE") + " " + fmt(t);
function canvas(type, labels, values, colors) {
  return (
    '<div class="chart-box"><canvas aria-label="' +
    labels.map((l, i) => l + " " + values[i]).join(", ") +
    "\" data-chart='" +
    JSON.stringify({ type, labels, values, colors }) +
    "'></canvas></div>"
  );
}
const services = [
  "FastAPI Gateway",
  "PostgreSQL",
  "Approval Service",
  "MCP Knowledge",
  "MCP Tasks",
  "MCP Research",
];
function overview(all) {
  const data = all.filter((e) => epoch - e.t < hours * 3600000);
  const allowed = data.filter((e) => auth(e) === "ALLOW").length,
    blocked = data.filter((e) => auth(e) === "BLOCK").length;
  const pending = data.length - allowed - blocked,
    quarantine = data.filter((e) => disp(e) === "QUARANTINE").length;
  const stats = [
    [
      "Active Sessions",
      new Set(data.map((e) => e.sid)).size,
      "Agent identity sessions",
      "sessions",
    ],
    [
      "Total Requests",
      data.length + log.filter((e) => epoch - e.t < hours * 3600000).length,
      "Decisions + audit events",
      "audit",
    ],
    ["Total Tool Calls", data.length, "Evaluated tool calls", "monitor"],
    ["Allowed Requests", allowed, "Policy authorized", "monitor/ALLOW", "blue"],
    [
      "Blocked Requests",
      blocked,
      "Denied by enforcement",
      "monitor/BLOCK",
      "red",
    ],
    ["Pending Approvals", pending, "Awaiting human review", "approvals"],
    [
      "Quarantined Content",
      quarantine,
      "Isolated responses",
      "security/QUARANTINE",
      "red",
    ],
    [
      "Security Events",
      blocked + quarantine,
      "Blocks + quarantines",
      "security",
    ],
  ];
  const health = block(
    "System Health (Application-Level Probes)",
    '<div class="grid-health">' +
      services
        .map(
          (name, i) =>
            '<div class="health-card"><div class="health-top"><span class="health-name">' +
            name +
            "</span>" +
            chip("HEALTHY") +
            '</div><div class="health-detail">' +
            [3, 6, 8, 9, 7, 11][i] +
            " ms · " +
            (i === 1 ? "Database ready" : "HTTP 200") +
            '</div><div class="health-detail">Checked ' +
            fmt(epoch) +
            "</div></div>",
        )
        .join("") +
      "</div>",
    "Simulated service status",
  );
  const metrics =
    '<section class="grid-metrics">' +
    stats
      .map(([k, v, f, target, c]) =>
        button(
          "stat-" + target,
          '<span class="metric-label">' +
            k +
            '</span><strong class="metric-value" style="color:var(--' +
            (c || "charcoal") +
            ')">' +
            v +
            '</strong><span class="metric-foot">' +
            f +
            "</span>",
          "metric-card metric",
        ),
      )
      .join("") +
    "</section>";
  const size = hours === 1 ? 12 : hours === 168 ? 7 : hours === 720 ? 30 : 24;
  const interval = (hours * 3600000) / size,
    bins = Array(size).fill(0);
  data.forEach(
    (e) =>
      bins[
        Math.min(size - 1, size - 1 - Math.floor((epoch - e.t) / interval))
      ]++,
  );
  const labels = bins.map((v, i) => {
    const t = epoch - (size - i - 1) * interval;
    return hours <= 24
      ? fmt(t, false)
      : new Date(t).toLocaleDateString("en-GB", {
          day: "numeric",
          month: "short",
        });
  });
  const blue = "#1565C0",
    red = "#C62828",
    gray = "#252525";
  const charts =
    '<section class="grid-charts-3">' +
    block(
      "Request Volume",
      canvas("line", labels, bins, [blue]),
      "Last " + hours + "h",
    ) +
    block(
      "Authorization Distribution",
      canvas(
        "doughnut",
        ["ALLOW", "BLOCK", "REQUIRE_APPROVAL"],
        [allowed, blocked, pending],
        [blue, red, gray],
      ),
      "Decision outcome",
    ) +
    block(
      "Content Disposition",
      canvas(
        "doughnut",
        ["ACCEPT", "RESTRICT", "QUARANTINE", "REJECT"],
        ["ACCEPT", "RESTRICT", "QUARANTINE", "REJECT"].map(
          (k) => data.filter((e) => disp(e) === k).length,
        ),
        [blue, gray, "#999999", red],
      ),
      "Separate from authorization",
    ) +
    "</section>";
  const summary =
    '<section class="grid-charts-2">' +
    block(
      "Security Event Categories",
      canvas(
        "bar",
        ["Outbound mail", "Tool drift", "Quarantine", "Review denied"],
        ["mail", "drift", "injection", "review"].map(
          (k) =>
            data.filter((e) => e.kind === k && group(e) === "Blocked").length,
        ),
        [red],
      ),
      "Rule classification",
    ) +
    block(
      "Registry & Policy Snapshot",
      '<div class="kv-grid">' +
        [
          ["MCP Servers", 3],
          ["Registered Tools", 6],
          ["Quarantined Tools", 1],
          ["Policy Version", "operations-demo"],
        ]
          .map(
            ([k, v]) =>
              '<div class="kv-item"><div class="kv-key">' +
              k +
              '</div><div class="kv-val mono">' +
              v +
              "</div></div>",
          )
          .join("") +
        "</div>",
      '<a href="#registry">Manage Registry</a>',
    ) +
    "</section>";
  return (
    health +
    metrics +
    charts +
    summary +
    block(
      "Recent Security Decisions",
      table(data.slice(0, 8)),
      '<a href="#monitor">Live Monitoring</a>',
    )
  );
}
const empty = (t) => '<div class="empty empty-state">' + t + "</div>";
function table(data, audit = false) {
  if (!data.length) return empty("No matching requests.");
  const fields = [
    "Timestamp",
    audit ? "Entry hash" : "Decision ID",
    "Session",
    "Agent",
    "Server",
    "Tool",
    "Authorization",
    "Disposition",
    "Permitted",
    "Inspect",
  ];
  return (
    '<div class="table-wrap"><table><thead><tr>' +
    fields.map((h) => "<th>" + h + "</th>").join("") +
    "</tr></thead><tbody>" +
    data
      .map((e) => {
        const s = scenarios[e.kind];
        const vals = [
          date(e.t),
          "<code>" + e.hash.slice(0, 10) + "</code>",
          button("session-" + e.sid, e.sid, "text"),
          e.agent,
          s[2],
          "<code>" + s[3] + "</code>",
          chip(auth(e)),
          chip(disp(e)),
          chip(
            auth(e) === "ALLOW"
              ? "OK"
              : auth(e) === "BLOCK"
                ? "BLOCKED"
                : "PENDING",
          ),
          button("event-" + e.id, "Inspect", "btn btn-sm"),
        ];
        return (
          '<tr class="clickable" data-action="event-' +
          e.id +
          '">' +
          vals
            .map(
              (v, i) =>
                '<td data-label="' +
                fields[i] +
                '" class="' +
                (i < 5 ? "mono" : "") +
                '">' +
                v +
                "</td>",
            )
            .join("") +
          "</tr>"
        );
      })
      .join("") +
    "</tbody></table></div>"
  );
}
function filtered() {
  const source = page === "audit" ? [...log].reverse() : current();
  const hits = source.filter(
    (e) =>
      (!session || e.sid.toLowerCase().includes(session.toLowerCase())) &&
      (page !== "security" || group(e) === "Blocked") &&
      (!filter || auth(e) === filter) &&
      (!disposition || disp(e) === disposition) &&
      [
        e.agent,
        e.sid,
        e.hash.slice(0, 10),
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
  const choices = (id, name, values, value) =>
    '<select id="' +
    id +
    '" aria-label="' +
    name +
    '"><option value="">All ' +
    name +
    "</option>" +
    values
      .map(
        (s) =>
          "<option " + (s === value ? "selected" : "") + ">" + s + "</option>",
      )
      .join("") +
    "</select>";
  const fields =
    '<input type="text" id="sid" aria-label="Session ID" placeholder="Session ID..."><input type="text" aria-label="Server or tool" placeholder="Server or tool..." id="query">' +
    choices(
      "filter",
      "Authorizations",
      ["ALLOW", "BLOCK", "REQUIRE_APPROVAL"],
      filter,
    ) +
    choices(
      "disp",
      "Dispositions",
      ["ACCEPT", "RESTRICT", "QUARANTINE", "REJECT"],
      disposition,
    ) +
    '<button class="btn btn-primary" type="submit">Apply Filters</button>';
  return (
    (page === "audit"
      ? block(
          "Hash-Chain Verification & Trace Viewer",
          '<div class="flex-row">' +
            button(
              "verify",
              "Inspect Trace & Verify Chain",
              "btn btn-primary",
            ) +
            "<span>" +
            log.length +
            " entries in this tab</span></div>",
          "Browser SHA-256 verification",
        )
      : "") +
    '<section class="panel">' +
    (page === "audit"
      ? heading("Append-Only Audit Log", "Synthetic records")
      : "") +
    '<form class="filter-bar" id="filters">' +
    fields +
    '</form><div id="results"></div></section>' +
    (page === "monitor"
      ? '<section id="inspector" class="panel"><div class="empty-state"><strong>Select an execution row to inspect</strong>View request metadata, policy evaluation, and audit details.</div></section>'
      : "")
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
  const kinds = ["read", "search", "mail", "review"];
  const opt = (id, title, values) =>
    '<div class="field"><label for="' +
    id +
    '">' +
    title +
    '</label><select id="' +
    id +
    '">' +
    values
      .map(([k, v]) => '<option value="' + k + '">' + v + "</option>")
      .join("") +
    "</select></div>";
  const controls =
    opt("role", "User Role", [
      ["analyst", "Analyst"],
      ["viewer", "Viewer"],
    ]) +
    opt(
      "policy",
      "Qualified Tool",
      kinds.map((k) => [k, scenarios[k][2] + ":" + scenarios[k][3]]),
    );
  return (
    block(
      "Policy Version",
      '<div class="kv-grid">' +
        [
          ["Policy", "operations-demo"],
          ["Rule Count", 4],
          ["Defaults", chip("BLOCK") + " " + chip("REJECT")],
        ]
          .map(
            ([k, v]) =>
              '<div class="kv-item"><div class="kv-key">' +
              k +
              '</div><div class="kv-val mono">' +
              v +
              "</div></div>",
          )
          .join("") +
        "</div>",
    ) +
    block(
      "Policy Simulator",
      '<div class="form-grid">' +
        controls +
        "</div>" +
        button("evaluate", "Evaluate Policy", "btn btn-primary") +
        '<div id="prediction" aria-live="polite"></div>',
      "Synthetic dry run · No tool is executed",
    ) +
    block(
      "Loaded Rules",
      kinds
        .map((k) =>
          kv(
            "<code>" + scenarios[k][5] + "</code>",
            chip(auth({ outcome: scenarios[k][4] })),
          ),
        )
        .join(""),
      "Analyst examples",
    )
  );
}
function predict() {
  const k = $("#policy").value,
    s = scenarios[k],
    viewer = $("#role").value === "viewer";
  $("#prediction").innerHTML =
    '<div class="note">' +
    (viewer
      ? chip("BLOCK") +
        " DEFAULT_DENY · The viewer has no matching permission for this operation."
      : chip(auth({ outcome: s[4] })) +
        " " +
        s[5] +
        "<p>" +
        s[7] +
        "</p>" +
        button("run-" + k, "Run this example", "btn btn-primary")) +
    "</div>";
}
function render() {
  document
    .querySelectorAll("canvas")
    .forEach((c) => Chart.getChart(c)?.destroy());
  nav();
  const data = current(),
    [, , title, desc] = pages[page];
  let actions = "";
  if (page === "overview")
    actions =
      '<select id="window" aria-label="Time window">' +
      [
        [1, "1 hour"],
        [24, "24 hours"],
        [168, "7 days"],
        [720, "30 days"],
      ]
        .map(
          ([n, l]) =>
            '<option value="' +
            n +
            '" ' +
            (n === hours ? "selected" : "") +
            ">Last " +
            l +
            "</option>",
        )
        .join("") +
      '</select><a class="btn btn-primary" href="#monitor">Live Monitoring</a>';
  if (["monitor", "security", "audit"].includes(page))
    actions = button("clear", "Clear Filters", "btn");
  if (page === "audit")
    actions += button("export", "Export Evidence (JSON)", "btn");
  $("#main").innerHTML =
    '<div class="page-header"><div><h1 class="page-title">' +
    title +
    '</h1><p class="page-subtitle">' +
    desc +
    '</p></div><div class="page-actions">' +
    actions +
    "</div></div>" +
    (page === "overview"
      ? overview(data)
      : ["monitor", "security", "audit"].includes(page)
        ? records()
        : page === "policies"
          ? policies()
          : page === "settings"
            ? block(
                "Trust Boundary & MCP Topology",
                '<div class="table-wrap"><img class="topology" src="topology.svg" alt="Gateway between client and isolated approval, storage and tool networks"></div>',
                "Original deployment",
              ) +
              block(
                "Demo Configuration",
                kv("Mode", "Browser simulation") +
                  kv("Data", "Synthetic") +
                  kv("Policy", "operations-demo") +
                  kv("Persistence", "Current tab only"),
              )
            : cards(data)) +
    '<p class="foot">S.H.I.E.L.D · Interactive simulation · Synthetic data only</p>';
  if ($("#window"))
    $("#window").onchange = (e) => {
      hours = Number(e.target.value);
      render();
    };
  if ($("#results")) {
    $("#query").value = query;
    $("#sid").value = session;
    const apply = () => {
      query = $("#query").value;
      session = $("#sid").value;
      filter = $("#filter").value;
      disposition = $("#disp").value;
      filtered();
    };
    $("#filters").onsubmit = (ev) => {
      ev.preventDefault();
      apply();
    };
    $("#filters").oninput = apply;
    filtered();
  }
  if ($("#policy")) {
    $("#policy").onchange = $("#role").onchange = () => {
      $("#prediction").textContent = "";
    };
  }
  ShieldCharts.hydrateAll($("#main"));
}
$("#global").onsubmit = (ev) => {
  ev.preventDefault();
  const q = $("#finder").value.trim();
  navigate("monitor");
  $("#query").value = q;
  query = q;
  filtered();
  $("#finder").value = "";
};
function inlineInspect(id) {
  const e = log[id - 1],
    s = scenarios[e.kind];
  const fields = [
    ["Decision ID", e.hash.slice(0, 10)],
    ["Session ID", e.sid],
    ["Agent Identity", e.agent],
    ["Qualified Tool", s[2] + ":" + s[3]],
    ["Policy Version", "operations-demo"],
    ["Matched Rules", s[5]],
    ["Effective Permitted", auth(e) === "ALLOW" ? "OK" : "BLOCKED"],
    ["Timestamp", date(e.t)],
  ];
  const el = $("#inspector");
  el.innerHTML =
    heading(
      "Execution Inspector · " + e.hash.slice(0, 10),
      chip(auth(e)) + " " + chip(disp(e)),
    ) +
    '<div class="kv-grid">' +
    fields
      .map(
        ([k, v]) =>
          '<div class="kv-item"><div class="kv-key">' +
          k +
          '</div><div class="kv-val mono">' +
          v +
          "</div></div>",
      )
      .join("") +
    "</div><h3>Decision Reasons & Provenance</h3><p>" +
    (e.ref ? "Reviewer outcome · " + e.outcome : s[7]) +
    "</p>" +
    button("detail-" + id, "View full trace", "btn btn-primary");
  el.scrollIntoView({ block: "center", behavior: "smooth" });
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
    filter = query = session = disposition = "";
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
  if (a === "menu") {
    if (innerWidth <= 960) setMenu(!document.body.classList.contains("open"));
    else {
      const closed = $("#rail").classList.toggle("collapsed");
      $("#menu").setAttribute("aria-expanded", String(!closed));
    }
  }
  if (a === "close") panel.close();
  if (a === "scenarios") scenariosMenu();
  if (a === "evaluate") predict();
  if (a === "export") {
    const link = document.createElement("a");
    link.download = "S.H.I.E.L.D-demo-evidence.json";
    link.href = URL.createObjectURL(
      new Blob([JSON.stringify({ synthetic: true, entries: log }, null, 2)], {
        type: "application/json",
      }),
    );
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
  if (a === "verify") await verify();
  if (a === "event") {
    if (page === "monitor") inlineInspect(+arg);
    else inspect(+arg);
  }
  if (a === "session") navigate("monitor", "", arg);
  if (a === "stat") {
    const [dest, value] = arg.split("/");
    navigate(dest, value === "QUARANTINE" ? "" : value || "");
    if (value === "QUARANTINE") {
      disposition = value;
      render();
    }
  }
  if (a === "clear") navigate(page);
  if (a === "detail") inspect(+arg);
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
    hours = 24;
    await reset();
    busy = false;
  }
  if (a === "about") setMenu(false);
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
  await reset(route || "overview");
}
start().catch(() => {
  $("#main").textContent =
    "Open this demo over HTTPS in a current browser to enable local audit verification.";
});
