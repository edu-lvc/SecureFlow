// Every value from the API is inserted as text. Markup is never built from data.

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const VERDICTS = {
  TRUSTED: "The record is unaltered, its inputs have not changed, and it is within its lifetime.",
  STALE: "An input changed after this assessment. Run a new one to evaluate the current state.",
  EXPIRED: "The evidence is older than its lifetime. Run a new assessment.",
  TAMPERED: "The record or the ledger was altered. Do not rely on this result.",
};
const PAGES = [["overview", "Overview"], ["findings", "Findings"], ["evidence", "Evidence"], ["history", "History"], ["checks", "Checks"]];

let token = "";
let state = null;
let view = null; // the assessment on screen: {record, verification}
let checks = null;
const filters = { target: "", severity: "", result: "", text: "" };
let selected = null;

const main = document.getElementById("main");

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name === "class") node.className = value;
    else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child !== null && child !== undefined && child !== false) node.append(child);
  }
  return node;
}

const status = (value, label) => el("span", { class: "status " + value }, label || value.replace("_", " ").toLowerCase().replace(/^./, (c) => c.toUpperCase()));
const count = (n, one, many) => n + " " + (n === 1 ? one : many || one + "s");
const date = (value) => new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const facts = (pairs) => el("dl", { class: "facts" }, pairs.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
const table = (heads, rows, label) => el("div", { class: "table" }, el("table", { "aria-label": label },
  el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col", class: h.num ? "num" : null }, h.text || h)))),
  el("tbody", {}, rows)));

function notify(text, isError) {
  const notice = document.getElementById("notice");
  notice.textContent = text || "";
  notice.className = isError ? "error" : "";
  notice.hidden = !text;
}

async function call(path, options = {}) {
  let response;
  try {
    response = await fetch(path, { ...options, headers: { "X-SecureFlow-Token": token, "Content-Type": "application/json" } });
  } catch {
    throw new Error("The console server does not respond. Check that 'secureflow serve' is running.");
  }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || "The request failed (" + response.status + ").");
  }
  return response;
}
const get = async (path) => (await call(path)).json();

async function guard(work) {
  try {
    await work();
  } catch (error) {
    if (error.constructor !== Error) console.error(error);
    notify(error.message, true);
  }
}

async function refresh() {
  state = await get("/api/state");
  view = state.latest;
  selected = null;
}

async function open(id) {
  if (!view || view.record.id !== id) {
    view = await get("/api/assessments/" + encodeURIComponent(id));
    selected = null;
  }
}

async function runAssessment(profile) {
  const button = document.getElementById("run-button");
  button.disabled = true;
  button.textContent = "Assessing…";
  notify("Reading the declared inputs and running the checks.");
  await guard(async () => {
    await call("/api/assessments", { method: "POST", body: JSON.stringify(profile ? { profile } : {}) });
    await refresh();
    notify("Assessment finished: " + state.latest.record.summary.overall_status.toLowerCase() + ".");
  });
  await route();
}

async function download(id, format) {
  await guard(async () => {
    const response = await call("/api/assessments/" + id + "/export?format=" + format);
    const name = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") || "");
    const url = URL.createObjectURL(await response.blob());
    el("a", { href: url, download: name ? name[1] : id }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}

// --- shell ----------------------------------------------------------------------------

function shell(page) {
  document.getElementById("workspace").textContent = state.workspace.name;
  document.getElementById("nav").replaceChildren(...PAGES.map(([id, label]) =>
    el("a", { href: "#" + id, "aria-current": id === page ? "page" : null }, label)));
  document.title = PAGES.find(([id]) => id === page)[1] + " · SecureFlow";
  const run = document.getElementById("run");
  if (state.read_only) {
    run.replaceChildren(el("small", {}, "Read-only"));
    return;
  }
  const profiles = state.workspace.profiles;
  const choice = profiles.length ? el("select", { "aria-label": "Targets to assess" },
    el("option", { value: "" }, "All targets"), profiles.map((name) => el("option", { value: name }, name))) : null;
  run.replaceChildren(...[choice, el("button", { id: "run-button", class: "primary", onclick: () => runAssessment(choice && choice.value) }, "Run assessment")].filter(Boolean));
}

function older() {
  if (state.latest && view.record.id !== state.latest.record.id) {
    return el("p", {}, "Older assessment: " + date(view.record.created_at) + " ",
      el("button", { onclick: () => { view = state.latest; selected = null; route(); } }, "Show the newest"));
  }
  return null;
}

function empty() {
  const { workspace } = state;
  return [
    el("h1", {}, workspace.name),
    el("div", { class: "panel empty" }, el("h3", {}, "No assessments yet"),
      el("p", {}, "Run an assessment to evaluate " + count(workspace.targets.length, "target") + ". Inputs are read, never changed."),
      state.read_only && el("p", {}, "This console is read-only. Use: secureflow assess")),
    el("h2", {}, "Targets"),
    table(["Target", "Type", "Input", "Found"], workspace.targets.map((t) => el("tr", {},
      el("td", {}, t.id, t.description && el("br"), t.description && el("small", {}, t.description)),
      el("td", {}, t.kind_label), el("td", {}, el("code", {}, t.path)), el("td", {}, t.present ? "Yes" : "No"))), "Targets"),
  ];
}

// --- pages ----------------------------------------------------------------------------

function overview() {
  const { record, verification } = view;
  const { summary } = record;
  const labels = Object.fromEntries(state.workspace.targets.map((t) => [t.id, t.kind_label]));
  const headline = { FAIL: count(summary.finding_count, "failed finding") + " to fix", UNVERIFIED: "Some checks need review", PASS: "All applicable checks passed", NOT_APPLICABLE: "Nothing to assess was found" };
  const effective = verification.effective_status;
  const failed = record.targets.flatMap((t) => t.findings.filter((f) => f.result === "FAIL").map((f) => ({ ...f, target: t.id })))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  return [
    older(),
    el("section", { class: "panel verdict " + (verification.verdict === "TAMPERED" ? "TAMPERED" : effective) },
      el("div", {},
        el("h1", {}, verification.verdict === "TRUSTED" || effective === "FAIL" ? headline[effective] : "This result can no longer be relied on"),
        el("p", {}, status(verification.verdict, verification.verdict[0] + verification.verdict.slice(1).toLowerCase() + " evidence"), " ", VERDICTS[verification.verdict]),
        el("p", { class: "muted" }, "Assessed " + date(record.created_at) + " · Evidence valid until " + date(record.expires_at) + " · ", el("a", { href: "#evidence" }, "Evidence details"))),
      el("dl", { class: "counts" }, [["Failed", summary.finding_count], ["To review", summary.review_count], ["Accepted", summary.suppressed_count]]
        .map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))))),
    el("h2", {}, "Posture by target"),
    table(["Target", "Status", "Controls"], record.targets.map((t) => el("tr", {},
      el("td", {}, el("a", { href: "#findings", onclick: () => { Object.assign(filters, { target: t.id, severity: "", result: "", text: "" }); selected = null; } }, t.id), el("br"), el("small", {}, labels[t.id] || t.kind)),
      el("td", {}, status(t.status)),
      el("td", {}, t.error ? el("span", {}, "Not evaluated: " + t.error)
        : el("ul", { class: "controls" }, t.controls.map((c) => el("li", { title: c.reason }, el("span", { class: "status " + c.status, "aria-label": c.title + ": " + c.status.replace("_", " ").toLowerCase() }, c.title))))))), "Posture by target"),
    failed.length > 0 && el("h2", {}, "Fix first"),
    failed.length > 0 && table(["Severity", "Finding", "Location"], failed.slice(0, 8).map((f) => el("tr", {},
      el("td", {}, f.severity),
      el("td", {}, el("a", { href: "#findings", onclick: () => { Object.assign(filters, { target: "", severity: "", result: "", text: "" }); selected = key(f.target, f); } }, f.title), el("br"), el("small", {}, f.message)),
      el("td", {}, f.target, el("br"), el("small", {}, f.evidence.path + ":" + f.evidence.line)))), "Most severe findings"),
    failed.length > 8 && el("p", {}, el("a", { href: "#findings" }, "See all " + failed.length + " failed findings")),
  ];
}

const key = (target, finding) => target + "|" + finding.fingerprint;

function findingDetail(item) {
  const { finding, target } = item;
  const definition = checks.find((c) => c.id === finding.rule_id);
  const references = [...finding.cwe, ...finding.asvs, ...finding.owasp, ...(definition ? definition.atlas : [])].join(", ");
  return el("section", { class: "panel detail", "aria-label": "Finding details" },
    el("h1", {}, finding.title),
    el("p", {}, status(finding.result, finding.result === "FAIL" ? "Failed" : "Needs review"), " Severity " + finding.severity + ". Check " + finding.rule_id + "."),
    finding.suppression && el("p", {}, "Accepted until " + finding.suppression.expires + ": " + finding.suppression.reason),
    el("p", {}, finding.message),
    el("h2", {}, "Evidence"),
    el("pre", {}, finding.evidence.snippet || "No excerpt"),
    facts([["Location", el("code", {}, target.id + ": " + finding.evidence.path + ":" + finding.evidence.line)],
      ["Excerpt SHA-256", el("code", {}, finding.evidence.snippet_sha256)]]),
    el("h2", {}, "Remediation"),
    el("p", {}, finding.remediation),
    facts([["Expected", definition && definition.expected], ["References", references]]));
}

async function findings() {
  if (!checks) checks = (await get("/api/checks")).checks;
  const { record } = view;
  const all = record.targets.flatMap((target) => [
    ...target.findings.map((finding) => ({ target, finding, group: finding.result })),
    ...target.suppressed_findings.map((finding) => ({ target, finding, group: "ACCEPTED" }))]);
  all.sort((a, b) => (a.group !== "FAIL") - (b.group !== "FAIL") || SEVERITIES.indexOf(a.finding.severity) - SEVERITIES.indexOf(b.finding.severity));
  const list = el("ul", { class: "list" });
  const detail = el("div");
  const summary = el("p", { class: "muted", role: "status" });

  function draw() {
    const words = filters.text.trim().toLowerCase();
    const shown = all.filter(({ target, finding, group }) =>
      (!filters.target || target.id === filters.target) && (!filters.severity || finding.severity === filters.severity) &&
      (!filters.result || group === filters.result) &&
      (!words || [finding.title, finding.message, finding.rule_id, finding.evidence.path].join(" ").toLowerCase().includes(words)));
    const current = shown.find((item) => key(item.target.id, item.finding) === selected) || shown[0];
    summary.textContent = shown.length === all.length ? count(all.length, "item") : shown.length + " of " + count(all.length, "item");
    list.replaceChildren(...shown.map((item) => el("li", {}, el("button", {
      "aria-pressed": String(item === current),
      onclick: (event) => {
        selected = key(item.target.id, item.finding);
        for (const button of list.querySelectorAll("button")) button.setAttribute("aria-pressed", String(button === event.currentTarget));
        detail.replaceChildren(findingDetail(item));
        if (matchMedia("(max-width:52rem)").matches) detail.scrollIntoView();
      },
    }, status(item.finding.result, item.finding.title), el("small", {}, item.finding.severity + (item.group === "ACCEPTED" ? ", accepted" : "") + " · " + item.target.id + " · " + item.finding.evidence.path + ":" + item.finding.evidence.line)))));
    list.hidden = shown.length === 0;
    detail.replaceChildren(current ? findingDetail(current) : el("div", { class: "panel empty" }, el("h3", {}, all.length ? "No findings match these filters" : "No findings"),
      el("p", {}, all.length ? "Clear a filter to see more." : "Every check that applies to these targets passed.")));
  }
  const choice = (name, label, options) => el("label", {}, label, el("select", { onchange: (e) => { filters[name] = e.target.value; draw(); } },
    el("option", { value: "" }, "All"), options.map(([value, text]) => el("option", { value, selected: filters[name] === value }, text))));
  const content = [older(), el("h1", {}, "Findings"), summary,
    el("div", { class: "filters" },
      choice("target", "Target", record.targets.map((t) => [t.id, t.id])),
      choice("severity", "Severity", SEVERITIES.map((s) => [s, s])),
      choice("result", "Result", [["FAIL", "Failed"], ["UNVERIFIED", "Needs review"], ["ACCEPTED", "Accepted by policy"]]),
      el("label", {}, "Search", el("input", { type: "search", value: filters.text, oninput: (e) => { filters.text = e.target.value; draw(); } }))),
    el("div", { class: "split" }, list, detail)];
  draw();
  return content;
}

function evidence() {
  const { record, verification } = view;
  const changes = Object.entries(verification.sources).flatMap(([kind, paths]) => paths.map((path) => [kind, path]));
  const signatures = { valid: "Valid HMAC signature", missing: "Missing", invalid: "Invalid", not_checked: "Not checked: SECUREFLOW_SIGNING_KEY is not set" };
  return [
    older(),
    el("h1", {}, "Evidence"),
    el("section", { class: "panel" },
      el("h3", {}, status(verification.verdict)),
      el("p", {}, VERDICTS[verification.verdict]),
      verification.problems.length > 0 && el("ul", { class: "plain" }, verification.problems.map((p) => el("li", {}, p))),
      changes.length > 0 && el("ul", { class: "plain" }, changes.map(([kind, path]) => el("li", {}, "Input " + kind + ": ", el("code", {}, path)))),
      facts([["Assessment", el("code", {}, record.id)], ["Recorded status", record.summary.overall_status], ["Effective status", verification.effective_status],
        ["Valid until", date(record.expires_at)], ["Signature", signatures[verification.signature]],
        ["Result SHA-256", el("code", {}, record.result_sha256)], ["Ledger entry", verification.entry_hash && el("code", {}, verification.entry_hash)],
        ["Scope", record.workspace.scope], ["Owner", record.workspace.owner]]),
      el("div", { class: "actions" }, [["html", "HTML report"], ["markdown", "Markdown"], ["sarif", "SARIF"], ["wazuh", "Wazuh events"], ["json", "JSON record"]]
        .map(([format, label]) => el("button", { onclick: () => download(record.id, format) }, "Download " + label)))),
    el("h2", {}, "Checks performed"),
    ...record.targets.map((t) => el("details", {}, el("summary", {}, t.id + ": " + count(t.controls.reduce((n, c) => n + c.checks.length, 0), "check") + ", " + count(t.sources.length, "hashed input")),
      t.error && el("p", {}, t.error),
      t.controls.length > 0 && table(["Control", "Check", "Status", "Detail"], t.controls.flatMap((c) => c.checks.map((k) => el("tr", {},
        el("td", {}, c.title), el("td", {}, k.title), el("td", {}, status(k.status)), el("td", {}, k.detail)))), "Checks for " + t.id),
      el("p", { class: "muted" }, "Hashed inputs"),
      t.sources.length > 0 && table(["Path", "SHA-256"], t.sources.map((s) => el("tr", {}, el("td", {}, el("code", {}, s.path)), el("td", {}, el("code", {}, s.sha256)))), "Inputs of " + t.id))),
    el("h2", {}, "Method and limitations"),
    el("p", {}, record.method),
    el("ul", { class: "plain" }, [...new Set(record.targets.flatMap((t) => t.limitations))].map((text) => el("li", {}, text))),
  ];
}

function history() {
  const entries = state.history;
  const result = el("div", { "aria-live": "polite" });
  const pick = (label, value) => el("select", { "aria-label": label }, entries.map((e) => el("option", { value: e.id, selected: e.id === value }, date(e.created_at) + " · " + e.overall_status + " · " + e.id.slice(-8))));
  const base = pick("Older assessment", entries.length > 1 ? entries[1].id : entries[0].id);
  const head = pick("Newer assessment", entries[0].id);
  const lines = (title, items) => items.length > 0 && [el("h2", {}, title), table(["Severity", "Finding", "Location"], items.map((f) => el("tr", {},
    el("td", {}, f.severity), el("td", {}, f.title, el("br"), el("small", {}, f.message)), el("td", {}, f.target, el("br"), el("small", {}, f.path + ":" + f.line)))), title)];
  const compare = () => guard(async () => {
    const diff = await get("/api/compare?base=" + base.value + "&head=" + head.value);
    result.replaceChildren(...[
      el("p", {}, count(diff.resolved.length, "finding") + " resolved, " + diff.introduced.length + " new, " + diff.persisting + " unchanged."),
      diff.not_evaluated.length > 0 && el("p", {}, "Not evaluated in the newer assessment: " + diff.not_evaluated.join(", ") + "."),
      lines("New findings", diff.introduced), lines("Resolved findings", diff.resolved),
      diff.control_changes.length > 0 && el("h2", {}, "Control changes"),
      diff.control_changes.length > 0 && table(["Target", "Control", "Before", "After"], diff.control_changes.map((c) => el("tr", {},
        el("td", {}, c.target), el("td", {}, c.title), el("td", {}, status(c.from)), el("td", {}, status(c.to)))), "Control changes"),
    ].flat().filter(Boolean));
  });
  return [
    el("h1", {}, "History"),
    state.ledger_problems.length > 0 && el("section", { class: "panel verdict TAMPERED" }, el("div", {}, el("h3", {}, "The ledger was altered"),
      el("ul", { class: "plain" }, state.ledger_problems.map((p) => el("li", {}, p))))),
    table(["Assessment", "Status", { text: "Failed", num: true }, { text: "To review", num: true }, "Targets", ""], entries.map((e) => el("tr", {},
      el("td", {}, date(e.created_at), el("br"), el("small", {}, e.id)), el("td", {}, status(e.overall_status)),
      el("td", { class: "num" }, e.finding_count), el("td", { class: "num" }, e.review_count), el("td", {}, e.profile || "All"),
      el("td", {}, el("button", { "aria-label": "Open " + e.id, onclick: () => guard(async () => { await open(e.id); location.hash = "overview"; }) }, "Open")))), "Assessments"),
    entries.length > 1 && el("h2", {}, "Compare"),
    entries.length > 1 && el("div", { class: "actions" }, base, head, el("button", { onclick: compare }, "Compare")),
    result,
  ];
}

async function catalog() {
  if (!checks) checks = (await get("/api/checks")).checks;
  const names = { firewall: "Firewall configuration", wazuh: "Wazuh", agent: "AI agent configuration", "agent-trace": "AI agent tool calls", "agent-probe": "Prompt-injection probes" };
  return [
    el("h1", {}, "Checks"),
    el("p", {}, count(checks.length, "check") + " for infrastructure and AI agents. Application rules are listed in the documentation."),
    ...Object.entries(names).map(([domain, label]) => {
      const rows = checks.filter((c) => c.domain === domain);
      return el("details", {}, el("summary", {}, label + " (" + rows.length + ")"), table(["Check", "Severity", "Looks for", "Expected"], rows.map((c) => el("tr", {},
        el("td", {}, c.title, el("br"), el("small", {}, c.id)), el("td", {}, c.severity), el("td", {}, c.description), el("td", {}, c.expected))), label));
    }),
  ];
}

// --- routing --------------------------------------------------------------------------

async function route() {
  if (!state) return;
  const requested = location.hash.slice(1);
  const page = PAGES.some(([id]) => id === requested) ? requested : "overview";
  shell(page);
  await guard(async () => {
    const content = page === "checks" ? await catalog() : !view ? empty() : await { overview, findings, evidence, history }[page]();
    main.replaceChildren(...content.flat().filter(Boolean));
  });
}

window.addEventListener("hashchange", () => { notify(""); route().then(() => { main.focus({ preventScroll: true }); scrollTo(0, 0); }); });

guard(async () => {
  const match = /^#token=([\w-]+)$/.exec(location.hash);
  if (match) {
    sessionStorage.setItem("secureflow-token", match[1]);
    // Keeps the token out of the address bar and the browser history.
    window.history.replaceState(null, "", location.pathname);
  }
  token = sessionStorage.getItem("secureflow-token") || "";
  try {
    await refresh();
  } catch (error) {
    main.replaceChildren(el("div", { class: "panel empty" }, el("h3", {}, "The workspace could not be opened"), el("p", {}, error.message)));
    throw error;
  }
  await route();
});
