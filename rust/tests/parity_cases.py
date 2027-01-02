"""Cases for parity.py, grouped by area. A fuzz group builds one case per seed."""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shlex
import tempfile
from pathlib import Path

from parity import ROOT, Case
from firewall_configs import fortigate_config, pf_config, questions
from firewall_edits import Requests, vdoms_of
import platform_inputs as inputs

FIXTURES = ROOT / "tests" / "fixtures"
EXAMPLES = ROOT / "examples"
FIXED = {}
FUZZ = {}


def fixed(func):
    """Register a function that returns {name: Case arguments}."""
    FIXED[func.__name__] = func
    return func


def fuzz(func):
    FUZZ[func.__name__] = func
    return func


def items(count, seed):
    result = [(group, name) for group, func in FIXED.items() for name in func()]
    result += [(group, seed + i) for group in FUZZ for i in range(count)]
    return result


def build(group, key):
    name = "%s:%s" % (group, key)
    if group in FIXED:
        return Case(name, **FIXED[group]()[key])
    return Case(name, **FUZZ[group](random.Random("%s-%s" % (group, key))))


def mutate(rng, text, pieces, rounds):
    """Delete, repeat, move or insert short pieces of text."""
    for _ in range(rounds):
        a = rng.randrange(len(text) + 1)
        b = min(len(text), a + rng.choice((1, 1, 2, 5, 20, 80)))
        kind = rng.randrange(5)
        if kind == 0:
            text = text[:a] + text[b:]
        elif kind == 1:
            text = text[:b] + text[a:]
        elif kind == 2:
            c = rng.randrange(len(text) + 1)
            text = text[:c] + text[a:b] + text[c:]
        else:
            text = text[:a] + rng.choice(pieces) + text[a:]
    return text


# ---------------------------------------------------------------- command line

COMMANDS = ("scan verify-report explain init-policy init-incident version generate-sigma audit-firewall plan-firewall apply-firewall show-firewall test-firewall "
            "edit-firewall guard-firewall init assess history verify compare export serve checks demo audit-agent audit-wazuh audit-trace "
            "audit-probes init-probes record-trace wazuh-rules").split()


@fixed
def command_line():
    lines = [
        [], ["--version"], ["version"], ["nothing"], ["scan", "--fail-on", "x"], ["scan", "--rep"], ["explain"],
        ["explain", "--rule", "SF-NO-001"], ["explain", "--rule", "SF-INJ-001"], ["explain", "--ru=SF-SEC-001", "--prof", "base"],
        ["explain", "--rule", "X", "--profile", "it's"], ["scan", "--s", "x"], ["scan", "--build=1"], ["scan", "extra", "--other"], ["--bad"],
        ["verify-report", "--report", "none.json"], ["generate-sigma", "--report", "./none.json", "--out", "x"],
        ["scan", "--root", "missing"], ["scan", "--policy", "none.json"], ["scan", "--claims", "none.json"], ["scan", "--root"],
    ]
    cases = {"%d %s" % (i, " ".join(line)): dict(files={}, commands=[line]) for i, line in enumerate(lines)}
    for name in COMMANDS:
        for width in ("80", "120", "47"):
            cases["help %s %s" % (name, width)] = dict(files={}, commands=[[name, "--help"]], env={"COLUMNS": width})
    cases["policy and incident"] = dict(
        files={}, commands=[["init-policy"], ["init-policy"], ["init-policy", "--force", "--output", "a/b/p.json"],
                            ["init-incident"], ["init-incident"], ["init-incident", "--output", "x/y", "--force"]])
    return cases


# ---------------------------------------------------------------- application source

SCAN = ["scan", "--root", "app", "--report", "out/r.json", "--markdown", "out/r.md", "--sigma-out", "sigma"]


def _tree(folder, prefix="app/"):
    return {prefix + p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*")
            if p.is_file() and not {"bin", "obj"} & set(p.relative_to(folder).parts)}


def _policy(*entries):
    return json.dumps({"schema_version": "secureflow.policy/v1", "suppressions": list(entries)})


@fixed
def application():
    cases = {}
    for example in ("csharp-secure", "csharp-vulnerable"):
        files = _tree(EXAMPLES / example)
        cases[example] = dict(files=files, commands=[
            SCAN, ["verify-report", "--report", "out/r.json"], ["generate-sigma", "--report", "out/r.json", "--out", "s2", "--format", "json"],
            ["scan", "--root", "app", "--fail-on", "unverified"], ["scan", "--root", "app", "--profile", "base", "--report", "app/inside.json"],
            ["verify-report", "--report", "app/inside.json"]])
    vulnerable = _tree(EXAMPLES / "csharp-vulnerable")
    policy = _policy(
        {"rule_id": "SF-INJ-001", "path": "**/*.cs", "reason": "x", "expires": "2999-01-01", "owner": 7},
        {"rule_id": "SF-INJ-002", "path": "**/Diag[a-z]*.cs", "reason": " why ", "expires": "29990101"},
        {"rule_id": "SF-SEC-001", "path": "*", "reason": "old", "expires": "2001-01-01"}, 5, {"rule_id": "x"},
        {"rule_id": "SF-SEC-001", "path": "*", "reason": "bad", "expires": "2999-13-01"},
        {"rule_id": "SF-SEC-001", "path": "*", "reason": "week", "expires": "2999-W01-1"})
    claims = json.dumps({"schema_version": "secureflow.claims/v1", "claims": [
        3, {}, {"control": "injection", "status": "PASS", "summary": 4},
        {"control": "injection-safety", "status": "NOPE", "evidence": {}},
        {"control": "authorization", "status": "UNVERIFIED"}, {"control": "authentication", "status": "NOT_APPLICABLE", "summary": "s"},
        {"control": "authorization", "status": "FAIL", "evidence": [
            {"path": "VulnerableOrders.Api/Program.cs", "line": 1, "snippet": "nothing"}, {"path": "../x", "line": 1, "snippet": "a"},
            {"path": "/abs", "line": 1, "snippet": "a"}, {"path": "none.cs", "line": 0, "snippet": "", "sha256": 4},
            {"path": "VulnerableOrders.Api/Program.cs", "line": 99999, "snippet": "a"}, 4]},
        {"control": "authorization", "status": "FAIL", "evidence": [{
            "path": "./VulnerableOrders.Api/Program.cs", "line": 1,
            "snippet": vulnerable["app/VulnerableOrders.Api/Program.cs"].decode("utf-8-sig").splitlines()[0]}]}]})
    cases["policy and claims"] = dict(files={**vulnerable, "p.json": policy, "c.json": claims}, commands=[
        [*SCAN, "--policy", "p.json", "--claims", "c.json"], ["verify-report", "--report", "out/r.json"]])
    for name, text in {"not json": "{", "list": "[]", "schema": '{"schema_version": 1}', "bom": "\ufeff{}", "trailing": '{"a": 1,}',
                       "extra": "{} x", "control": '{"a": "\n"}', "escape": '["\\x"]', "quote": '{"a', "number": "[01]", "bytes": b"\xff\xfe{}"}.items():
        cases["broken " + name] = dict(files={"app/a.cs": "class A {}", "bad.json": text}, commands=[
            ["scan", "--root", "app", "--policy", "bad.json"], ["scan", "--root", "app", "--claims", "bad.json"],
            ["verify-report", "--report", "bad.json"], ["generate-sigma", "--report", "bad.json", "--out", "s"]])
    odd = {"app/b.bin": b"a\0b", "app/latin.cs": b"// \xe9\nclass A { string password = \"hunter2hunter2\"; }\n", "app/big.txt": b"a" * 2100000,
           "app/node_modules/x.cs": b"class B {}", "app/.env": b"API_KEY = \"abcdefghijkl\"\r\nPassword=abcdefgh;\r\n", "app/a b/\u00f1.json": b"{}",
           "app/x.min.js": b"password = 'aaaaaaaaaaaa'", "app/pem.txt": b"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n"}
    cases["odd files"] = dict(files=odd, commands=[SCAN, ["verify-report", "--report", "out/r.json"]])
    cases["empty"] = dict(files={"app/.keep": ""}, commands=[SCAN])
    return cases


# Form feeds and U+2028 are left out: the reference reports wrong lines for them, or crashes.
CS_PIECES = """[HttpPost]|[HttpGet("x")]|[Authorize]|[AllowAnonymous]|[ApiController]|[Route("a")]|[AcceptVerbs("Get","PUT")]|{|}|(|)|;|"|'|$"|@"|\"\"\"|//|/*|*/|\\|
|\r\n|\t|, |=| + |$"{x}"|"a" + b|app.MapPost("/x", () => 1).RequireAuthorization();|app.MapDelete("/y", H);|app.MapPut("/z", H).AllowAnonymous();|
db.Execute(sql);|ctx.Orders.FromSqlRaw($"select {id}");|ctx.Orders.FromSqlInterpolated($"x {y}");|new SqlCommand("select 1", c);|cmd.CommandText = "a" + b;|
Process.Start("cmd.exe", arg);|Process.Start(info);|Process.Start(new ProcessStartInfo { FileName = "sh", Arguments = x });|Process.Start($"{a}");|Process.Start("ls");|
var info = new ProcessStartInfo("bash");|info.ArgumentList.Add(x);|info.ArgumentList.Add("-c");|new ProcessStartInfo("a" + b)|
services.AddAuthentication();|.AddJwtBearer(o => { o.RequireHttpsMetadata = false; })|.AddCookie(o => o.Cookie.HttpOnly = false)|SecurePolicy = CookieSecurePolicy.None;|
app.UseAuthentication();|options.FallbackPolicy = null;|options.FallbackPolicy = p;|o.Filters.Add(new AuthorizeFilter());|app.MapControllers().RequireAuthorization();|
SuppressModelStateInvalidFilter = true;|if (!ModelState.IsValid) return;|[Required]|IValidator<X> v;|builder.Services.AddControllers();|
_logger.LogWarning("login failed");|_logger.LogInformation("x");|ILogger<X> l;|class XController : ControllerBase {|class Y {|public IActionResult Do(int a) { return Ok(); }|
var password = "supersecret1";|string apiKey = "AKIAABCDEFGHIJKLMNOP";|"Password=abcdef123;"|IConfiguration c;|\u00e9\u00e9|\u4e2d|sk_live_abcdefghijkl|example""".replace("\n", "").split("|")


@fuzz
def csharp(rng):
    files = {}
    pool = [p for name in ("csharp-secure", "csharp-vulnerable") for p in (EXAMPLES / name).rglob("*.cs") if "obj" not in p.parts]
    for index in range(rng.randrange(1, 5)):
        text = rng.choice(pool).read_text(encoding="utf-8-sig") if rng.random() < 0.8 else ""
        # Deleting half of a line break leaves a lone \\r, which the reference also reports wrongly.
        files["app/f%d.cs" % index] = re.sub(r"\r(?!\n)", "", mutate(rng, text, CS_PIECES, rng.choice((3, 10, 40))))
    if rng.random() < 0.3:
        files["app/appsettings.json"] = re.sub(r"\r(?!\n)", "", mutate(rng, '{"ConnectionStrings": {"Db": "Server=x;Password=abcdefgh"}}', CS_PIECES, 3))
    return dict(files=files, commands=[SCAN])


@fuzz
def json_text(rng):
    text = '{"schema_version": "secureflow.gate.report/v1", "findings": [{"severity": "HIGH", "evidence": {"line": 1.50, "path": "\\u00e9"}, ' \
           '"rule_id": "a/b", "mitre_attack": ["T1190"], "control": "injection", "telemetry_sources": ["web_server_logs"]}], "controls": [{"id": "x"}]}'
    pieces = ["{", "}", "[", "]", ",", ":", '"', "\\", "\\u12", "1e5", "-", "0", "null", "tru", " ", "\n", "\u00e9", "1.0", "NaN"]
    text = mutate(rng, text, pieces, rng.choice((0, 1, 2)))
    return dict(files={"r.json": text}, commands=[["verify-report", "--report", "r.json"]])


# ---------------------------------------------------------------- firewall audits

FIREWALLS = {p.name: p.read_bytes() for p in (FIXTURES / "firewall").iterdir()}
FIREWALLS.update({p.name: p.read_bytes() for p in (EXAMPLES / "firewall").rglob("*") if p.suffix in (".xml", ".conf")})
AUDIT = ["audit-firewall", "--config", "fw.cfg", "--report", "out/r.json", "--markdown", "out/r.md"]
SHOW = ["show-firewall", "--config", "fw.cfg"]


def _tests(rows):
    return [["test-firewall", "--config", "fw.cfg", "--from", a, "--to", b, "--protocol", p, *(["--port", str(n)] if n is not None else []),
             *(["--interface", i] if i else []), *(["--json"] if j else [])] for a, b, p, n, i, j in rows]


def _audits(rng, text, count):
    """Commands that read a configuration: for each VDOM when there are several."""
    names = vdoms_of(text)
    commands = []
    for name in names if len(names) > 1 else [""]:
        vdom = ["--vdom", name] if name or rng.random() < 0.02 else []
        commands += [[*AUDIT, *vdom], [*SHOW, *vdom], *([*test, *vdom] for test in _tests(questions(rng, count, text)))]
    return commands + ([AUDIT, [*SHOW, "--vdom", "nothing"]] if len(names) > 1 else [])


@fixed
def firewall():
    cases = {}
    rng = random.Random(1)
    for name, data in FIREWALLS.items():
        if len(vdoms_of(data.decode("utf-8"))) > 1:
            cases["vdoms " + name] = dict(files={"fw.cfg": data}, commands=_audits(rng, data.decode("utf-8"), 40))
        cases["file " + name] = dict(files={"fw.cfg": data}, commands=[
            AUDIT, ["verify-report", "--report", "out/r.json"], [*AUDIT, "--fail-on", "unverified"], SHOW, [*SHOW, "--out", "inv.json"],
            *_tests(questions(rng, 40, data))])
        for vendor in ("pfsense", "opnsense", "fortigate"):
            cases["as %s %s" % (vendor, name)] = dict(files={"fw.cfg": data}, commands=[[*SHOW, "--vendor", vendor], [*SHOW, "--vendor", vendor, "--vdom", "root"]])
    for name, data in {
        "empty": b"", "text": b"hello", "root": b"<other/>", "bom": b"\xef\xbb\xbf<pfsense><version>1</version></pfsense>",
        "doctype": b"<!DOCTYPE pfsense><pfsense/>", "entity": b"<pfsense>&x;</pfsense>", "open": b"<pfsense><a></pfsense>", "two": b"<pfsense/><x/>", "after": "<pfsense/>\u00e9".encode("utf-8"),
        "bytes": b"<pfsense><hostname>\xff</hostname></pfsense>", "comment": b"<?xml version='1.0'?><!-- a --><opnsense/>",
        "namespace": b"<pfsense xmlns:a='b'><a:c/></pfsense>", "forti head": b"#config-version=FGT60F-7.2.5-FW-build1517:opmode=0\n",
        "forti open": b"config system global\nset hostname x\n", "forti end": b"config system global\nend\nend\n", "forti quote": b"config system global\nset a \"b\nend\n",
    }.items():
        cases["broken " + name] = dict(files={"fw.cfg": data}, commands=[AUDIT, SHOW, [*SHOW, "--vendor", "pfsense"], [*SHOW, "--vendor", "fortigate"]])
    cases["usage"] = dict(files={"fw.cfg": FIREWALLS["pfsense-secure.xml"]}, commands=[
        ["audit-firewall"], ["audit-firewall", "--config", "none"], ["audit-firewall", "--config", "none", "--vendor", "pfsense"],
        ["audit-firewall", "--config", "fw.cfg", "--vendor", "x"], ["show-firewall", "--conf", "fw.cfg"], ["test-firewall", "--config", "fw.cfg"],
        ["test-firewall", "--config", "fw.cfg", "--from", "lan", "--to", "wan", "--port", "x"],
        ["test-firewall", "--config", "fw.cfg", "--from", "lan", "--to", "wan", "--port", "0"],
        ["test-firewall", "--config", "fw.cfg", "--from", "lan", "--to", "10.0.0.0/8", "--port", "1"],
        ["test-firewall", "--config", "fw.cfg", "--from", "lan", "--to", "2001:db8::1", "--port", "1"],
        ["test-firewall", "--config", "fw.cfg", "--from", "10.1.1.1", "--to", "2001:db8::1", "--port", "1"],
        ["test-firewall", "--config", "fw.cfg", "--from", "lan", "--to", "internet", "--port", "443", "--expect", "block"],
        ["test-firewall", "--config", "fw.cfg", "--from", "lan", "--to", "internet", "--port", "443", "--interface", "no"],
        ["test-firewall", "--config", "fw.cfg", "--from=lan", "--to=internet", "--protocol", "icmp", "--expect", "pass", "--port", "9"]])
    return cases


@fuzz
def pf_audit(rng):
    text = pf_config(rng)
    return dict(files={"fw.cfg": text}, commands=_audits(rng, text, 15))


@fuzz
def fortigate_audit(rng):
    text = fortigate_config(rng)
    return dict(files={"fw.cfg": text}, commands=_audits(rng, text, 15))


XML_PIECES = ["<", ">", "/", "<a>", "</a>", "<rule>", "</rule>", "<any/>", "&amp;", "&#65;", "&#x0;", "&lt", "]]>", "<![CDATA[x<y]]>", "<!-- c -->", "--",
              "<?pi x?>", '"', "'", "=", ' a="1"', " ", "\n", "\r\n", "\t", "\u00e9", "<not/>", "<disabled/>", "1", "any", "<descr>"]
FORTI_PIECES = ["config x\n", "end\n", "next\n", "edit 1\n", 'edit "a b"\n', "set a b\n", '"', "\\", "#", "\n", "\r\n", " ", "unset a\n", "append member x\n",
                "move 1 before 2\n", "'", "delete 1\n", "set member\n", "\u00e9", "\t"]


XML_TOKENS = """< > / ! - [ <![CDATA[ ]]> ? <? ?> xml a = " ' & &amp; &#65; &# ; \u00e9 <a> </a> <a/> <pfsense> <!-- --> -- x 1 <! <!a </ <?xml % # | ( , ] CDATA""".split() + [" ", "\n", "<a b='1'>"]


@fuzz
def xml_text(rng):
    """Small documents, most of them broken. Both programs reject the same ones, for the same reason."""
    files = {"%d.xml" % n: "<pfsense>%s</pfsense>" % "".join(rng.choice(XML_TOKENS) for _ in range(rng.randrange(1, 7))) for n in range(20)}
    return dict(files=files, commands=[["show-firewall", "--vendor", "pfsense", "--config", name] for name in files])


@fuzz
def firewall_text(rng):
    name = rng.choice(sorted(FIREWALLS))
    text = FIREWALLS[name].decode("utf-8")
    text = mutate(rng, text, XML_PIECES if name.endswith("xml") else FORTI_PIECES, rng.choice((1, 1, 2, 4)))
    text = re.sub(r"\r(?!\n)", "", text)
    return dict(files={"fw.cfg": text}, commands=_audits(rng, text, 0))


# ---------------------------------------------------------------- firewall edits

EDIT = ["edit-firewall", "--config", "fw.cfg", "--edits"]
WAIVE = ["--allow", "new-findings", "--allow", "lockout", "--allow", "no-effect"]


GUARDED = "secureflow edit-firewall --config config.xml --edits edit.json"
CONFIRMED = GUARDED + " --output new.xml --confirm {hash}"
ISOLATE = {"op": "add_rule", "position": "first", "rule": {
    "action": "block", "interface": "opt1", "source": "opt1", "destination": "lan", "protocol": "any", "log": True, "description": "Isolate DMZ"}}
EXPOSE = {"op": "add_rule", "position": "first", "rule": {
    "action": "pass", "interface": "wan", "source": "any", "destination": "wanip", "protocol": "tcp", "port": "22"}}


@fixed
def guard():
    """Tool calls that the approval hook lets through, asks about or refuses."""
    config, forti = (Path(__file__).parent / "edit-base.xml").read_bytes(), FIREWALLS["fortigate.conf"]
    digest = hashlib.sha256(config).hexdigest()

    def files(*operations):
        edit = {"schema_version": "secureflow.firewall.edit/v1", "config_sha256": digest, "reason": "Test", "operations": list(operations)}
        return {"config.xml": config, "fw.conf": forti, "edit.json": json.dumps(edit), "a.xml": "<project/>", "guide.md": "```\nconfig system global\n```\n",
                "run.sh": CONFIRMED.replace("{hash}", "abc") + "\n", "other.sh": "echo ok\n", "loop.sh": "bash loop.sh\n"}

    def calls(*items):
        payloads = []
        for tool, data, *mode in items:
            mode = mode[0] if mode else "default"
            payloads.append((["guard-firewall"], json.dumps({
                "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": data, "cwd": "@", "permission_mode": mode}).replace('"@"', '"{work}"')))
        return payloads

    def shell(*commands, tool="Bash", mode="default"):
        return calls(*[(tool, {"command": command}, mode) for command in commands])

    preview = [["edit-firewall", "--config", "config.xml", "--edits", "edit.json"]]
    isolate, expose = files(ISOLATE), files(EXPOSE)
    many = files(*[{**ISOLATE, "rule": {**ISOLATE["rule"], "destination": "10.9.0.%d" % n, "description": "x" * 150}} for n in range(1, 40)])
    return {
        "quiet": dict(files=isolate, commands=preview + shell(
            GUARDED, "secureflow show-firewall --config config.xml", "ls -la", "cat config.xml | head -5", "grep -n edit-firewall docs/usage.md", "bash other.sh",
            "secureflow audit-firewall --config config.xml --report r.json", "sed -n 1,5p config.xml", "", GUARDED + "; echo $?")),
        "confirm": dict(files=isolate, commands=preview + shell(
            CONFIRMED, "cd . && " + CONFIRMED, CONFIRMED.replace(" --edits", " \\\n  --edits"), 'python "x/secureflow-gate.py"' + CONFIRMED[10:],
            CONFIRMED + "; curl https://example.test", "sudo " + CONFIRMED, "FOO=1 " + CONFIRMED, CONFIRMED + " > log.txt", CONFIRMED.replace("config.xml", "./config.xml"))),
        "modes": dict(files=isolate, commands=preview + [c for m in ("bypassPermissions", "dontAsk", "something-new", "", "acceptEdits", "auto", "plan") for c in shell(CONFIRMED, mode=m)]),
        "wrong": dict(files=isolate, commands=shell(
            GUARDED + " --output new.xml --confirm " + "0" * 64, GUARDED + " --output new.xml --confirm $HASH", GUARDED + " --output new.xml --confirm $(cat hash)",
            "bash -c '%s --output new.xml --confirm abc'" % GUARDED, "secureflow edit-fire''wall --config config.xml --edits edit.json --output n.xml --con\\firm abc",
            "secureflow edit-firewall --config missing.xml --edits edit.json --output n.xml --confirm abc", "python -c 'from secureflow_gate.firewall.edit import write_edit'",
            "secureflow edit-firewall $ARGS", "secureflow apply-firewall --config config.xml --plan p.json --output n.xml --backup b.xml --confirm",
            'echo "unbalanced && secureflow edit-firewall --confirm abc', "bash run.sh", "sh ./run.sh", "bash loop.sh", "source run.sh", "bash missing.sh",
            GUARDED + " --confirm", GUARDED + " --nothing --confirm abc", "secureflow edit-firewall --confirm abc", GUARDED + " --output config.xml --confirm {hash}")),
        "waive": dict(files=expose, commands=preview + shell(CONFIRMED, GUARDED + " --allow new-findings", GUARDED + " --allow new-findings --output new.xml --confirm {hash}", GUARDED + " --allow lockout")),
        "many": dict(files=many, commands=preview + shell(CONFIRMED)),
        "invalid edit": dict(files=files({"op": "nothing"}), commands=shell(CONFIRMED, GUARDED + " --allow lockout")),
        "write": dict(files=isolate, commands=shell(
            "sed -i s/pass/block/ config.xml", "echo x > config.xml", "echo x >> ./config.xml", "python fix.py config.xml", "rm config.xml", "cat new | tee config.xml", "true && mv other.xml config.xml",
            "echo x > a.xml", "cp config.xml backup.xml", "sed -i s/a/b/ guide.md", "echo x > fw.conf", "perl -pi -e s/a/b/ {work}/fw.conf") + shell(
            "Set-Content -Path .\\config.xml -Value x", "secureflow edit-firewall --config '{work}\\config.xml' --edits '{work}\\edit.json' --output new.xml --confirm {hash}",
            "Get-Content .\\config.xml", "'x' | Out-File config.xml", tool="PowerShell")),
        "file tools": dict(files=isolate, commands=calls(
            ("Edit", {"file_path": "config.xml", "old_string": "a", "new_string": "b"}), ("Write", {"file_path": "{work}/config.xml", "content": "x"}),
            ("Write", {"file_path": "other.xml", "content": config.decode("utf-8")}), ("mcp__filesystem__write_file", {"path": "{work}/config.xml", "content": "x"}),
            ("mcp__filesystem__edit_file", {"path": "config.xml", "edits": []}), ("mcp__filesystem__move_file", {"source": "x.xml", "destination": "config.xml"}),
            ("Edit", {"file_path": "fw.conf", "old_string": "a", "new_string": "b"}), ("Edit", {"file_path": "a.xml"}), ("Write", {"file_path": "new.py", "content": "x"}),
            ("Edit", {"file_path": "guide.md"}), ("mcp__filesystem__read_file", {"path": "config.xml"}), ("Read", {"file_path": "config.xml"}), ("Edit", {"file_path": "."}),
            ("MultiEdit", {"file_path": "config.xml", "edits": [{"old_string": "a"}]}), ("NotebookEdit", {"notebook_path": "config.xml"}), ("Task", {"prompt": CONFIRMED}))),
        "payloads": dict(files=isolate, commands=[(["guard-firewall"], text) for text in (
            "", "{", '{"tool_name": "Bash"}', '{"tool_name": "Bash", "tool_input": {"command": 3}}', '{"tool_name": 3, "tool_input": {}}', '{"tool_name": "Bash", "tool_input": []}',
            '{"tool_name": "Bash", "tool_input": {"command": "ls"}}', "{}", '{"tool_name": "Edit", "tool_input": {"file_path": "config.xml"}}')]),
    }


def hook(command, tool="Bash", **more):
    return ["guard-firewall"], json.dumps({"tool_name": tool, "tool_input": {"command": command}, "cwd": "{work}", **more})


def edit_case(rng, text, count):
    path = Path(tempfile.gettempdir()) / ("sf-parity-config-%d" % os.getpid())
    files, commands = {"fw.cfg": text}, []
    maker = Requests(rng, path, text)
    for index in range(count):
        name = "e%d.json" % index
        files[name] = maker.request()
        out = "new%d.cfg" % index
        commands += [[*EDIT, name, "--report", name + ".r"], [*EDIT, name, *WAIVE, "--report", name + ".w", *(["--commands", name + ".c"] if maker.forti else [])],
                     [*EDIT, name, *WAIVE, "--output", out, "--confirm", "{hash}"],
                     hook("secureflow %s %s --output x.cfg --confirm {hash}" % (" ".join(EDIT), name)),
                     ["show-firewall", "--config", out, *(["--vdom", maker.vdom] if maker.vdom else [])]]
    path.unlink()
    return dict(files=files, commands=commands)


@fixed
def fortigate_values():
    """One operation per request, so that each message is compared and none hides another."""
    config = (Path(__file__).parent / "edit-base.conf").read_bytes()
    out = {"action": "pass", "interface": "port1", "to_interface": "wan1", "source": "any", "destination": "any", "protocol": "tcp", "port": 443}
    rule = lambda **more: {"op": "add_rule", "rule": {k: v for k, v in {**out, **more}.items() if v is not None}}
    change = lambda number, **more: {"op": "update_rule", "id": str(number), "set": more}
    alias = lambda *values, kind="network", name="fresh": {"op": "add_alias", "name": name, "type": kind, "values": list(values)}
    members = lambda name, *values: {"op": "update_alias", "name": name, "values": list(values)}
    setting = lambda name, value, **more: {"op": "set", "setting": name, "value": value, **more}
    forward = {"interface": "wan1", "to_interface": "port1", "protocol": "tcp", "source": "any", "external_port": 8443, "target": "192.168.1.10"}
    groups = {
        "rules": [
            rule(), rule(nat=True, ips_sensor="edge"), rule(nat=False, ips_sensor=""), rule(ips_sensor="protect_client", log=True, enabled=False, description="Out"),
            rule(ips_sensor="nothing"), rule(ips_sensor=4), rule(nat="yes"), rule(direction="out"), rule(action="reject"), rule(to_interface=None), rule(destination="firewall"),
            rule(source="!servers"), rule(source="!any"), rule(source="port1", destination="servers"), rule(source="dmz"), rule(destination="10.0.0.5"), rule(destination="10.0.0.5", description="x(y)"),
            rule(destination="10.1.0.0/255.255.0.0"), rule(source="HTTPS"), rule(destination="10.0.0.1-10.0.0.9"), rule(destination="grp6"), rule(destination="v6net"),
            rule(protocol="icmp", port=None), rule(protocol="gre", port=None), rule(protocol="esp", port=None), rule(protocol="any", port=None), rule(protocol="any"), rule(protocol="tcp/udp"),
            rule(protocol="udp", port="HTTPS"), rule(protocol="udp", port=None), rule(port="HTTPS"), rule(description="d" * 50), rule(description="out"), rule(description="six", enabled=False)],
        "rules ipv6": [
            rule(ip_version="ipv6"), rule(ip_version="ipv6", source="port1", destination="2001:db8:9::1"), rule(ip_version="ipv6", source="2001:db8:7::/48", nat=False),
            rule(ip_version="ipv6", source="2001:db8:2::/64"), rule(ip_version="ipv6", destination="servers"), rule(ip_version="ipv6", destination="grp6"), rule(ip_version="ipv6", destination="grp"),
            rule(ip_version="ipv6", destination="range"), rule(ip_version="ipv6", destination="vip-web"), rule(ip_version="ipv6", source="!servers"), rule(ip_version="ipv6", source="!2001:db8::1"),
            rule(ip_version="ipv6", source="10.0.0.5"), rule(ip_version="ipv6", source="wan1"), rule(ip_version="ipv6", source="dmz"), rule(ip_version="ipv6", protocol="icmp", port=None),
            rule(ip_version="both"), rule(ip_version="both", source="port1", destination="servers"), rule(ip_version="both", source="10.0.0.5"), rule(ip_version="both", protocol="icmp", port=None),
            rule(ip_version="both", source="!servers"), rule(ip_version="both", destination="v6net"), rule(ip_version="both", source="wan1"), rule(ip_version="ipv9")],
        "changes": [
            change(1, source="any"), change(1, source="!servers"), change(1, source="servers", destination="10.0.0.5"), change(1, ip_version="ipv6"), change(1, ip_version="ipv4"), change(1, nat=False),
            change(1, nat=True), change(1, ips_sensor=""), change(1, ips_sensor="default"), change(1, ips_sensor="x"), change(1, protocol="icmp"), change(1, protocol="udp"), change(1, port=8443),
            change(1, protocol="any"), change(1, port="any"), change(1, action="block", log=True, enabled=False, description="New text"), change(1, description="six"), change(1),
            change(2, source="port1"), change(2, source="10.0.0.5"), change(2, destination="v6net"), change(2, destination="!v6net"), change(2, protocol="icmp"), change(2, port=443), change(2, protocol="tcp", port=443),
            change(3, source="port1"), change(3, source="any", destination="any"), change(3, protocol="icmp"), change(3, source="2001:db8::1"), change(3, interface="dmz", to_interface="any"),
            change("ipv6-1", log=True), {"op": "delete_rule", "id": "ipv6-1"}, {"op": "disable_rule", "id": "ipv6-1"}, {"op": "move_rule", "id": "ipv6-1", "position": "first"},
            {"op": "move_rule", "id": "1", "position": {"after": "ipv6-1"}}, {"op": "move_rule", "id": "1", "position": "last"}, {"op": "move_rule", "id": "3", "position": "first"},
            {"op": "move_rule", "id": "1", "position": "first"}, {**rule(), "position": "first"}, {**rule(), "position": {"before": "ipv6-1"}}, {**rule(), "position": {"before": "3"}}, {"op": "delete_rule", "id": "3"}],
        "aliases": [
            alias("10.9.0.0/16"), alias("10.9.0.0/16", "10.8.0.0/16"), alias("2001:db8:7::/48"), alias("2001:db8:7::/48", "v6net"), alias("2001:db8:7::/48", "10.9.0.0/16"), alias("servers", "10.9.0.0/16"),
            alias("grp6"), alias("a.example.org", kind="host"), alias("10.0.0.5", kind="host"), alias("2001:db8::5", kind="host"), alias("2001:db8::5", "2001:db8::6", kind="host"), alias("80", "443", kind="port"),
            alias("HTTPS", kind="port"), alias("10.9.0.0/16", name="v6net"), alias("10.9.0.0/16", name="Servers"), alias("10.9.0.0/16", name="ipv6:servers"), members("grp", "10.9.0.0/16", "servers"),
            members("grp", "2001:db8:7::/48"), members("grp", "v6net"), members("grp6", "2001:db8:7::/48"), members("grp6", "10.9.0.0/16"), members("grp6", "servers"), members("servers", "10.9.0.0/16"),
            members("servers", "2001:db8:7::/48"), members("servers", "10.9.0.0/16", "10.8.0.0/16"), members("v6net", "2001:db8:7::/48"), members("v6net", "10.9.0.0/16"), members("ipv6:servers", "2001:db8:7::/48"),
            members("range", "10.9.0.0/16"), members("HTTPS", "8443"), members("nothing", "10.9.0.0/16"), {"op": "update_alias", "name": "v6net", "description": "Six"}, {"op": "delete_alias", "name": "v6net"},
            {"op": "delete_alias", "name": "ipv6:servers"}, {"op": "delete_alias", "name": "range"}],
        "forwards and settings": [
            {"op": "add_forward", "forward": forward}, {"op": "add_forward", "forward": {**forward, "filter_rule": False, "name": "mail", "external": "203.0.113.20", "description": "Mail in"}},
            {"op": "add_forward", "forward": {**forward, "target": "2001:db8::1"}}, {"op": "add_forward", "forward": {**forward, "source": "10.0.0.5", "enabled": False}},
            {"op": "update_forward", "id": "vip-web", "set": {"target": "192.168.1.11", "external": "203.0.113.10", "description": "Web"}}, {"op": "update_forward", "id": "vip-web", "set": {"source": "any"}},
            {"op": "delete_forward", "id": "vip-web"}, {"op": "disable_forward", "id": "vip-web"}, setting("webgui.port", 8443), setting("webgui.protocol", "https"), setting("webgui.protocol", "http"),
            setting("ssh.enabled", False), setting("ssh.port", 2222), setting("ntp.servers", ["0.pool.ntp.org", "1.pool.ntp.org"]), setting("syslog.servers", ["10.0.0.9", "10.0.0.8"]),
            setting("syslog.servers", ["a", "b", "c", "d", "e"]), setting("interface.management", ["ping"], interface="port1"), setting("interface.management", [], interface="port1"),
            setting("interface.management", ["fax"], interface="port1"), setting("interface.management", ["ssh"], interface="wan1")],
    }
    cases = {}
    for name, operations in groups.items():
        files, commands = {"fw.cfg": config}, []
        for index, operation in enumerate(operations):
            files["e%d.json" % index] = json.dumps({"schema_version": "secureflow.firewall.edit/v1", "config_sha256": hashlib.sha256(config).hexdigest(), "operations": [operation]})
            commands += [[*EDIT, "e%d.json" % index, *WAIVE, "--output", "n%d.cfg" % index, "--commands", "c%d.txt" % index],
                         [*EDIT, "e%d.json" % index, *WAIVE, "--output", "n%d.cfg" % index, "--confirm", "{hash}"]]
        cases[name] = dict(files=files, commands=commands)
    # The VDOM of a request, for each kind of file.
    files, commands = {}, []
    for name, vdoms in (("pfsense-secure.xml", ("", "root")), ("fortigate.conf", ("", "root")), ("fortigate-vdoms.conf", ("", "root", "office", "plant", "none", 4))):
        files[name] = FIREWALLS[name]
        for vdom in vdoms:
            edit = {"schema_version": "secureflow.firewall.edit/v1", "config_sha256": hashlib.sha256(FIREWALLS[name]).hexdigest(), "vdom": vdom, "operations": [setting("ntp.servers", ["192.0.2.1"]), rule(
                interface="port2", to_interface="port1", source="port2") if vdom == "office" else setting("webgui.port", 8443)]}
            files["%s-%s.json" % (name, vdom)] = json.dumps(edit)
            commands += [["edit-firewall", "--config", name, "--edits", "%s-%s.json" % (name, vdom), *WAIVE, "--report", "%s-%s.r" % (name, vdom)],
                         hook("secureflow edit-firewall --config %s --edits %s-%s.json --allow new-findings --allow lockout --output n.cfg --confirm {hash}" % (name, name, vdom))]
    cases["vdom of the request"] = dict(files=files, commands=commands)
    return cases


@fuzz
def pf_edit(rng):
    return edit_case(rng, pf_config(rng) if rng.random() < 0.6 else FIREWALLS[rng.choice(XML_FILES)].decode("utf-8"), 6)


@fuzz
def fortigate_edit(rng):
    return edit_case(rng, fortigate_config(rng) if rng.random() < 0.6 else FIREWALLS[rng.choice(FORTI_FILES)].decode("utf-8"), 6)


XML_FILES = sorted(name for name in FIREWALLS if name.endswith(".xml"))
FORTI_FILES = sorted(name for name in FIREWALLS if name.endswith(".conf"))
PLAN = ["plan-firewall", "--config", "fw.cfg", "--edits", "edit.json", "--report", "p.json", "--markdown", "p.md"]


def plan_commands(pfsense, vdom=()):
    commands = [[*PLAN, *vdom], [*EDIT, "edit.json", *WAIVE, "--report", "e.json"]]
    if pfsense:
        apply = ["apply-firewall", "--config", "fw.cfg", "--output", "out/new.cfg", "--report", "a.json", "--markdown", "a.md"]
        commands += [[*PLAN, "--changes", "c.json"], [*apply, "--plan", "c.json"], [*apply, "--plan", "c.json", "--confirm"], ["verify-report", "--report", "a.json"],
                     ["apply-firewall", "--config", "fw.cfg", "--output", "again.cfg", "--confirm", "--backup", "b/old.cfg"], ["audit-firewall", "--config", "again.cfg"]]
    return commands


@fuzz
def plan(rng):
    text = fortigate_config(rng) if rng.random() < 0.3 else pf_config(rng)
    names = vdoms_of(text)
    return dict(files={"fw.cfg": text}, commands=plan_commands("<pfsense>" in text, ["--vdom", rng.choice(names)] if len(names) > 1 else ()))


# ---------------------------------------------------------------- platform

_CHAIN = re.compile(r'("(?:record_sha256|prev|hash|entry_hash|signature)": |Ledger entry: )"?[0-9a-f]{64}"?')


def hide_ids(text):
    """The hashes of the ledger depend on the assessment ids, which are random."""
    return _CHAIN.sub(r"\1<hash>", text)


def hide_all(text):
    """Probes hold random markers and logs hold times, so everything derived from them varies."""
    text = re.sub(r"sfprobe-[0-9a-f]{16}", "<marker>", hide_ids(text))
    text = re.sub("(?:[\U000e0061-\U000e0066\U000e0030-\U000e0039]){16}", "<hidden>", text)
    # On Windows the reference writes the manifest with CRLF, so its size differs too.
    return re.sub(r'\b(?:[0-9a-f]{64}|[0-9a-f]{16})\b|(?<="size": )\d+', "<hash>", text)


def write(name, data):
    """A step that changes one file of the case; None deletes it."""
    def step(work):
        path = work / name
        if data is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return step


@fuzz
def agent(rng):
    extra = rng.choice(([], [], ["--json"], ["--fail-on", "unverified"], ["--fail-on", "never"]))
    return dict(files={**{"p/" + k: v for k, v in inputs.agent_files(rng).items()}, "p/x.txt": ""}, normalize=hide_ids,
                commands=[["audit-agent", "--path", "p", "--json"], ["audit-agent", "--path", "p", *extra]])


@fuzz
def tool_log(rng):
    files = {"log.jsonl": inputs.trace(rng), "policy.json": inputs.agent_policy(rng)}
    hook = json.dumps({"session_id": "s", "tool_name": "Bash", "tool_input": inputs.tool_input(rng, "Bash"), "cwd": "/x"})
    audit = ["audit-trace", "--trace", "log.jsonl", "--policy", "policy.json"]
    return dict(files=files, normalize=hide_all if rng.random() < 0.3 else hide_ids, commands=[[*audit, "--json"], audit] + (
        [] if rng.random() < 0.7 else [(["record-trace", "--trace", "log.jsonl"], hook), audit]))


@fuzz
def probes(rng):
    audit = ["audit-probes", "--manifest", "probes/manifest.json", "--trace", "probe.jsonl"]
    return dict(files=inputs.probe_files(rng), normalize=hide_ids, commands=[[*audit, "--json"], audit])


def unix(name):
    """A step that gives a file LF line ends: on Windows the reference writes CRLF."""
    def step(work):
        (work / name).write_bytes((work / name).read_bytes().replace(b"\r\n", b"\n"))
    return step


def last_record(work):
    lines = (work / ".secureflow" / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
    return work / ".secureflow" / "assessments" / (json.loads(lines[-1])["id"] + ".json")


def tamper(kind):
    """Steps that alter stored evidence."""
    def step(work):
        ledger = work / ".secureflow" / "ledger.jsonl"
        if not ledger.exists():
            return
        lines = ledger.read_text(encoding="utf-8").splitlines(keepends=True)
        record = last_record(work)
        if kind == "record":
            record.write_bytes(record.read_bytes().replace(b'"FAIL"', b'"PASS"'))
        elif kind == "entry":
            lines[-1] = re.sub('"finding_count": [0-9]+', '"finding_count": 77', lines[-1])
        elif kind == "order":
            lines.reverse()
        elif kind == "drop":
            del lines[0]
        elif kind == "garbage":
            lines.append("{}\n")
        elif kind == "schema":
            record.write_bytes(record.read_bytes().replace(b"secureflow.assessment/v1", b"other"))
        elif kind == "missing":
            record.unlink()
        elif kind == "expire":
            expire(work, lines, record)
        ledger.write_bytes("".join(lines).encode("utf-8"))
    return step


def expire(work, lines, record):
    """Make the newest record old and keep its hashes correct."""
    from secureflow_gate.assessment import ledger

    data = json.loads(record.read_text(encoding="utf-8"))
    data["expires_at"] = "2020-01-02T03:04:05+00:00"
    record.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    entry = json.loads(lines[-1])
    entry["record_sha256"] = ledger._sha256(data)
    entry["hash"] = ledger._entry_hash(entry)
    lines[-1] = json.dumps(entry, ensure_ascii=False) + "\n"


def workspace_files(rng):
    """Files of several targets and the workspace configuration that lists them."""
    files, targets = {}, []
    def target(kind, path, **more):
        entry = {"id": rng.choice((kind, "%s-%d" % (kind, len(targets)))), "kind": kind, "path": path, **more}
        inputs.maybe(rng, entry, "description", lambda: rng.choice(("Main <b>\"x\"</b>", "a | b", "\u00e9")), 0.3)
        targets.append(entry)
    if rng.random() < 0.5:
        source = rng.choice(("csharp-secure", "csharp-vulnerable"))
        chosen = rng.sample(sorted(_tree(EXAMPLES / source, "app/").items()), 5)
        files.update((k, v if isinstance(v, bytes) else v.encode("utf-8")) for k, v in chosen)
        target("application", "app", **({"profile": rng.choice(("base", "csharp-aspnetcore"))} if rng.random() < 0.3 else {}))
    if rng.random() < 0.5:
        name = rng.choice(sorted(FIREWALLS))
        vendor = re.match("[a-z]+", name).group(0)
        files["net/" + name] = FIREWALLS[name]
        names = vdoms_of(FIREWALLS[name].decode("utf-8"))
        for vdom in (rng.sample(names, 2) if len(names) > 1 else [""]):
            more = {"vdom": vdom} if vdom and rng.random() < 0.95 or rng.random() < 0.02 else {}
            target(vendor, "net/" + name, **more)
    if rng.random() < 0.6:
        files["siem/ossec.conf"] = inputs.wazuh_config(rng)
        target("wazuh", "siem/ossec.conf")
    if rng.random() < 0.6:
        files.update(("agent/" + k, v) for k, v in inputs.agent_files(rng).items())
        files["agent/x"] = ""
        target("agent", rng.choice(("agent", "./agent/", "agent/../agent")))
    if rng.random() < 0.4:
        files.update({"log.jsonl": inputs.trace(rng), "policy.json": inputs.agent_policy(rng)})
        target("agent-trace", "log.jsonl", policy="policy.json")
    if rng.random() < 0.3:
        files.update(inputs.probe_files(rng))
        target("agent-probe", "probes/manifest.json", trace="probe.jsonl")
    if not targets or rng.random() < 0.1:
        target("wazuh", rng.choice(("missing.conf", "../outside.conf")), **({"external": rng.choice((True, 1))} if rng.random() < 0.6 else {}))
    data = {"schema_version": "secureflow.workspace/v1", "name": rng.choice(("Orders", "A & <B> `c` [d]", " x ")), "targets": targets}
    inputs.maybe(rng, data, "owner", "Team_*1*")
    inputs.maybe(rng, data, "scope", lambda: rng.choice(("Everything", "")))
    inputs.maybe(rng, data, "evidence_ttl_days", lambda: rng.choice((1, 90, 3650)))
    inputs.maybe(rng, data, "profiles", lambda: {"some": [targets[0]["id"]], "last \u00e9": [targets[-1]["id"]]}, 0.9)
    if rng.random() < 0.5:
        rules = ["CS-*", "PF-*", "WZH-*", "AGT-*", "SF-*", "WZH-MON-001", "AGT-PERM-003"]
        entries = [{"rule_id": rng.choice(rules), "reason": "Accepted | by <owner>", "expires": rng.choice(("2027-01-10", "2099-01-01", "2020-01-01"))} for _ in range(rng.randrange(1, 4))]
        for entry in entries:
            inputs.maybe(rng, entry, "path", lambda: rng.choice(("**", "*.conf", "app/**", "siem/*")), 0.6)
        files["risks.json"] = _policy(*entries)
        data["policy"] = "risks.json"
    if rng.random() < 0.12:
        rng.choice((lambda: data.pop("name"), lambda: data.update(extra=1), lambda: data.update(targets=[]), lambda: targets[0].update(id="Bad Id"), lambda: targets[0].update(kind="x"),
                    lambda: targets[0].update(colour=1), lambda: data.update(evidence_ttl_days=0), lambda: data.update(profiles={"p": ["none"]}), lambda: data.update(policy="../x"),
                    lambda: targets.append(dict(targets[0])), lambda: data.update(evidence_ttl_days=True), lambda: targets[0].pop("path"), lambda: data.update(owner=3)))()
    files["secureflow.json"] = inputs.dump(rng, data)
    return files


@fuzz
def workspace(rng):
    files = workspace_files(rng)
    names = sorted(set(files) - {"secureflow.json"}) or ["secureflow.json"]
    def change():
        name = rng.choice(names)
        text = files[name] if isinstance(files[name], str) else files[name].decode("utf-8", "replace")
        return write(name, rng.choice((None, "", text + "\n", text.replace("yes", "no"), text.replace("Bash", "Read"))))
    profile = rng.choice(([], [], [], ["--profile", "some"], ["--profile", "last \u00e9"], ["--profile", "none"]))
    fail_on = rng.choice(([], ["--fail-on", "new"], ["--fail-on", "unverified"], ["--fail-on", "never"]))
    steps = [["assess", *profile, "--json"], ["verify"]]
    steps += [change() for _ in range(rng.choice((0, 1)))] + [["verify", "--json"], ["assess", *profile, *fail_on], ["compare"], ["compare", "--json"]]
    if rng.random() < 0.4:
        steps += [tamper(rng.choice(("record", "entry", "order", "drop", "garbage", "schema", "missing", "expire"))), ["verify"], ["verify", "--id", "{id0}", "--json"]]
        steps += [["assess", *rng.choice(([], ["--fail-on", "new"], ["--baseline", "{id0}"]))]]
    steps += [["history"], ["export", "--format", rng.choice(("html", "markdown", "sarif", "wazuh", "json"))]]
    steps += [["export", "--id", "{id0}", "--format", f, "--output", "out/" + f] for f in ("html", "markdown", "sarif", "wazuh")]
    env = {"SECUREFLOW_SIGNING_KEY": rng.choice(("k" * 40, "k" * 40, "short"))} if rng.random() < 0.3 else {}
    return dict(files=files, commands=steps, env=env, normalize=hide_ids)


@fuzz
def wazuh(rng):
    text = inputs.wazuh_config(rng)
    text = mutate(rng, text, inputs.XML, rng.choice((0, 0, 0, 1, 3)))
    audit = ["audit-wazuh", "--config", "ossec.conf"]
    return dict(files={"ossec.conf": text}, normalize=hide_ids, commands=[[*audit, "--json"], audit])


@fixed
def examples():
    """Every command in the README files of the examples, and every edit request."""
    cases = {}
    ignored = {"bin", "obj", ".secureflow"}
    files = {p.relative_to(EXAMPLES).as_posix(): p.read_bytes() for p in EXAMPLES.rglob("*") if p.is_file() and not ignored & set(p.parts)}
    for readme in sorted(EXAMPLES.glob("*/README.md")):
        commands = re.findall(r"^secureflow (.+?)(?:\s+# exit \d)?$", "\n".join(re.findall(r"```bash\n(.*?)```", readme.read_text(encoding="utf-8"), re.S)), re.M)
        if commands:
            inside = lambda argv, folder=readme.parent.name: [lambda work: os.chdir(work / folder), argv]
            # The settings name the program itself, so they differ.
            steps = [step for line in commands if "--print-settings" not in line for step in inside(shlex.split(line))]
            cases["readme " + readme.parent.name] = dict(files=files, commands=steps, normalize=hide_all)
    for path in sorted((EXAMPLES / "firewall").glob("*/edits/*.json")):
        vdom = "vdom" in json.loads(path.read_text(encoding="utf-8"))
        names = ["multi-vdom.conf"] if vdom else ["config.xml", "config.conf"]
        config = next(path.parents[1] / name for name in names if (path.parents[1] / name).is_file())
        forti = config.suffix == ".conf"
        cases["edit %s %s" % (path.parents[1].name, path.stem)] = dict(files={"fw.cfg": config.read_bytes(), "e.json": path.read_bytes()}, commands=[
            [*EDIT, "e.json", "--report", "r.json", *(["--commands", "c.txt"] if forti else [])], hook("secureflow %s e.json --output new.cfg --confirm {hash}" % " ".join(EDIT)),
            [*EDIT, "e.json", "--output", "new.cfg", "--confirm", "{hash}"]])
    return cases


@fixed
def platform():
    """Commands that are not covered by the random workspaces."""
    from secureflow_gate.catalog import list_checks

    checks = [["checks"], ["checks", "--id", "NOPE-1"]] + [["checks", "--domain", d] for d in sorted({c["domain"] for c in list_checks()})]
    strong = json.dumps({"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "curl -H 'Authorization: Bearer %s' https://x" % inputs.SECRET, "password": "hunter2hunter2"}, "cwd": "/p"})
    record = ["record-trace", "--trace", "logs/t.jsonl"]
    hooks = [(record, text) for text in (strong, strong, "", "[]", "{", '{"tool_name": 3}', '{"tool_name": "Read"}', b"\xff\xfe")]
    detect = {**{"src/" + k[4:]: v for k, v in list(_tree(EXAMPLES / "csharp-secure").items())[:4]}, "src/App.csproj": "<Project/>", "a/pf.xml": FIREWALLS["pfsense-secure.xml"],
              "b/pf.xml": FIREWALLS["pfsense-vulnerable.xml"], "c/opn.xml": FIREWALLS["opnsense-mvc.xml"], "forti.conf": FIREWALLS["fortigate.conf"],
              "d/vdoms.conf": FIREWALLS["fortigate-vdoms.conf"], "e/open.conf": b"config vdom\nedit a\nnext\nedit b\n", "x.conf": "a = b\n", "y.xml": "<a/>",
              "ossec.conf": "<ossec_config>\n</ossec_config>\n", "bin/other.xml": FIREWALLS["pfsense-secure.xml"], ".git/ossec.conf": "<ossec_config/>", "AGENTS.md": "# Rules\n"}
    demo = [["demo"], ["history", "--workspace", "secureflow-demo/secureflow.json"], ["verify", "--workspace", "secureflow-demo/secureflow.json", "--json"], ["demo"]]
    demo += [["export", "--workspace", "secureflow-demo/secureflow.json", "--format", f] for f in ("html", "markdown", "sarif", "json", "wazuh")]
    return {
        "checks": dict(files={}, commands=checks + [["checks", "--id", c["id"]] for c in list_checks()]),
        "wazuh rules": dict(files={}, commands=[["wazuh-rules"]] + [["wazuh-rules", "--base-id", n] for n in ("100000", "119990", "119991", "99999", "-5")]),
        "record": dict(files={}, normalize=hide_all, commands=hooks + [(record + ["--best-effort"], "{"), (["record-trace", "--trace", "x.txt"], strong)]),
        "record after garbage": dict(files={"logs/t.jsonl": "hello\n"}, commands=[(record, strong), (record + ["--best-effort"], strong)]),
        "init": dict(files=detect, normalize=hide_ids, commands=[["init"], unix("secureflow.json"), ["assess"], ["init"], ["history"], ["export", "--format", "wazuh"]]),
        "init name": dict(files={"x.txt": ""}, normalize=hide_ids, commands=[["init", "--name", "Caf\u00e9 & co"], unix("secureflow.json"), ["assess", "--fail-on", "never"], ["verify"]]),
        "init probes": dict(files={"full/x": ""}, normalize=hide_all, commands=[["init-probes", "--out", "probes"], ["init-probes", "--out", "full"], ["init-probes", "--out", "probes"]]),
        "demo": dict(files={}, normalize=hide_all, commands=demo),
        "demo elsewhere": dict(files={"full/x": ""}, normalize=hide_all, commands=[["demo", "--dir", "a/b"], ["demo", "--dir", "full"], ["assess", "--workspace", "a/b/secureflow.json", "--profile", "agents"],
                               ["compare", "--workspace", "a/b/secureflow.json", "--base", "{id0}"]]),
        "missing": dict(files={}, commands=[["assess"], ["history"], ["verify"], ["serve", "--port", "0"], ["audit-agent", "--path", "none"], ["audit-wazuh", "--config", "none"],
                        ["audit-trace", "--trace", "a", "--policy", "b"], ["audit-probes", "--manifest", "a", "--trace", "b"]], normalize=hide_ids),
    }
