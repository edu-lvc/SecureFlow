"""Safe edits of a firewall configuration file.

An edit is a list of typed operations bound to the exact file that was reviewed.  It is
applied to a copy in memory, audited, and compared with the original.  A result is only
written when the caller confirms the hash of that same result, so what a person approved
is what ends up on disk.  Nothing here contacts a firewall.
"""

from __future__ import annotations

import datetime as _dt
import difflib
import hashlib
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .. import __version__
from ..model import Status
from .analyzer import analyze_firewall
from .edit_fortigate import FortigateEditor
from .edit_pf import PfEditor
from .edit_values import (
    ALIAS_TYPES,
    EditError,
    bool_value,
    known_fields,
    list_value,
    text_value,
)
from .fortios import redact_fortios
from .ir import ANY, PASS, Firewall, Forward, Interface, Rule
from .model import FirewallError, redact_config_snippet
from .registry import VENDORS, detect_vendor
from .sets import DYNAMIC, FuzzySet
from .simulate import Decision, evaluate, shadowing_rule

EDIT_SCHEMA = "secureflow.firewall.edit/v1"
RECORD_SCHEMA = "secureflow.firewall.edit-record/v1"
WAIVABLE = ("new-findings", "lockout", "no-effect")
_MAX_OPERATIONS = 200
_REQUEST = ("schema_version", "config_sha256", "reason", "vdom", "operations", "expect")
_EXPECT = ("from", "to", "protocol", "port", "interface", "expect")
_SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
Editor = Union[PfEditor, FortigateEditor]

SETTINGS = (
    "webgui.protocol", "webgui.port", "ssh.enabled", "ssh.port", "ntp.servers", "syslog.servers", "interface.management",
)
OPERATIONS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {  # name: (required, optional)
    "add_rule": (("rule",), ("position",)),
    "update_rule": (("id", "set"), ()),
    "enable_rule": (("id",), ()),
    "disable_rule": (("id",), ()),
    "delete_rule": (("id",), ()),
    "move_rule": (("id", "position"), ()),
    "add_alias": (("name", "type", "values"), ("description",)),
    "update_alias": (("name",), ("values", "description")),
    "delete_alias": (("name",), ()),
    "add_forward": (("forward",), ()),
    "update_forward": (("id", "set"), ()),
    "enable_forward": (("id",), ()),
    "disable_forward": (("id",), ()),
    "delete_forward": (("id",), ()),
    "set": (("setting", "value"), ("interface",)),
}


@dataclass
class EditResult:
    path: str
    vendor: str
    before: Firewall
    after: Firewall
    data: bytes
    text: str
    diff: str
    reason: str = ""
    operations: List[Dict[str, Any]] = field(default_factory=list)
    problems: List[Dict[str, str]] = field(default_factory=list)
    waived: List[Dict[str, str]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    new: List[Dict[str, Any]] = field(default_factory=list)
    resolved: List[Dict[str, Any]] = field(default_factory=list)
    impact: List[Dict[str, Any]] = field(default_factory=list)
    checks: List[Dict[str, Any]] = field(default_factory=list)
    commands: str = ""

    @property
    def ok(self) -> bool:
        return not self.problems

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def vdom(self) -> str:
        return getattr(self.after.config, "vdom", "")

    def to_dict(self, written: Optional[str] = None) -> Dict[str, Any]:
        """The change record: what was asked, what it does and who can verify it."""
        return {
            "schema_version": RECORD_SCHEMA,
            "tool": {"name": "secureflow-gate", "version": __version__},
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "vendor": self.vendor,
            **({"vdom": self.vdom} if self.vdom else {}),
            "config": Path(self.path).name,
            "config_sha256": self.before.config.sha256,
            "result_sha256": self.sha256,
            "accepted": self.ok,
            "written": written is not None,
            "output": Path(written).name if written else None,
            "reason": self.reason,
            "operations": self.operations,
            "problems": self.problems,
            "waived": self.waived,
            "warnings": self.warnings,
            "findings": {"new": self.new, "resolved": self.resolved},
            "impact": self.impact,
            "expectations": self.checks,
            "diff": self.diff,
            "commands": self.commands,
        }


# --- request -------------------------------------------------------------------------------


def _position(value: Any) -> Dict[str, str]:
    if value is None:
        return {"at": "last"}
    if value in ("first", "last"):
        return {"at": value}
    if isinstance(value, dict) and len(value) == 1:
        key, target = next(iter(value.items()))
        if key in ("before", "after") and isinstance(target, str) and target:
            return {key: target}
    raise EditError('position must be "first", "last", {"before": "<rule id>"} or {"after": "<rule id>"}.')


def _operation(entry: Any, index: int) -> Dict[str, Any]:
    where = "operations[%d]" % index
    if not isinstance(entry, dict):
        raise EditError("%s must be an object." % where)
    name = entry.get("op")
    if not isinstance(name, str) or name not in OPERATIONS:
        raise EditError("%s: unknown operation %r. Available: %s." % (where, name, ", ".join(OPERATIONS)))
    required, optional = OPERATIONS[name]
    data = known_fields(entry, ("op",) + required + optional, "%s (%s)" % (where, name))
    missing = [key for key in required if key not in data]
    if missing:
        raise EditError("%s (%s) is missing: %s." % (where, name, ", ".join(missing)))
    return data


def _expectation(entry: Any, index: int) -> Dict[str, Any]:
    where = "expect[%d]" % index
    data = known_fields(entry, _EXPECT, where)
    if data.get("expect") not in ("pass", "block"):
        raise EditError('%s: expect must be "pass" or "block".' % where)
    for key in ("from", "to", "protocol"):
        text_value(data.get(key), "%s.%s" % (where, key))
    port = data.get("port")
    if port is not None and (isinstance(port, bool) or not isinstance(port, int)):
        raise EditError("%s.port must be a number." % where)
    if "interface" in data:
        text_value(data["interface"], where + ".interface")
    return data


# --- applying ------------------------------------------------------------------------------


class _Session:
    """Runs the operations and follows identifiers that change with the content."""

    def __init__(self, editor: Editor) -> None:
        self.editor = editor
        # Id in the original file (or given to a new object) -> current id; None once deleted.
        # Kept per kind: a FortiGate policy and a VIP may have the same name.
        self.known: Dict[str, Dict[str, Optional[str]]] = {
            kind: {item: item for item in ids} for kind, ids in self._ids().items()
        }
        self.touched: List[str] = []  # current ids of rules that must take effect
        self.retired: List[Forward] = []  # port forwards as they were before a change

    def _current(self, value: Any, kind: str = "rule") -> str:
        identifier = text_value(value, "id")
        current = self.known[kind].get(identifier, identifier)
        if current is None:
            raise EditError('"%s" was deleted by an earlier operation.' % identifier)
        return current

    def _ids(self) -> Dict[str, List[str]]:
        model = self.editor.model
        return {"rule": [item.id for item in model.rules], "forward": [item.id for item in model.forwards]}

    def _placed(self, position: Dict[str, str]) -> Dict[str, str]:
        return {key: value if key == "at" else self._current(value) for key, value in position.items()}

    def run(self, op: Dict[str, Any]) -> Dict[str, Any]:
        """Run one operation and follow every object to its id afterwards.

        An id made from the content changes with it, and identical objects are numbered, so an
        edit can also change the id of its neighbours. All other objects keep their order, which
        identifies them.
        """
        before, name = self._ids(), op["op"]
        kind = name.split("_")[-1]
        old = self._current(op["id"], kind) if "id" in op else None
        gone: Dict[str, Set[str]] = {"rule": set(), "forward": set()}
        if old is not None and name.startswith("delete_"):
            gone[kind].add(old)
        if name == "delete_forward":
            links = {item.link for item in self.editor.model.forwards if item.id == old and item.link}
            gone["rule"] |= {item.id for item in self.editor.model.rules if item.link in links}
        touched, self.touched = self.touched, []
        done = self._apply(op)
        for group, now in self._ids().items():
            ids = before[group]
            moved: Dict[str, Optional[str]] = {item: None for item in gone[group]}
            if group == kind and old is not None and old not in gone[group]:
                moved[old] = done["id"]
            added: Set[str] = set()
            if len(now) > len(ids):
                added = {done["id"]} if group == kind else set(now) - set(ids)
            settled = {item for item in moved.values() if item} | added
            rest = [item for item in ids if item not in moved]
            others = [item for item in now if item not in settled]
            if len(rest) != len(others):
                raise EditError("The edited objects cannot be told apart. Split the request.")
            moved.update(zip(rest, others))
            known = self.known[group]
            for item, current in known.items():
                known[item] = moved.get(current, current) if current else None
            for item in added:
                known.setdefault(item, item)
            if group == "rule":
                self.touched = [item for item in (moved.get(item, item) for item in touched) if item] + self.touched
        return done

    def _apply(self, op: Dict[str, Any]) -> Dict[str, Any]:
        name, editor, values = op["op"], self.editor, self.editor.values
        done: Dict[str, Any] = {"op": name}
        if name == "add_rule":
            spec = values.rule(op["rule"])
            new = editor.add_rule(spec, self._placed(_position(op.get("position"))))
            self.touched.append(new)
            return {**done, "id": new, "summary": _describe(editor.rule(new))}
        if name in ("update_rule", "enable_rule", "disable_rule"):
            old = self._current(op["id"])
            rule = editor.rule(old)
            changes = (
                values.rule(op["set"], _spec_of(rule)) if name == "update_rule" else {"enabled": name == "enable_rule"}
            )
            new = editor.update_rule(old, changes)
            if editor.rule(new).enabled and name != "disable_rule":
                self.touched.append(new)
            return {**done, "id": new, "summary": _describe(editor.rule(new))}
        if name == "delete_rule":
            old = self._current(op["id"])
            summary = _describe(editor.rule(old))
            editor.delete_rule(old)
            return {**done, "id": old, "summary": summary}
        if name == "move_rule":
            old = self._current(op["id"])
            new = editor.move_rule(old, self._placed(_position(op["position"])))
            self.touched.append(new)
            return {**done, "id": new, "summary": _describe(editor.rule(new))}
        if name == "set":
            return {**done, **self._set(op)}
        return {**done, **(self._alias(op) if name.endswith("_alias") else self._forward(op))}

    def _alias(self, op: Dict[str, Any]) -> Dict[str, Any]:
        editor, values, name = self.editor, self.editor.values, op["op"]
        description = text_value(op["description"], "description") if "description" in op else None
        if name == "add_alias":
            label = values.object_name(op["name"])
            kind = values.choice(op["type"], "type", ALIAS_TYPES)
            fresh = values.alias_values(op["values"], kind, label)
            editor.add_alias(label, kind, fresh, description or "")
            return {"id": label, "summary": "%s alias with %d value(s)" % (kind, len(fresh))}
        label = text_value(op["name"], "name")
        alias = editor.model.aliases.get(label)
        if alias is None:
            raise EditError('No alias named "%s".' % label)
        if name == "delete_alias":
            used = editor.model.alias_references(label)
            if used:
                raise EditError('Alias "%s" is used by %s.' % (label, ", ".join(used[:10])))
            editor.delete_alias(label)
            return {"id": label, "summary": "deleted"}
        if "values" not in op and description is None:
            raise EditError("update_alias needs values or description.")
        entries: Optional[List[str]] = None
        if "values" in op:
            kind = {"service": "port", "ipmask": "network", "group": "network", "iprange": "network"}.get(alias.type, alias.type)
            if kind not in ALIAS_TYPES:
                raise EditError('Alias "%s" has type %s, whose content is not edited here.' % (label, alias.type))
            entries = values.alias_values(op["values"], kind, label)
        editor.update_alias(label, entries, description)
        return {"id": label, "summary": "updated"}

    def _forward(self, op: Dict[str, Any]) -> Dict[str, Any]:
        editor, values, name = self.editor, self.editor.values, op["op"]
        if name == "add_forward":
            before = {rule.id for rule in editor.model.rules}
            new = editor.add_forward(values.forward(op["forward"]))
            self.touched += [rule.id for rule in editor.model.rules if rule.id not in before and rule.enabled]
        else:
            old = self._current(op["id"], "forward")
            self.retired.append(editor.forward(old))
            if name == "delete_forward":
                editor.delete_forward(old)
                return {"id": old, "summary": "deleted"}
            changes = (
                values.forward(op["set"], {}) if name == "update_forward" else {"enabled": name == "enable_forward"}
            )
            new = editor.update_forward(old, changes)
        item = editor.forward(new)
        return {
            "id": new,
            "summary": "%s%s:%s -> %s:%s" % (
                "" if item.enabled else "[disabled] ", item.interface, item.external_port or ANY, item.target,
                item.local_port or item.external_port or ANY,
            ),
        }

    def _set(self, op: Dict[str, Any]) -> Dict[str, Any]:
        editor, values, setting, value = self.editor, self.editor.values, op["setting"], op["value"]
        if setting not in SETTINGS:
            raise EditError("Unknown setting %r. Available: %s." % (setting, ", ".join(SETTINGS)))
        if ("interface" in op) != (setting == "interface.management"):
            raise EditError("interface is needed for interface.management and for no other setting.")
        if setting == "webgui.protocol":
            editor.set_webgui("protocol", values.choice(value, setting, ("https", "http")))
        elif setting in ("webgui.port", "ssh.port"):
            port = values.port(value, setting)
            if not port.isdigit():
                raise EditError("%s must be one port number." % setting)
            if setting == "ssh.port":
                editor.set_ssh_port(port)
            else:
                editor.set_webgui("port", port)
        elif setting == "ssh.enabled":
            editor.set_ssh_enabled(bool_value(value, setting))
        elif setting == "interface.management":
            services = [] if value == [] else list_value(value, "value")
            editor.set_management(values.interface(op["interface"], "interface", several=False), services)
        else:
            servers = list_value(value, "value")
            for server in servers:
                if not re.match(r"^[A-Za-z0-9.:-]{1,253}$", server):
                    raise EditError('%s: "%s" is not a host name or address.' % (setting, server))
            if setting == "ntp.servers":
                editor.set_ntp(servers)
            else:
                editor.set_syslog(servers)
        return {"id": setting + (":" + op["interface"] if "interface" in op else ""), "summary": "set to %s" % (value,)}


def _spec_of(rule: Rule) -> Dict[str, Any]:
    spec = {key: value for key, value in rule.to_dict().items() if key in (
        "action", "interface", "direction", "ip_version", "protocol", "source", "destination", "port", "log", "enabled", "description")}
    spec["port"] = rule.port
    return spec


def _describe(rule: Rule) -> str:
    return "%s%s %s on %s from %s to %s%s" % (
        "" if rule.enabled else "[disabled] ", rule.action, rule.protocol, rule.interface or ANY, rule.source or ANY,
        rule.destination or ANY, " port " + rule.port if rule.port and rule.port != ANY else "",
    )


# --- guardrails ----------------------------------------------------------------------------


def _findings(model: Firewall, known: Dict[str, Optional[str]]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Findings keyed by check and object, so that a moved line is not a new finding."""
    items: List[Union[Rule, Forward]] = [*model.rules, *model.forwards]
    names = {model.config.locator(item.node): item.id for item in items}
    result: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for _, outcome in analyze_firewall(model):
        for finding in outcome.findings:
            subjects = []
            for locator in finding.locators:
                name = names.get(locator, locator)
                subjects.append(known.get(name) or name)
            key = (finding.rule_id, ",".join(sorted(subjects)))
            entry: Dict[str, Any] = {
                "rule_id": finding.rule_id, "title": finding.title, "severity": finding.severity,
                "result": finding.result.value, "message": finding.message, "objects": subjects,
            }
            if key not in result or _SEVERITY[entry["severity"]] > _SEVERITY[result[key]["severity"]]:
                result[key] = entry
    return result


def _ask(model: Firewall, source: str, target: str, protocol: str, port: Optional[int], interface: Optional[str] = None) -> Optional[Decision]:
    try:
        return evaluate(model, source, target, protocol, port, interface)
    except FirewallError:
        return None  # the question makes no sense for this configuration


def _ports_of(sets: Iterable[FuzzySet]) -> List[int]:
    return [low for item in sets for _, low, high in item.certain[:3] if 0 < low and not (low <= 1 and high >= 65535)]


def _reachable_admin(model: Firewall) -> Dict[str, bool]:
    """Internal networks from which the administrator can reach the WebGUI or SSH."""
    services = [s.port for s in (model.webgui, model.ssh) if s.enabled and s.port.isdigit()]
    result = {}
    for item in model.internals:
        if item.enabled and item.network.certain and item.network.certain[0][0] != DYNAMIC:
            decisions = [_ask(model, item.name, "firewall", "tcp", int(port)) for port in services]
            result[item.name] = any(d is not None and d.action == PASS and d.forward is None for d in decisions)
    return result


def _questions(before: Firewall, after: Firewall) -> List[Tuple[str, str, str, Optional[int], Optional[str]]]:
    """Flows worth comparing: between networks, to the firewall and those of changed rules."""

    def active(items: Sequence[Interface]) -> List[str]:
        return [i.name for i in items if i.enabled and i.network.certain][:12]

    inside = active(after.internals)
    old = {rule.id: rule for rule in before.rules}
    new = {rule.id: rule for rule in after.rules}
    changed = [r for r in after.rules if r.id not in old or old[r.id].to_dict() != r.to_dict()]
    changed += [r for r in before.rules if r.id not in new]
    ports = set(_ports_of(s.ports for rule in changed[:20] for s in rule.services))
    ports |= {22, 443, 445, 3389}
    admin = {int(s.port) for m in (before, after) for s in (m.webgui, m.ssh) if s.enabled and s.port.isdigit()}
    published = set(_ports_of(f.external_ports for m in (before, after) for f in m.forwards[:50]))
    questions: List[Tuple[str, str, str, Optional[int], Optional[str]]] = []
    for origin in inside:
        for target in inside + ["internet"]:
            if origin != target:
                questions += [(origin, target, "tcp", port, None) for port in sorted(ports)[:12]]
                questions.append((origin, target, "udp", 53, None))
        questions += [(origin, "firewall", "tcp", port, None) for port in sorted(admin)]
    for wan in [item.name for item in after.wans if item.enabled]:
        questions += [("internet", "firewall", "tcp", port, wan) for port in sorted(admin | published)[:60]]
    for rule in changed[:20]:
        named = rule.destination_set.certain
        # A specific destination deserves its own question; "any" is covered above.
        if len(named) == 1 and named[0][0] in (4, 6) and named[0][1] == named[0][2]:
            address = str(ipaddress.IPv4Address(named[0][1]) if named[0][0] == 4 else ipaddress.IPv6Address(named[0][1]))
            origins = [name for name in rule.interfaces if after.interface(name)] if ANY not in rule.interfaces else inside
            for origin in origins[:6]:
                item = after.interface(origin)
                for service in rule.services[:3]:
                    protocol = next((p for p in ("tcp", "udp") if service.any_protocol or p in service.protocols), None)
                    if protocol and item is not None:
                        for port in (_ports_of([service.ports]) or [443])[:3]:
                            questions.append(("internet" if item.wan else origin, address, protocol, port, origin))
    return list(dict.fromkeys(questions))


def _impact(before: Firewall, after: Firewall) -> List[Dict[str, Any]]:
    changes = []
    for source, target, protocol, port, interface in _questions(before, after):
        first, second = (_ask(model, source, target, protocol, port, interface) for model in (before, after))
        if first is None or second is None or first.verdict == second.verdict:
            continue
        changes.append({
            "from": source, "to": target, "protocol": protocol, "port": port, "interface": second.interface,
            "before": first.verdict, "after": second.verdict,
        })
    return changes


def _diff(before: Firewall, after_text: str, name: str) -> str:
    redact = redact_fortios if before.vendor == "fortigate" else redact_config_snippet
    # Redact the whole files first: a hunk could cut the tag that marks a value as secret.
    old, new = (redact(text).replace("\r\n", "\n").splitlines(keepends=True) for text in (before.config.text, after_text))
    lines = [line if line.endswith("\n") else line + "\n" for line in difflib.unified_diff(old, new, name, name + " (edited)")]
    return "".join(line if len(line) <= 2000 else line[:2000] + "...\n" for line in lines)


def _guard(result: EditResult, session: _Session, allow: Sequence[str], expect: List[Dict[str, Any]]) -> None:
    before, after = result.before, result.after

    def problem(code: str, message: str) -> None:
        (result.waived if code in allow else result.problems).append({"code": code, "message": message})

    old, new = _findings(before, {**session.known["forward"], **session.known["rule"]}), _findings(after, {})
    for key, item in new.items():
        known = old.get(key)
        failing = item["result"] == Status.FAIL.value
        worse = known is None or (failing and known["result"] != Status.FAIL.value) or (
            _SEVERITY[item["severity"]] > _SEVERITY[known["severity"]]
        )
        if not worse:
            continue
        result.new.append(item)
        # Losing isolation is reported as "needs review", but it is as serious as an exposure.
        if failing or _SEVERITY[item["severity"]] >= _SEVERITY["high"]:
            problem("new-findings", "The edit introduces %s (%s): %s" % (item["rule_id"], item["severity"], item["message"]))
        elif item["rule_id"] != "FW-RULE-004":
            result.warnings.append("%s needs review after this edit: %s" % (item["rule_id"], item["message"]))
    result.resolved = [item for key, item in old.items() if key not in new]

    reachable, remains = _reachable_admin(before), _reachable_admin(after)
    lost = sorted(name for name, open_ in reachable.items() if open_ and not remains.get(name, False))
    if lost and not any(remains.values()):
        problem("lockout", "After this edit no internal network can reach the administration of the firewall (before: %s)." % ", ".join(lost))
    elif lost:
        result.warnings.append("Administration is no longer reachable from: %s." % ", ".join(lost))

    for identifier in dict.fromkeys(session.touched):
        rule = next((item for item in after.rules if item.id == identifier), None)
        if rule is None or not rule.enabled:
            continue
        first = shadowing_rule(after, rule)
        if first is not None and (first.action == PASS) == (rule.action == PASS):
            result.warnings.append("Rule %s is redundant: rule %s already does the same for all of its traffic." % (rule.id, first.id))
        elif first is not None:
            problem(
                "no-effect",
                "Rule %s never applies because rule %s (%s) already decides all of its traffic. Place it before that rule."
                % (rule.id, first.id, first.description or _describe(first)),
            )
        if not rule.log and rule.action == PASS and after.faces_wan(rule):
            result.warnings.append("Rule %s accepts traffic from the Internet without logging." % rule.id)
        if rule.nat is False and rule.action == PASS and not after.central_nat and 4 in rule.versions and any(
            item.name in rule.out_interfaces for item in after.wans
        ) and not after.faces_wan(rule):
            result.warnings.append("Rule %s lets traffic out to the Internet without NAT; private addresses get no answer." % rule.id)
    active = {(item.interface, item.target, item.local_port) for item in after.forwards if item.enabled}
    # Not every product links a port forward to its rule, so a rule can be left behind.
    left = {(item.interface, item.target, item.local_port) for item in session.retired} - active
    for rule in after.rules:
        if rule.enabled and rule.action == "pass" and (rule.interface, rule.destination, rule.port) in left:
            result.warnings.append(
                "Rule %s still accepts the traffic of a port forward that was changed or removed. "
                "Disable it if nothing else needs it." % rule.id
            )

    for item in expect:
        decision = evaluate(after, item["from"], item["to"], item["protocol"], item.get("port"), item.get("interface"))
        met = decision.verdict == item["expect"]
        result.checks.append({**item, "result": decision.verdict, "met": met})
        if not met:
            problem("expectation", "Expected %s from %s to %s (%s%s), but the edited configuration gives %s. %s" % (
                item["expect"], item["from"], item["to"], item["protocol"],
                "/%d" % item["port"] if item.get("port") else "", decision.verdict, " ".join(decision.reasons)))


# --- entry points --------------------------------------------------------------------------


def prepare_edit(path: str, request: Any, vendor: str = "auto", allow: Sequence[str] = ()) -> EditResult:
    """Apply a request in memory and check the result. Never writes anything."""
    for code in allow:
        if code not in WAIVABLE:
            raise EditError("%s cannot be waived. Options: %s." % (code, ", ".join(WAIVABLE)))
    data = known_fields(request, _REQUEST, "The edit request")
    if data.get("schema_version") != EDIT_SCHEMA:
        raise EditError("schema_version must be %s." % EDIT_SCHEMA)
    operations = data.get("operations")
    if not isinstance(operations, list) or not 1 <= len(operations) <= _MAX_OPERATIONS:
        raise EditError("operations must be a list with 1 to %d entries." % _MAX_OPERATIONS)
    expect = data.get("expect", [])
    if not isinstance(expect, list) or len(expect) > 500:
        raise EditError("expect must be a list.")
    parsed = [_operation(entry, index) for index, entry in enumerate(operations)]
    expected = [_expectation(entry, index) for index, entry in enumerate(expect)]
    reason = text_value(data.get("reason", ""), "reason", 1000)
    vdom = text_value(data.get("vdom", ""), "vdom")

    if not Path(path).is_file():
        raise FirewallError("Configuration file not found: %s" % path)
    raw = Path(path).read_bytes()
    if data.get("config_sha256") != hashlib.sha256(raw).hexdigest():
        raise EditError(
            "The request was made for a different configuration (config_sha256 does not match). Run show-firewall again."
        )
    vendor = detect_vendor(raw) if vendor == "auto" else vendor
    if vendor not in VENDORS:
        raise EditError("Could not recognize the firewall configuration in %s." % path)
    editor: Editor = FortigateEditor(path, raw, vdom) if vendor == "fortigate" else PfEditor(path, raw, vendor)
    if vdom and vendor != "fortigate":
        raise EditError("vdom only exists on FortiGate.")
    before = editor.model
    session = _Session(editor)
    done = []
    for index, op in enumerate(parsed):
        try:
            done.append(session.run(op))
        except EditError as exc:
            raise EditError("operations[%d] (%s): %s" % (index, op["op"], exc)) from exc
    result = EditResult(
        path=path, vendor=vendor, before=before, after=editor.model, data=editor.data, text=editor.text,
        diff=_diff(before, editor.text, Path(path).name), reason=reason, operations=done,
        commands="\n".join(editor.commands) + "\n" if editor.commands else "",
    )
    if editor.data == raw:
        raise EditError("The operations do not change the configuration.")
    _guard(result, session, allow, expected)
    result.impact = _impact(before, result.after)
    return result


def write_edit(result: EditResult, output: str, confirm: str) -> str:
    """Write a reviewed result to a new file. ``confirm`` is the hash shown in the preview."""
    if not result.ok:
        raise EditError("The edit was refused; nothing can be written.")
    if confirm.lower() != result.sha256:
        raise EditError("--confirm must be the result hash shown in the preview (%s)." % result.sha256)
    target = Path(output)
    if target.resolve() == Path(result.path).resolve():
        raise EditError("Refusing to overwrite the input configuration.")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        # "x" fails if the file exists, also when it appears between the check and the write.
        with open(str(target), "xb") as handle:
            handle.write(result.data)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError as exc:
        raise EditError("The output file already exists: %s" % output) from exc
    if hashlib.sha256(target.read_bytes()).hexdigest() != result.sha256:
        raise EditError("The written file does not match the reviewed result: %s" % output)
    return str(target.resolve())


__all__ = ["EDIT_SCHEMA", "EditError", "EditResult", "prepare_edit", "write_edit"]
