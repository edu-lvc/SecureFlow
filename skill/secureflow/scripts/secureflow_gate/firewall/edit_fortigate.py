"""Writes FortiOS configuration text and the equivalent CLI commands."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .edit_values import EditError, Values, short_hash
from .fortios import Block
from .ir import ANY, PASS, Alias, Firewall, Forward, Rule
from .registry import build_firewall
from .sets import FuzzySet, parse_address, parse_ports

_IP_NUMBERS = {"esp": "50", "ah": "51", "gre": "47", "igmp": "2"}
MANAGEMENT = (
    "ping", "https", "ssh", "http", "telnet", "snmp", "fgfm", "radius-acct", "probe-response", "fabric", "ftm", "speed-test",
)
# FortiOS rejects these in names and comments.
_UNSAFE = re.compile(r"[<>()#\"']")
Position = Dict[str, str]
Lines = List[str]


def quote(value: str) -> str:
    return '"%s"' % value.replace("\\", "\\\\").replace('"', '\\"')


class FortigateEditor:
    def __init__(self, path: str, data: bytes, vdom: str = "") -> None:
        self.path, self.vdom = path, vdom
        self.bom = data.startswith(b"\xef\xbb\xbf")
        self.seed = short_hash(data)
        self.commands: List[str] = []
        try:
            self._load(data.decode("utf-8-sig"))
        except UnicodeDecodeError as exc:
            raise EditError("The configuration is not valid UTF-8, so it cannot be edited without losing data.") from exc

    # --- plumbing --------------------------------------------------------------------

    @property
    def data(self) -> bytes:
        return (b"\xef\xbb\xbf" if self.bom else b"") + self.text.encode("utf-8")

    def _load(self, text: str) -> None:
        self.text = text
        self.newline = "\r\n" if "\r\n" in text else "\n"
        self.model: Firewall = build_firewall(self.path, self.data, "fortigate", self.vdom)
        self.config = self.model.config
        self.values = Values(self.model)

    def _splice(self, edits: Sequence[Tuple[int, int, str]]) -> None:
        text = self.text
        for start, end, replacement in sorted(edits, reverse=True):
            text = text[:start] + replacement + text[end:]
        self._load(text)

    def _text(self, lines: Lines, depth: int) -> str:
        return "".join("    " * depth + line + self.newline for line in lines)

    def _emit(self, section: str, lines: Lines, scope: Optional[Block] = None) -> None:
        """Record the CLI commands that make the same change on a running unit."""
        body = ["config " + section] + ["    " + line for line in lines] + ["end"]
        if scope is not None and scope.kind == "edit":
            body = ["config vdom", "edit " + quote(scope.name)] + body + ["end"]
        elif scope is not None and scope.name == "global":
            body = ["config global"] + body + ["end"]
        self.commands.append("\n".join(body))

    def _scope(self, shared: bool) -> Block:
        policy = next(iter(self.config.sections("firewall policy")), None)
        scopes = list(self.config.scopes())
        if shared:
            return next((scope for scope in scopes if scope.name == "global"), self.config.root)
        if policy is not None and policy.parent is not None:
            return policy.parent
        # A backup names every VDOM first and configures it later.
        return max(scopes, key=lambda scope: (scope.kind == "edit", scope.name != "global", len(scope.children)))

    def _section(self, name: str, shared: bool = False) -> Block:
        found = self.config.sections(name)
        if found:
            return max(found, key=lambda block: len(block.children))
        scope = self._scope(shared)
        lead = self.newline if self.text and not self.text.endswith("\n") and scope.kind == "root" else ""
        self._splice([(scope.close, scope.close, lead + self._text(["config " + name, "end"], 0))])
        return self.config.sections(name)[0]

    def _entry(self, section: str, name: str) -> Block:
        for block in self.config.entries(section):
            if block.name == name:
                return block
        raise EditError('No entry "%s" in %s.' % (name, section))

    def _add_entry(self, section: str, name: str, lines: Lines, before: Optional[Block] = None, after: Optional[Block] = None) -> None:
        block = self._section(section)
        label = name if name.isdigit() else quote(name)
        text = self._text(["edit " + label], 1) + self._text(lines, 2) + self._text(["next"], 1)
        place = before.start if before is not None else after.end if after is not None else block.close
        self._emit(section, ["edit " + label] + ["    " + line for line in lines] + ["next"], block.parent)
        self._splice([(place, place, text)])

    def _change(self, block: Block, settings: Dict[str, Optional[str]], section: str) -> None:
        """Set (or, with ``None``, unset) statements of one block."""
        edits: List[Tuple[int, int, str]] = []
        commands: Lines = []
        lead = re.match(r"[ \t]*", self.text[block.start :])
        indent = (lead.group(0) if lead else "") + "    "
        fresh: Lines = []
        for name, value in settings.items():
            present = block.settings.get(name)
            commands.append("set %s %s" % (name, value) if value is not None else "unset " + name)
            line = "" if value is None else "%sset %s %s%s" % (indent, name, value, self.newline)
            if present is None:
                fresh.append(line)
                continue
            for number, (start, end) in enumerate(present.spans):
                edits.append((start, end, line if number == 0 else ""))
        nested = next((child.start for child in block.children), block.close)
        if any(fresh):
            edits.append((nested, nested, "".join(fresh)))
        if block.kind == "edit":
            assert block.parent is not None
            label = block.name if block.name.isdigit() else quote(block.name)
            self._emit(section, ["edit " + label] + ["    " + line for line in commands] + ["next"], block.parent.parent)
        else:
            self._emit(section, commands, block.parent)
        self._splice(edits)

    def _remove(self, section: str, block: Block) -> None:
        assert block.parent is not None
        self._emit(section, ["delete " + (block.name if block.name.isdigit() else quote(block.name))], block.parent.parent)
        self._splice([(block.start, block.end, "")])

    # --- lookups ---------------------------------------------------------------------

    def rule(self, rule_id: str) -> Rule:
        for rule in self.model.rules:
            if rule.id == rule_id:
                if rule.node.parent.name == "firewall policy6":
                    raise EditError("Policies in the old policy6 section cannot be edited. Upgrade FortiOS or change them on the unit.")
                return rule
        raise EditError('No rule with id "%s". List them with show-firewall.' % rule_id)

    def forward(self, forward_id: str) -> Forward:
        for forward in self.model.forwards:
            if forward.id == forward_id:
                return forward
        raise EditError('No port forward with id "%s". List them with show-firewall.' % forward_id)

    def _free_name(self, name: str) -> str:
        used = {alias.name.lower() for alias in self.model.aliases.values()} | {forward.id.lower() for forward in self.model.forwards}
        candidate, number = name[:79], 2
        while candidate.lower() in used:
            candidate, number = "%s-%d" % (name[:75], number), number + 1
        return candidate

    # --- objects ---------------------------------------------------------------------

    def _address_lines(self, parsed: FuzzySet) -> Lines:
        space, low, high = parsed.certain[0]
        lines = ["set type iprange"]
        if space == 6:
            first6, last6 = ipaddress.IPv6Address(low), ipaddress.IPv6Address(high)
            networks6 = list(ipaddress.summarize_address_range(first6, last6))
            return ["set ip6 %s" % networks6[0]] if len(networks6) == 1 else lines + ["set start-ip %s" % first6, "set end-ip %s" % last6]
        first, last = ipaddress.IPv4Address(low), ipaddress.IPv4Address(high)
        networks = list(ipaddress.summarize_address_range(first, last))
        if len(networks) == 1:
            return ["set subnet %s %s" % (networks[0].network_address, networks[0].netmask)]
        return lines + ["set start-ip %s" % first, "set end-ip %s" % last]

    def _address_object(self, text: str, version: int = 4) -> str:
        """Name of an address object equal to a literal or an interface network, created if missing."""
        item = self.model.interface(text)
        wanted = (item.network6 if version == 6 else item.network) if item is not None else parse_address(text)
        if wanted is None or not wanted.certain or wanted.unknown:
            raise EditError('The IPv%d network of "%s" is not in the export; use an address object.' % (version, text))
        store, suffix = ("firewall address6", "6") if version == 6 else ("firewall address", "")
        for alias in self.model.aliases.values():
            name = alias.name
            if alias.store == store and alias.type in ("ipmask", "ipprefix", "iprange", "interface-subnet") and name.lower() != "all":
                probe = parse_address(alias.values[0]) if alias.values else None
                if probe is not None and probe.certain == wanted.certain:
                    return name
        if item is not None:
            name = "net%s-%s" % (suffix, item.name)
        else:
            name = ("host-" if wanted.certain[0][1] == wanted.certain[0][2] else "net%s-" % suffix) + re.sub(r"[/:]", "_", text)
        name = self._free_name(name)
        self._add_entry(store, name, self._address_lines(wanted))
        return name

    def _address_settings(self, side: str, spec: str, versions: Sequence[int]) -> Dict[str, Optional[str]]:
        result: Dict[str, Optional[str]] = {}
        for version in versions:
            result.update(self._address_setting(side, spec, version))
        return result

    def _address_setting(self, side: str, spec: str, version: int) -> Dict[str, Optional[str]]:
        negated, body = spec.startswith("!"), spec.lstrip("!")
        if negated and version == 6:
            raise EditError("Negated addresses are not supported in IPv6 policies. Add a separate policy for the exception.")
        if body == ANY:
            name = "all"
        elif body in self.model.aliases or any(forward.id == body for forward in self.model.forwards):
            name = self._of_version(body, version)
        else:
            name = self._address_object(body, version)
        result: Dict[str, Optional[str]] = {side + ("6" if version == 6 else ""): quote(name)}
        if negated:
            result[side + "-negate"] = "enable"
        return result

    def _of_version(self, name: str, version: int) -> str:
        """The FortiOS name of an object, checked against the IP version of the policy."""
        found = [alias for key in (name, "ipv6:" + name) for alias in [self.model.aliases.get(key)] if alias is not None]
        if found and not any(alias.store.endswith("6") == (version == 6) for alias in found):
            raise EditError('"%s" is an IPv%d object, but the policy is for IPv%d.' % (name, 10 - version, version))
        if not found and version == 6:
            raise EditError('"%s" is a published IPv4 address and cannot be used in an IPv6 policy.' % name)
        return found[0].name if found else name

    def _service_object(self, protocol: str, port: str, versions: Sequence[int] = (4,)) -> str:
        if protocol == ANY:
            return "ALL"
        if port and port in self.model.aliases:
            return port
        wanted: Dict[str, str] = {}
        if port:
            wanted = {name: port for name in protocol.split("/")}
        elif protocol in ("tcp", "udp", "tcp/udp", "sctp"):
            wanted = {name: "1-65535" for name in protocol.split("/")}
        ping = "ICMP6" if tuple(versions) == (6,) else "ICMP"
        if protocol == "icmp" and len(versions) > 1:
            raise EditError("ICMP differs between IPv4 and IPv6. Add one policy for each version.")
        for block in self.config.entries("firewall service custom"):
            kind = block.get("protocol", "TCP/UDP/SCTP").upper()
            if wanted and kind == "TCP/UDP/SCTP" and not block.get("fqdn") and block.get("iprange") in ("", "0.0.0.0"):
                if {n: block.get(n + "-portrange") for n in ("tcp", "udp", "sctp") if block.get(n + "-portrange")} == wanted:
                    return block.name
            if protocol == "icmp" and kind == ping and "icmptype" not in block.settings:
                return block.name
            if protocol in _IP_NUMBERS and kind == "IP" and block.get("protocol-number") == _IP_NUMBERS[protocol]:
                return block.name
        name = self._free_name("svc-%s%s" % (ping.lower() if protocol == "icmp" else protocol.replace("/", "-"), "-" + port if port else ""))
        if wanted:
            lines = ["set %s-portrange %s" % item for item in wanted.items()]
        elif protocol == "icmp":
            lines = ["set protocol " + ping]
        else:
            lines = ["set protocol IP", "set protocol-number %s" % _IP_NUMBERS[protocol]]
        self._add_entry("firewall service custom", name, lines)
        return name

    def _check_service(self, protocol: str, port: str) -> None:
        alias = self.model.aliases.get(port)
        if alias is None:
            return
        allowed = {protocol} if protocol != "tcp/udp" else {"tcp", "udp"}
        used = {value.partition("/")[0] for value in alias.values if "/" in value}
        if alias.type == "service" and used and not used <= allowed:
            raise EditError('Service "%s" uses %s, not %s.' % (port, "/".join(sorted(used)), protocol))

    def _labels(self, text: str, own: str = "") -> Dict[str, Optional[str]]:
        if _UNSAFE.search(text):
            raise EditError("description: FortiOS does not accept the characters < > ( ) # \" ' here.")
        names = {rule.node.get("name") for rule in self.model.rules if rule.id != own}
        name = text[:35].rstrip()
        result: Dict[str, Optional[str]] = {}
        if name and name not in names:
            result["name"] = quote(name)
        if name != text or name in names:
            result["comments"] = quote(text)
        return result

    # --- policies --------------------------------------------------------------------

    def _anchor(self, position: Position) -> Tuple[Optional[Rule], bool]:
        for key in ("before", "after"):
            if key in position:
                return self.rule(position[key]), key == "before"
        rules = self._policies()
        if not rules:
            return None, False
        return (rules[0], True) if position["at"] == "first" else (rules[-1], False)

    def _ordered(self) -> None:
        if any(block.moves for block in self.config.sections("firewall policy")):
            raise EditError("This file contains move statements. Export the current configuration and edit that instead.")

    @staticmethod
    def _options(fields: Dict[str, Any]) -> Dict[str, Optional[str]]:
        result: Dict[str, Optional[str]] = {}
        if "nat" in fields:
            result["nat"] = "enable" if fields["nat"] else None
        if fields.get("ips_sensor"):
            result.update({"utm-status": "enable", "ips-sensor": quote(fields["ips_sensor"])})
        elif "ips_sensor" in fields:
            result["ips-sensor"] = None
        return result

    def _policies(self) -> List[Rule]:
        return [rule for rule in self.model.rules if rule.node.parent.name == "firewall policy"]

    def add_rule(self, spec: Dict[str, Any], position: Position) -> str:
        self._ordered()
        if spec["direction"] != "in":
            raise EditError("FortiGate policies have no direction; use interface and to_interface.")
        self._check_service(spec["protocol"], spec["port"])
        versions = {"ipv4": (4,), "ipv6": (6,)}.get(spec["ip_version"], (4, 6))
        source = self._address_settings("srcaddr", spec["source"], versions)
        destination = self._address_settings("dstaddr", spec["destination"], versions)
        service = self._service_object(spec["protocol"], spec["port"], versions)
        settings: Dict[str, Optional[str]] = {
            **({key: value for key, value in self._labels(spec["description"]).items() if key == "name"} if spec["description"] else {}),
            "srcintf": " ".join(quote(name) for name in spec["interface"].split(",")),
            "dstintf": " ".join(quote(name) for name in spec["to_interface"].split(",")),
            "action": "accept" if spec["action"] == PASS else "deny",
            **source, **destination, "schedule": quote("always"), "service": quote(service),
            "logtraffic": "all" if spec["log"] else "utm" if spec["action"] == PASS else "disable",
        }
        settings.update({name: value for name, value in self._options(spec).items() if value is not None})
        if spec["description"]:
            settings.update({k: v for k, v in self._labels(spec["description"]).items() if k == "comments"})
        if not spec["enabled"]:
            settings["status"] = "disable"
        numbers = [int(rule.id) for rule in self._policies() if rule.id.isdigit()]
        name = str(max(numbers + [0]) + 1)
        neighbour, before = self._anchor(position)
        last = neighbour is None or (not before and neighbour is self._policies()[-1])
        node = neighbour.node if neighbour is not None else None
        self._add_entry(
            "firewall policy", name, ["set %s %s" % item for item in settings.items()],
            before=node if before else None, after=None if before else node,
        )
        if not last and neighbour is not None:
            self._move_command(name, neighbour.id, before)
        return name

    def _move_command(self, rule_id: str, other: str, before: bool) -> None:
        self._emit("firewall policy", ["move %s %s %s" % (rule_id, "before" if before else "after", other)], self._scope(False))

    def update_rule(self, rule_id: str, changes: Dict[str, Any]) -> str:
        rule = self.rule(rule_id)
        versions = tuple(sorted(rule.versions))
        settings: Dict[str, Optional[str]] = {}
        for key, tag in (("interface", "srcintf"), ("to_interface", "dstintf")):
            if key in changes:
                settings[tag] = " ".join(quote(name) for name in changes[key].split(","))
        for key, tag in (("source", "srcaddr"), ("destination", "dstaddr")):
            if key in changes:
                if self.rule(rule_id).node.get(tag + "-negate") == "enable":
                    settings[tag + "-negate"] = None
                settings.update(self._address_settings(tag, changes[key], versions))
        if "protocol" in changes or "port" in changes:
            protocol = changes.get("protocol", rule.protocol)
            port = changes.get("port", rule.port if "protocol" not in changes or rule.port in self.model.aliases else "")
            if protocol not in ("tcp", "udp", "tcp/udp", "sctp") and "port" in changes and port:
                raise EditError("Give protocol and port together to change the service of this policy.")
            self._check_service(protocol, port)
            settings["service"] = quote(self._service_object(protocol, port, versions))
        settings.update(self._options(changes))
        if "action" in changes:
            settings["action"] = "accept" if changes["action"] == PASS else "deny"
        if "log" in changes:
            settings["logtraffic"] = "all" if changes["log"] else "disable"
        if "enabled" in changes:
            settings["status"] = "disable" if not changes["enabled"] else None
        if "description" in changes:
            settings.update(self._labels(changes["description"], rule_id))
        self._change(self.rule(rule_id).node, settings, "firewall policy")
        return rule_id

    def delete_rule(self, rule_id: str) -> None:
        self._remove("firewall policy", self.rule(rule_id).node)

    def move_rule(self, rule_id: str, position: Position) -> str:
        self._ordered()
        rule = self.rule(rule_id)
        neighbour, before = self._anchor(position)
        if neighbour is None or neighbour is rule:
            return rule_id
        raw = self.text[rule.node.start : rule.node.end]
        place = neighbour.node.start if before else neighbour.node.end
        self._move_command(rule_id, neighbour.id, before)
        self._splice([(rule.node.start, rule.node.end, ""), (place, place, raw)])
        return rule_id

    # --- aliases ---------------------------------------------------------------------

    def _alias(self, name: str) -> Alias:
        alias = self.model.aliases.get(name)
        if alias is None:
            raise EditError('No alias named "%s".' % name)
        return alias

    def _comment(self, text: str) -> Lines:
        if _UNSAFE.search(text):
            raise EditError("description: FortiOS does not accept the characters < > ( ) # \" ' here.")
        return ["set comment " + quote(text)] if text else []

    def _version(self, values: Sequence[str]) -> int:
        """IP version shared by all members of an address alias."""
        versions = set()
        for value in values:
            alias, parsed = self.model.aliases.get(value), parse_address(value)
            if alias is None and parsed is None:
                raise EditError('values: "%s" is not an IP address or network.' % value)
            versions.add((6 if alias.store.endswith("6") else 4) if alias is not None else parsed.certain[0][0] if parsed else 4)
        if len(versions) != 1:
            raise EditError("values: an address alias holds one IP version. Create one alias for each version.")
        return versions.pop()

    def _member(self, value: str, version: int) -> str:
        if value in self.model.aliases:
            return self._of_version(value, version)
        self.values.literal(value, "values", "ipv%d" % version)
        return self._address_object(value, version)

    def _port_lines(self, values: List[str]) -> Lines:
        if any(parse_ports(value) is None for value in values):
            raise EditError("A FortiGate port alias holds port numbers and ranges only.")
        ports = " ".join(values)
        return ["set tcp-portrange " + ports, "set udp-portrange " + ports]

    def add_alias(self, name: str, kind: str, values: List[str], description: str) -> None:
        comment = self._comment(description)
        version = 4 if kind == "port" else self._version(values)
        suffix = "6" if version == 6 else ""
        if kind == "port":
            self._add_entry("firewall service custom", name, self._port_lines(values) + comment)
        elif len(values) == 1 and values[0] not in self.model.aliases:
            self.values.literal(values[0], "values", "ipv%d" % version)
            parsed = parse_address(values[0])
            assert parsed is not None
            self._add_entry("firewall address" + suffix, name, self._address_lines(parsed) + comment)
        else:
            members = [self._member(value, version) for value in values]
            self._add_entry("firewall addrgrp" + suffix, name, ["set member " + " ".join(quote(m) for m in dict.fromkeys(members))] + comment)

    def update_alias(self, name: str, values: Optional[List[str]], description: Optional[str]) -> None:
        alias = self._alias(name)
        settings: Dict[str, Optional[str]] = {}
        if values is not None:
            version = 6 if alias.store.endswith("6") else 4
            if alias.type == "group":
                settings["member"] = " ".join(quote(m) for m in dict.fromkeys(self._member(value, version) for value in values))
            elif alias.type in ("ipmask", "ipprefix") and len(values) == 1:
                parsed = parse_address(self.values.literal(values[0], "values", "ipv%d" % version))
                assert parsed is not None
                _, tag, text = self._address_lines(parsed)[0].split(" ", 2)
                settings[tag] = text
            elif alias.type == "service":
                current = [n for n in ("tcp", "udp", "sctp") if alias.node.get(n + "-portrange")]
                self._port_lines(values)
                settings.update({n + "-portrange": " ".join(values) for n in current})
            else:
                raise EditError('"%s" is a single address object. Create an alias with several values instead.' % name)
        if description is not None:
            self._comment(description)
            settings["comment"] = quote(description)
        self._change(self._alias(name).node, settings, alias.store)

    def delete_alias(self, name: str) -> None:
        alias = self._alias(name)
        self._remove(alias.store, alias.node)

    # --- published services -------------------------------------------------------------

    def add_forward(self, spec: Dict[str, Any]) -> str:
        interface = spec["interface"]
        external = spec.get("external", "")
        if external in ("", interface, interface + "ip"):
            item = self.model.interface(interface)
            host = item.ip_set.certain[0] if item is not None and item.ip_set.certain else (0, 0, 0)
            external = str(ipaddress.IPv4Address(host[1])) if host[0] == 4 else "0.0.0.0"
        else:
            self.values.literal(external, "external", host=True)
        for key in ("external_port", "local_port"):
            if parse_ports(spec[key]) is None:
                raise EditError("%s must be a port number or range on FortiGate." % key)
        label = re.sub(r"[^A-Za-z0-9._-]+", "-", spec["description"]).strip("-").lower()
        name = spec.get("name") or self._free_name("vip-" + (label or "%s-%s" % (spec["protocol"], spec["external_port"])))
        lines = [
            "set extip " + external, "set mappedip " + quote(spec["target"]), "set extintf " + quote(interface),
            "set portforward enable", "set protocol " + spec["protocol"], "set extport " + spec["external_port"],
            "set mappedport " + spec["local_port"],
        ] + self._comment(spec["description"]) + ([] if spec["enabled"] else ["set status disable"])
        self._add_entry("firewall vip", name, lines)
        if spec["filter_rule"]:
            self.add_rule(
                {
                    "action": PASS, "ip_version": "ipv4", "interface": interface, "to_interface": spec["to_interface"], "direction": "in",
                    "protocol": spec["protocol"], "source": spec["source"], "destination": name, "port": spec["local_port"],
                    "log": True, "enabled": spec["enabled"], "description": spec["description"] or name,
                },
                {"at": "last"},
            )
        return name

    def update_forward(self, forward_id: str, changes: Dict[str, Any]) -> str:
        node = self.forward(forward_id).node
        if "source" in changes:
            raise EditError("On FortiGate the allowed source belongs to the policy that uses the VIP; update that rule.")
        settings: Dict[str, Optional[str]] = {}
        for key, tag in (("external_port", "extport"), ("local_port", "mappedport"), ("protocol", "protocol")):
            if key in changes:
                settings[tag] = changes[key]
        if "external" in changes:
            settings["extip"] = self.values.literal(changes["external"], "external", host=True)
        if "target" in changes:
            settings["mappedip"] = quote(changes["target"])
        if "interface" in changes:
            settings["extintf"] = quote(changes["interface"])
        if "description" in changes:
            self._comment(changes["description"])
            settings["comment"] = quote(changes["description"])
        if "enabled" in changes:
            settings["status"] = None if changes["enabled"] else "disable"
        self._change(node, settings, "firewall vip")
        return forward_id

    def delete_forward(self, forward_id: str) -> None:
        used = [rule.id for rule in self.model.rules if forward_id in rule.forwards]
        if used:
            raise EditError("The VIP is used by rule %s; delete or change that first." % ", rule ".join(used))
        self._remove("firewall vip", self.forward(forward_id).node)

    # --- settings --------------------------------------------------------------------

    def set_webgui(self, field: str, value: str) -> None:
        if field == "protocol":
            if value != "https":
                raise EditError("Cleartext administration is not offered for FortiGate.")
            self._change(self._section("system global", True), {"admin-https-redirect": "enable"}, "system global")
        else:
            self._change(self._section("system global", True), {"admin-sport": value}, "system global")

    def set_ssh_enabled(self, value: bool) -> None:
        raise EditError("On FortiGate SSH is enabled per interface; use interface.management.")

    def set_ssh_port(self, value: str) -> None:
        self._change(self._section("system global", True), {"admin-ssh-port": value}, "system global")

    def set_ntp(self, servers: List[str]) -> None:
        block = self._section("system ntp", True)
        nested = next((child for child in block.children if child.name == "ntpserver"), None)
        lines = ["config ntpserver"]
        for number, server in enumerate(servers, 1):
            lines += ["    edit %d" % number, "        set server " + quote(server), "    next"]
        lines.append("end")
        place = (nested.start, nested.end) if nested is not None else (block.close, block.close)
        self._emit("system ntp", lines, block.parent)
        self._splice([(place[0], place[1], self._text(lines, 1))])
        self._change(self._section("system ntp", True), {"ntpsync": "enable", "type": "custom"}, "system ntp")

    def set_syslog(self, servers: List[str]) -> None:
        if len(servers) > 4:
            raise EditError("FortiGate accepts four syslog servers at most.")
        for name, server in zip(("syslogd", "syslogd2", "syslogd3", "syslogd4"), servers):
            section = "log %s setting" % name
            self._change(self._section(section, True), {"status": "enable", "server": quote(server)}, section)

    def set_management(self, interface: str, services: List[str]) -> None:
        for service in services:
            if service not in MANAGEMENT:
                raise EditError('"%s" is not an administrative service. Use: %s.' % (service, ", ".join(MANAGEMENT)))
        item = self.model.interface(interface)
        node = item.node if item is not None else self._entry("system interface", interface)
        self._change(node, {"allowaccess": " ".join(services) if services else None}, "system interface")


