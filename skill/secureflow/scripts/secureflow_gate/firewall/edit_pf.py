"""Writes pfSense and OPNsense configuration: one method per typed operation."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .edit_values import EditError, Values, short_hash
from .ir import ANY, Alias, Firewall, Forward, Rule
from .opnsense import MVC_ALIASES, MVC_RULES
from .pf import text_of
from .registry import build_firewall
from .xmlsource import Item, XmlSource

_FAMILY = {"ipv4": "inet", "ipv6": "inet6", "both": "inet46"}
_MAX_SEQUENCE = 999999
Position = Dict[str, str]  # {"at": "first"|"last"} or {"before": id} or {"after": id}


class PfEditor:
    def __init__(self, path: str, data: bytes, vendor: str) -> None:
        self.path, self.vendor = path, vendor
        self.bom = data.startswith(b"\xef\xbb\xbf")
        self.seed = short_hash(data)
        self.commands: List[str] = []
        self.count = 0
        try:
            self._load(data.decode("utf-8-sig"))
        except UnicodeDecodeError as exc:
            raise EditError("The configuration is not valid UTF-8, so it cannot be edited without losing data.") from exc
        declared = re.match(r"\s*<\?xml[^>]*encoding=[\"']([\w-]+)", self.text)
        if declared and declared.group(1).lower() not in ("utf-8", "us-ascii"):
            raise EditError("The configuration declares encoding %s; only UTF-8 can be edited." % declared.group(1))

    # --- plumbing --------------------------------------------------------------------

    @property
    def data(self) -> bytes:
        return (b"\xef\xbb\xbf" if self.bom else b"") + self.text.encode("utf-8")

    def _load(self, text: str) -> None:
        self.text = text
        self.model: Firewall = build_firewall(self.path, self.data, self.vendor)
        self.source = XmlSource(text, self.model.config.root)
        self.values = Values(self.model)

    def _commit(self) -> None:
        self._load(self.source.result())

    def _unique(self, *parts: Any) -> str:
        self.count += 1
        return short_hash(self.seed, self.count, *parts)

    def _uuid(self, *parts: Any) -> str:
        """An identifier derived from the request, so that the reviewed result can be reproduced."""
        raw = self._unique(*parts)
        return "%s-%s-5%s-%s%s-%s" % (raw[:8], raw[8:12], raw[13:16], "89ab"[int(raw[16], 16) % 4], raw[17:20], raw[20:32])

    def _section(self, path: str) -> ET.Element:
        """Find a section, creating the missing levels.

        Creating one replaces ``self.source``: resolve the section first, then use the source.
        """
        root = self.model.config.root
        parent = root
        for name in path.split("/"):
            child = parent.find(name)
            if child is None:
                self.source.insert(parent, (name, None))
                self._commit()
                return self._section(path)
            parent = child
        return parent

    def rule(self, rule_id: str) -> Rule:
        for rule in self.model.rules:
            if rule.id == rule_id:
                return rule
        raise EditError('No rule with id "%s". List them with show-firewall.' % rule_id)

    def forward(self, forward_id: str) -> Forward:
        for forward in self.model.forwards:
            if forward.id == forward_id:
                return forward
        raise EditError('No port forward with id "%s". List them with show-firewall.' % forward_id)

    @staticmethod
    def _is_mvc(rule: Rule) -> bool:
        return rule.node.find("source_net") is not None or rule.node.find("sequence") is not None or (
            rule.node.find("source") is None and rule.node.find("type") is None
        )

    def _place(self, item: Any) -> Tuple[str, int]:
        """File position of a rule or forward: stable while its content changes."""
        for path in ("./filter/rule", MVC_RULES + "/rule", "./nat/rule"):
            nodes = self.model.config.findall(path)
            for index, node in enumerate(nodes):
                if node is item.node:
                    return path, index
        raise EditError("The object is not in an editable section.")

    def _at(self, place: Tuple[str, int]) -> str:
        node = self.model.config.findall(place[0])[place[1]]
        items: List[Union[Rule, Forward]] = [*self.model.rules, *self.model.forwards]
        return next(item.id for item in items if item.node is node)

    # --- rules -----------------------------------------------------------------------

    @staticmethod
    def _address_item(tag: str, spec: str, port: str, names: Sequence[str], negatable: str = "") -> Item:
        negated, body = spec.startswith("!"), spec.lstrip("!")
        if body == ANY:
            content: List[Item] = [("any", None)]
        elif body in names or body == "(self)" or (body.endswith("ip") and body[:-2] in names):
            content = [("network", body)]
        else:
            content = [("address", body)]
        if negated:
            content.append(("not", negatable or None))
        if port:
            content.append(("port", port))
        return tag, content

    def _names(self) -> List[str]:
        return [item.name for item in self.model.interfaces]

    def _legacy_item(self, spec: Dict[str, Any], link: str = "") -> Item:
        names = self._names()
        floating = "," in spec["interface"] or spec["direction"] != "in"
        tag = "rule"
        content: List[Item] = []
        if self.vendor == "opnsense":
            tag = 'rule uuid="%s"' % self._uuid("rule", sorted(spec.items()))
        else:
            trackers = [int(text_of(n)) for n in self.model.config.findall("./filter/rule/tracker") if text_of(n).isdigit()]
            content += [("id", None), ("tracker", str(max(trackers + [1700000000]) + 1))]
        content += [("type", spec["action"]), ("interface", spec["interface"]), ("ipprotocol", _FAMILY[spec["ip_version"]])]
        if floating:
            content += [("floating", "yes"), ("quick", "1" if self.vendor == "opnsense" else "yes"), ("direction", spec["direction"])]
        content.append(("statetype", "keep state"))
        if spec["protocol"] != ANY:
            content.append(("protocol", spec["protocol"]))
        content.append(self._address_item("source", spec["source"], "", names, "1" if self.vendor == "opnsense" else ""))
        content.append(self._address_item("destination", spec["destination"], spec["port"], names, "1" if self.vendor == "opnsense" else ""))
        if spec["log"]:
            content.append(("log", "1" if self.vendor == "opnsense" else None))
        if not spec["enabled"]:
            content.append(("disabled", "1" if self.vendor == "opnsense" else None))
        content.append(("descr", spec["description"]))
        if link:
            content.append(("associated-rule-id", link))
        return tag, content

    def _group_of(self, interface: str, direction: str = "in") -> int:
        """Evaluation class: floating rules, interface groups, single interfaces."""
        if "," in interface or direction != "in":
            return 0
        return 1 if interface in self.model.groups else 2

    def _order(self, rule: Rule) -> int:
        return 0 if rule.floating else 1 if rule.interface in self.model.groups else 2

    def _anchor(self, group: int, position: Position, interface: str) -> Tuple[Optional[Rule], bool]:
        """Resolve a position to ``(neighbour, place before it)`` inside one evaluation class."""
        for key in ("before", "after"):
            if key in position:
                neighbour = self.rule(position[key])
                if self._order(neighbour) != group:
                    raise EditError(
                        "Rule %s is evaluated in a different group (floating rules, then interface groups, then single "
                        "interfaces), so a position relative to it has no effect." % neighbour.id
                    )
                return neighbour, key == "before"
        same = [r for r in self.model.rules if self._order(r) == group and (group == 0 or r.interface == interface)]
        if not same:
            return None, False
        return (same[0], True) if position["at"] == "first" else (same[-1], False)

    def add_rule(self, spec: Dict[str, Any], position: Position, link: str = "") -> str:
        # On pf a rule that leaves by an interface is a floating rule.
        group = self._group_of(spec["interface"], "in" if self._prefers_mvc() else spec["direction"])
        neighbour, before = self._anchor(group, position, spec["interface"])
        before_ids = {rule.id for rule in self.model.rules}
        mvc = self._is_mvc(neighbour) if neighbour is not None else self._prefers_mvc()
        if self.vendor == "opnsense" and mvc and not link:
            self._add_mvc(spec, neighbour, before)
        else:
            parent = self._section("filter")
            nodes = parent.findall("rule")
            node = neighbour.node if neighbour is not None else None
            self.source.insert(
                parent, self._legacy_item(spec, link), before=node if before else None,
                after=None if before else node if node is not None else nodes[-1] if nodes else None,
            )
            self._commit()
        return next(rule.id for rule in self.model.rules if rule.id not in before_ids)

    def _has_mvc(self) -> bool:
        return self.model.config.find(MVC_RULES + "/rule") is not None

    def _prefers_mvc(self) -> bool:
        """New rules go where the existing rules are; an empty firewall uses the current model."""
        return self.vendor == "opnsense" and (self._has_mvc() or not self.model.config.findall("./filter/rule"))

    def _sequences(self, group: int) -> List[Rule]:
        return [r for r in self.model.rules if self._is_mvc(r) and self._order(r) == group]

    @staticmethod
    def _sequence(rule: Rule) -> int:
        text = text_of(rule.node.find("sequence"))
        return int(text) if text.isdigit() else 1

    def _make_room(self, order: List[Rule], index: int) -> int:
        """Return a sequence for position ``index`` and renumber only the rules that must move."""
        low = self._sequence(order[index - 1]) if index else 0
        if index == len(order):
            if low + 1 > _MAX_SEQUENCE:
                raise EditError("There is no free sequence number after the last rule.")
            return min(low + 10, _MAX_SEQUENCE)
        high = self._sequence(order[index])
        if high - low >= 2:
            return (low + high) // 2
        chosen = low + 1
        floor = chosen
        for rule in order[index:]:
            if self._sequence(rule) > floor:
                break
            floor += 1
            if floor > _MAX_SEQUENCE:
                raise EditError("There is no free sequence number.")
            self.source.set_child(rule.node, "sequence", str(floor))
        return chosen

    def _add_mvc(self, spec: Dict[str, Any], neighbour: Optional[Rule], before: bool) -> None:
        self._section(MVC_RULES[2:])
        order = self._sequences(self._group_of(spec["interface"]))
        index = len(order)
        if neighbour is not None:
            index = next(i for i, rule in enumerate(order) if rule.id == neighbour.id) + (0 if before else 1)
        sequence = self._make_room(order, index)
        source, destination = spec["source"], spec["destination"]
        protocol = spec["protocol"]
        content: List[Item] = [
            ("enabled", "1" if spec["enabled"] else "0"), ("statetype", "keep"), ("sequence", str(sequence)),
            ("action", spec["action"]), ("quick", "1"), ("interface", spec["interface"]), ("direction", spec["direction"]),
            ("ipprotocol", _FAMILY[spec["ip_version"]]), ("protocol", self._protocol(protocol, spec["ip_version"])),
            ("source_net", source.lstrip("!")), ("source_not", "1" if source.startswith("!") else "0"),
            ("destination_net", destination.lstrip("!")), ("destination_not", "1" if destination.startswith("!") else "0"),
            ("destination_port", spec["port"]), ("log", "1" if spec["log"] else "0"), ("description", spec["description"]),
        ]
        parent = self.model.config.find(MVC_RULES)
        assert parent is not None
        self.source.insert(parent, ('rule uuid="%s"' % self._uuid("rule", sorted(spec.items())), content))
        self._commit()

    @staticmethod
    def _protocol(name: str, version: str) -> str:
        """OPNsense lists protocols in capitals and has a separate ICMP for IPv6."""
        return name if name == ANY else "IPV6-ICMP" if (name, version) == ("icmp", "ipv6") else name.upper()

    def update_rule(self, rule_id: str, changes: Dict[str, Any]) -> str:
        rule = self.rule(rule_id)
        if rule.link and set(changes) - {"log", "description", "enabled"}:
            raise EditError("Rule %s belongs to a port forward; change the port forward instead." % rule_id)
        if "interface" in changes or "direction" in changes:
            new = self._group_of(changes.get("interface", rule.interface), "in" if self._is_mvc(rule) else changes.get("direction", rule.direction))
            if new != self._order(rule):
                raise EditError("This change moves the rule to another evaluation group; delete it and add a new one.")
        place = self._place(rule)
        fields = dict(changes)
        if self._is_mvc(rule):
            self._update_mvc(rule, fields)
        else:
            self._update_legacy(rule, fields)
        self._commit()
        return self._at(place)

    def _update_mvc(self, rule: Rule, fields: Dict[str, Any]) -> None:
        node, put = rule.node, self.source.set_child
        for key, value in fields.items():
            if key in ("source", "destination"):
                put(node, key + "_net", value.lstrip("!"))
                if value.startswith("!") or node.find(key + "_not") is not None:
                    put(node, key + "_not", "1" if value.startswith("!") else "0")
            elif key in ("enabled", "log"):
                put(node, key, "1" if value else "0")
            elif key == "ip_version":
                put(node, "ipprotocol", _FAMILY[value])
            elif key == "protocol":
                version = fields.get("ip_version", "ipv6" if rule.versions == {6} else "ipv4")
                put(node, "protocol", self._protocol(value, version))
            else:
                put(node, {"port": "destination_port"}.get(key, key), value)

    def _update_legacy(self, rule: Rule, fields: Dict[str, Any]) -> None:
        node, put = rule.node, self.source.set_child
        names = self._names()
        opnsense = self.vendor == "opnsense"
        for key, tag in (("action", "type"), ("interface", "interface"), ("direction", "direction"), ("description", "descr")):
            if key in fields:
                put(node, tag, fields[key])
        if "ip_version" in fields:
            put(node, "ipprotocol", _FAMILY[fields["ip_version"]])
        if "protocol" in fields:
            present = node.find("protocol")
            if fields["protocol"] != ANY:
                put(node, "protocol", fields["protocol"], after=("interface", "ipprotocol", "statetype"))
            elif present is not None:
                self.source.remove(present)
        if "source" in fields:
            port = text_of(node.find("./source/port"))
            self._put_item(node, self._address_item("source", fields["source"], port, names, "1" if opnsense else ""))
        if "destination" in fields or "port" in fields:
            spec, port = fields.get("destination", rule.destination or ANY), fields.get("port", rule.port)
            self._put_item(
                node, self._address_item("destination", spec, "" if port == ANY else port, names, "1" if opnsense else "")
            )
        for key, tag in (("log", "log"),):
            if key in fields:
                self._flag(node, tag, fields[key])
        if "enabled" in fields:
            self._flag(node, "disabled", not fields["enabled"])

    def _put_item(self, node: ET.Element, item: Item) -> None:
        present = node.find(item[0])
        if present is None:
            self.source.insert(node, item)
        else:
            self.source.replace(present, item)

    def _flag(self, node: ET.Element, tag: str, value: bool) -> None:
        present = node.find(tag)
        if value:
            self.source.set_child(node, tag, "1" if self.vendor == "opnsense" else "")
        elif present is not None:
            self.source.remove(present)

    def delete_rule(self, rule_id: str) -> None:
        rule = self.rule(rule_id)
        if rule.link and any(forward.link == rule.link for forward in self.model.forwards):
            raise EditError("Rule %s belongs to a port forward; delete the port forward instead." % rule_id)
        self.source.remove(rule.node)
        self._commit()

    def move_rule(self, rule_id: str, position: Position) -> str:
        rule = self.rule(rule_id)
        neighbour, before = self._anchor(self._order(rule), position, rule.interface)
        if neighbour is None or neighbour is rule:
            return rule_id
        if self._is_mvc(rule) != self._is_mvc(neighbour):
            raise EditError("Rules of the old and the new OPNsense rule lists cannot be reordered against each other.")
        if self._is_mvc(rule):
            order = [r for r in self._sequences(self._order(rule)) if r is not rule]
            index = next(i for i, r in enumerate(order) if r is neighbour) + (0 if before else 1)
            place = self._place(rule)
            self.source.set_child(rule.node, "sequence", str(self._make_room(order, index)))
            self._commit()
            return self._at(place)
        self.source.move(rule.node, before=neighbour.node if before else None, after=None if before else neighbour.node)
        self._commit()
        return rule_id

    # --- aliases ---------------------------------------------------------------------

    def _alias(self, name: str) -> Alias:
        alias = self.model.aliases.get(name)
        if alias is None:
            raise EditError('No alias named "%s".' % name)
        return alias

    def add_alias(self, name: str, kind: str, values: List[str], description: str) -> None:
        stores = {alias.store for alias in self.model.aliases.values()}
        mvc = self.vendor == "opnsense" and (
            "mvc" in stores or ("legacy" not in stores and self.model.config.find("./filter/rule") is None)
        )
        if mvc:
            item: Item = ('alias uuid="%s"' % self._uuid("alias", name), [
                ("enabled", "1"), ("name", name), ("type", kind), ("content", self.source.newline.join(values)),
                ("description", description),
            ])
            section = self._section(MVC_ALIASES[2:])
        else:
            item = ("alias", [
                ("name", name), ("type", kind), ("address", " ".join(values)), ("descr", description),
                ("detail", "||".join("" for _ in values)),
            ])
            section = self._section("aliases")
        self.source.insert(section, item)
        self._commit()

    def update_alias(self, name: str, values: Optional[List[str]], description: Optional[str]) -> None:
        alias = self._alias(name)
        mvc = alias.store == "mvc"
        if values is not None:
            self.source.set_child(alias.node, "content" if mvc else "address", (self.source.newline if mvc else " ").join(values))
            detail = alias.node.find("detail")
            if detail is not None:
                # pfSense keeps one comment per entry in the same order.
                notes = dict(zip(alias.values, text_of(detail).split("||")))
                self.source.set_text(detail, "||".join(notes.get(value, "") for value in values))
        if description is not None:
            self.source.set_child(alias.node, "description" if mvc else "descr", description)
        self._commit()

    def delete_alias(self, name: str) -> None:
        self.source.remove(self._alias(name).node)
        self._commit()

    # --- port forwards ---------------------------------------------------------------

    def add_forward(self, spec: Dict[str, Any]) -> str:
        names, opnsense = self._names(), self.vendor == "opnsense"
        external = spec.get("external", spec["interface"] + "ip")
        existing = self.model.config.findall("./nat/rule")
        before_ids = {forward.id for forward in self.model.forwards}
        link = ""
        content: List[Item] = [
            self._address_item("source", spec["source"], "", names, "1" if opnsense else ""),
            self._address_item("destination", external, spec["external_port"], names, "1" if opnsense else ""),
            ("ipprotocol", "inet"), ("protocol", spec["protocol"]), ("target", spec["target"]), ("local-port", spec["local_port"]),
            ("interface", spec["interface"]), ("descr", spec["description"]),
        ]
        tag = "rule"
        if opnsense:
            tag = 'rule uuid="%s"' % self._uuid("nat", sorted(spec.items()))
            if not existing or any(node.find("sequence") is not None for node in existing):
                numbers = [int(text_of(n.find("sequence"))) for n in existing if text_of(n.find("sequence")).isdigit()]
                content.insert(0, ("sequence", str(max(numbers + [0]) + 1)))
        else:
            if spec["filter_rule"]:
                raw = self._unique("nat", sorted(spec.items()))
                link = "nat_%s.%08d" % (raw[:14], int(raw[14:22], 16) % 10**8)
            content.append(("associated-rule-id", link))
        if not spec["enabled"]:
            content.append(("disabled", "1" if opnsense else None))
        parent = self._section("nat")
        nodes = parent.findall("rule")
        self.source.insert(parent, (tag, content), after=nodes[-1] if nodes else None)
        self._commit()
        new = next(forward.id for forward in self.model.forwards if forward.id not in before_ids)
        if spec["filter_rule"]:
            self.add_rule(self._linked_spec(spec), {"at": "last"}, link)
        return new

    @staticmethod
    def _linked_spec(spec: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "action": "pass", "interface": spec["interface"], "direction": "in", "ip_version": "ipv4", "protocol": spec["protocol"],
            "source": spec["source"], "destination": spec["target"], "port": spec["local_port"], "log": False,
            "enabled": spec["enabled"], "description": ("NAT " + spec["description"]).strip(),
        }

    def _linked(self, forward: Forward) -> List[Rule]:
        return [rule for rule in self.model.rules if forward.link and rule.link == forward.link]

    def update_forward(self, forward_id: str, changes: Dict[str, Any]) -> str:
        forward = self.forward(forward_id)
        place = self._place(forward)
        names, opnsense = self._names(), self.vendor == "opnsense"
        node, put = forward.node, self.source.set_child
        if "source" in changes:
            port = text_of(node.find("./source/port"))
            self._put_item(node, self._address_item("source", changes["source"], port, names, "1" if opnsense else ""))
        if "external" in changes or "external_port" in changes:
            self._put_item(node, self._address_item(
                "destination", changes.get("external", forward.external or ANY),
                changes.get("external_port", forward.external_port), names, "1" if opnsense else ""))
        for key, tag in (("interface", "interface"), ("protocol", "protocol"), ("target", "target"), ("local_port", "local-port"), ("description", "descr")):
            if key in changes:
                put(node, tag, changes[key])
        if "enabled" in changes:
            self._flag(node, "disabled", not changes["enabled"])
        for rule in self._linked(forward):
            linked: Dict[str, Any] = {key: changes[key] for key in ("interface", "protocol", "source", "enabled") if key in changes}
            if "target" in changes:
                linked["destination"] = changes["target"]
            if "local_port" in changes:
                linked["port"] = changes["local_port"]
            if linked:
                self._update_legacy(rule, linked)
        self._commit()
        return self._at(place)

    def delete_forward(self, forward_id: str) -> None:
        forward = self.forward(forward_id)
        for rule in self._linked(forward):
            self.source.remove(rule.node)
        self.source.remove(forward.node)
        self._commit()

    # --- settings --------------------------------------------------------------------

    def set_webgui(self, field: str, value: str) -> None:
        node = self._section("system/webgui")
        self.source.set_child(node, field, value)
        self._commit()

    def set_ssh_enabled(self, value: bool) -> None:
        if not value and self.model.config.find("./system/ssh") is None:
            return
        node = self._section("system/ssh")
        for tag in ("enable", "enabled"):
            present = node.find(tag)
            if present is not None and not value:
                self.source.remove(present)
        if value and not self.model.ssh.enabled:
            self.source.set_child(node, "enabled" if self.vendor == "opnsense" else "enable", "enabled")
        self._commit()

    def set_ssh_port(self, value: str) -> None:
        node = self._section("system/ssh")
        self.source.set_child(node, "port", value)
        self._commit()

    def set_ntp(self, servers: List[str]) -> None:
        legacy = self.model.config.find("./ntp/timeservers")
        if legacy is not None:
            self.source.set_text(legacy, " ".join(servers))
        else:
            node = self._section("system")
            self.source.set_child(node, "timeservers", " ".join(servers))
        self._commit()

    def set_syslog(self, servers: List[str]) -> None:
        if self.vendor == "opnsense" and self.model.config.find("./syslog/remoteserver") is None:
            parent = self._section("OPNsense/Syslog/destinations")
            for node in parent.findall("destination"):
                if text_of(node.find("hostname")) not in servers:
                    self.source.set_child(node, "enabled", "0")
                else:
                    self.source.set_child(node, "enabled", "1")
            known = [text_of(node.find("hostname")) for node in parent.findall("destination")]
            self._commit()
            for server in servers:
                if server not in known:
                    parent = self._section("OPNsense/Syslog/destinations")
                    self.source.insert(parent, (
                        'destination uuid="%s"' % self._uuid("syslog", server), [
                            ("enabled", "1"), ("transport", "udp4"), ("hostname", server), ("port", "514"),
                            ("description", "Remote log collector"),
                        ]))
                    self._commit()
            return
        if len(servers) > 3:
            raise EditError("This firewall accepts three remote syslog servers at most.")
        node = self._section("syslog")
        fresh = node.find("enable") is None and not self.model.syslog
        for tag, server in zip(("remoteserver", "remoteserver2", "remoteserver3"), servers + [""] * 3):
            if server or node.find(tag) is not None:
                self.source.set_child(node, tag, server)
                self._commit()
                node = self._section("syslog")
        if fresh:
            # Without these two switches the addresses are stored but nothing is sent.
            for tag in ("enable", "logall"):
                self.source.set_child(node, tag, "")
                self._commit()
                node = self._section("syslog")

    def set_management(self, interface: str, services: List[str]) -> None:
        raise EditError("interface.management only exists on FortiGate; use firewall rules.")
