"""Answers "would this packet be accepted?" from the exported configuration.

The evaluator follows the documented order of each vendor: port forwards first, then the
rules created by the firewall itself, then user rules.  When an object cannot be read from
the export it follows both possibilities and reports the answer as uncertain if they differ.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .ir import ANY, BLOCK, MATCH, PASS, Firewall, Forward, Interface, Rule
from .model import FirewallError
from .sets import DYNAMIC, FuzzySet, is_subset, parse_address

Point = Tuple[int, int]
# Public addresses used only as stand-ins for "some Internet host" while evaluating rules.
_INTERNET = {4: ("45.90.7.7", "91.198.7.7", "151.101.7.7", "185.70.7.7"), 6: ("2a0b:7:7::7", "2600:7:7::7")}
_PORT_PROTOCOLS = ("tcp", "udp", "sctp")
PROTOCOLS = ("tcp", "udp", "icmp", "sctp", "esp", "gre")


@dataclass
class Packet:
    interface: Interface
    source: Point
    destination: Point
    protocol: str
    port: Optional[int]
    egress: Optional[str] = None  # None: unknown
    to_firewall: bool = False


@dataclass
class Decision:
    action: str
    certain: bool
    rule: Optional[Rule] = None
    forward: Optional[Forward] = None
    interface: str = ""
    reasons: List[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if not self.certain:
            return "unknown"
        return PASS if self.action == PASS else BLOCK

    def to_dict(self) -> Dict[str, Any]:
        rule = self.rule
        return {
            "verdict": self.verdict,
            "interface": self.interface,
            "decided_by": None if rule is None else {"id": rule.id, "description": rule.description, "action": rule.action},
            "port_forward": None if self.forward is None else self.forward.id,
            "reasons": self.reasons,
        }


def _point(address: str) -> Point:
    parsed = ipaddress.ip_address(address)
    return parsed.version, int(parsed)


def _first_ip(interface: Interface, version: int) -> Optional[Point]:
    for space, low, _high in interface.ip_set.certain + interface.ip6_set.certain:
        if space == version:
            return space, low
    # The run-time address of a DHCP interface has no value here, only an identity.
    for space, low, _high in interface.ip_set.certain:
        if space == DYNAMIC and version == 4:
            return space, low
    return None


def _mentioned(model: Firewall) -> List[FuzzySet]:
    sets = [r.source_set for r in model.rules + model.local_rules] + [r.destination_set for r in model.rules]
    return [item for item in sets if not item.is_everything and not item.unknown]


def _representative(model: Firewall, interface: Interface, version: int) -> Optional[Point]:
    """A host of the interface network that no rule names individually, when there is one."""
    for space, low, high in interface.network.certain + interface.network6.certain:
        if space != version:
            continue
        own = _first_ip(interface, version)
        singles = {
            item.certain[0][1]
            for item in _mentioned(model)
            if len(item.certain) == 1 and item.certain[0][0] == version and item.certain[0][1] == item.certain[0][2]
        }
        # Skip network and broadcast addresses; start high to avoid usual server addresses.
        for value in range(high - 1, max(low, high - 512), -1):
            if (space, value) != own and value not in singles:
                return space, value
        return (space, low) if (space, low) != own else None
    return None


def _internet(model: Firewall, version: int) -> Point:
    sets = _mentioned(model)
    points = [_point(text) for text in _INTERNET[version]]
    return next((p for p in points if not any(item.contains(*p) for item in sets)), points[0])


def _owner(model: Firewall, point: Point) -> Optional[Interface]:
    best: Optional[Tuple[int, Interface]] = None
    for item in model.interfaces:
        for space, low, high in item.network.certain + item.network6.certain:
            if space == point[0] and low <= point[1] <= high and (best is None or high - low < best[0]):
                best = (high - low, item)
    return best[1] if best else None


def _is_public(point: Point) -> bool:
    if point[0] == DYNAMIC:
        return False
    address = ipaddress.IPv4Address(point[1]) if point[0] == 4 else ipaddress.IPv6Address(point[1])
    return not address.is_private


def _wan(model: Firewall) -> Interface:
    active = [item for item in model.wans if item.enabled] or model.wans
    if not active:
        raise FirewallError("No WAN interface could be identified in this configuration.")
    return active[0]


def _endpoint(model: Firewall, text: str, version: int) -> Tuple[Optional[Point], Optional[Interface]]:
    """Resolve an endpoint name to an address and the interface it belongs to."""
    if text == "internet":
        return _internet(model, version), _wan(model)
    interface = model.interface(text)
    if interface is not None:
        if interface.wan:
            return _internet(model, version), interface
        point = _representative(model, interface, version)
        if point is None:
            raise FirewallError("Interface %s has no IPv%d network in the export; use an address." % (text, version))
        return point, interface
    parsed = parse_address(text)
    if parsed is None or parsed.certain[0][1] != parsed.certain[0][2]:
        raise FirewallError(
            '"%s" is not an address, an interface name, "internet" or "firewall". Interfaces: %s.'
            % (text, ", ".join(item.name for item in model.interfaces) or "none")
        )
    point = (parsed.certain[0][0], parsed.certain[0][1])
    return point, _owner(model, point)


def _version_of(text: str) -> Optional[int]:
    parsed = parse_address(text)
    return parsed.certain[0][0] if parsed else None


def make_packet(
    model: Firewall, source: str, destination: str, protocol: str, port: Optional[int], interface: Optional[str] = None
) -> Packet:
    protocol = protocol.lower()
    if protocol not in PROTOCOLS:
        raise FirewallError("Unsupported protocol %s. Use one of: %s." % (protocol, ", ".join(PROTOCOLS)))
    if protocol in _PORT_PROTOCOLS:
        if port is None or not 1 <= port <= 65535:
            raise FirewallError("A port between 1 and 65535 is needed for %s." % protocol)
    else:
        port = None
    version = _version_of(destination) or _version_of(source) or 4
    if (_version_of(source) or version) != version:
        raise FirewallError("Source and destination use different IP versions.")
    source_point, ingress = _endpoint(model, source, version)
    if interface:
        ingress = model.interface(interface)
        if ingress is None:
            raise FirewallError("Unknown interface: %s" % interface)
    if ingress is None:
        ingress = _wan(model)
    assert source_point is not None
    if destination == "firewall":
        point = _first_ip(ingress, version)
        if point is None:
            raise FirewallError("Interface %s has no address in the export." % ingress.name)
        return Packet(ingress, source_point, point, protocol, port, None, True)
    dest_point, owner = _endpoint(model, destination, version)
    assert dest_point is not None
    egress = owner.name if owner else (_wan(model).name if _is_public(dest_point) and model.wans else None)
    return Packet(ingress, source_point, dest_point, protocol, port, egress, _is_own(model, dest_point))


def _is_own(model: Firewall, point: Point) -> bool:
    return any(item.ip_set.contains(*point) or item.ip6_set.contains(*point) for item in model.interfaces)


def _all(answers: Sequence[Optional[bool]]) -> Optional[bool]:
    if False in answers:
        return False
    return None if None in answers else True


def _service_match(rule: Rule, packet: Packet) -> Optional[bool]:
    result: Optional[bool] = False
    for service in rule.services:
        if service.unknown:
            answer: Optional[bool] = None
        elif not service.any_protocol and packet.protocol not in service.protocols:
            answer = False
        elif packet.port is None or service.any_protocol and service.ports.is_everything:
            answer = True
        else:
            answer = _all([service.ports.contains(1, packet.port), None if not service.source_ports.is_everything else True])
        if answer:
            return True
        result = None if answer is None else result
    return result


def _packet_version(packet: Packet) -> int:
    return packet.source[0] or packet.destination[0] or 4


def matches(rule: Rule, packet: Packet, interface: str, forward: Optional[Forward] = None) -> Optional[bool]:
    """Whether a rule matches: True, False or None when the export cannot tell."""
    if not rule.enabled or not rule.on(interface) or _packet_version(packet) not in rule.versions:
        return False
    if ANY not in rule.out_interfaces:
        if packet.egress is None:
            egress: Optional[bool] = None
        else:
            egress = packet.egress in rule.out_interfaces
    else:
        egress = True
    if forward is not None and forward.id in rule.forwards:
        destination: Optional[bool] = True
    else:
        destination = rule.destination_set.contains(*packet.destination)
        if forward is not None and rule.skips_forwarded and destination:
            # FortiOS: "all" does not stop published traffic unless match-vip is enabled.
            destination = None if rule.action == PASS else False
    answer = _all([egress, rule.source_set.contains(*packet.source), destination, _service_match(rule, packet)])
    return None if answer and rule.conditions else answer


@dataclass
class _Outcome:
    actions: List[Tuple[str, Optional[Rule]]]
    reasons: List[str]

    def decision(self, packet: Packet, forward: Optional[Forward]) -> Decision:
        action, rule = self.actions[-1]
        certain = len({a == PASS for a, _ in self.actions}) == 1
        return Decision(action, certain, rule, forward, packet.interface.name, [] if certain else self.reasons)


def _why(rule: Rule) -> List[str]:
    unknown = rule.source_set.unknown + rule.destination_set.unknown
    for service in rule.services:
        unknown += service.unknown + service.ports.unknown
    names = ", ".join(dict.fromkeys(unknown + rule.conditions)) or "its egress interface or source port"
    return ["Rule %s may or may not match: it depends on %s, which the export does not define." % (rule.id, names)]


def _walk(
    rules: Sequence[Rule], packet: Packet, interface: str, direction: str, default: str, forward: Optional[Forward] = None
) -> _Outcome:
    settled: List[Tuple[str, Optional[Rule]]] = []
    pending: List[Tuple[str, Optional[Rule]]] = [(default, None)]
    reasons: List[str] = []
    for rule in rules:
        if rule.action == MATCH or rule.direction not in (direction, ANY):
            continue
        answer = matches(rule, packet, interface, forward)
        if answer is False:
            continue
        if answer is None:
            reasons += _why(rule)
        entry = (rule.action, rule)
        if rule.quick:
            if answer:
                pending = [entry]
                break
            settled.append(entry)
        else:
            # Without "quick" the last matching rule wins.
            pending = [entry] if answer else pending + [entry]
    return _Outcome(settled + pending, reasons)


def _translate(model: Firewall, packet: Packet) -> Tuple[Packet, Optional[Forward], List[str]]:
    for forward in model.forwards:
        if not forward.enabled or not (packet.interface.name in forward.interfaces or ANY in forward.interfaces):
            continue
        if ANY not in forward.protocols and packet.protocol not in forward.protocols:
            continue
        answer = _all(
            [
                forward.source_set.contains(*packet.source),
                forward.external_set.contains(*packet.destination),
                True if packet.port is None else forward.external_ports.contains(1, packet.port),
            ]
        )
        if answer is False:
            continue
        if answer is None:
            return packet, None, ["Port forward %s may or may not apply: it uses an object the export does not define." % forward.id]
        if forward.excluded:
            return packet, None, []
        targets = [i for i in forward.target_set.certain if i[0] == _packet_version(packet)]
        if not targets:
            return packet, None, ["The target of port forward %s is not defined in the export." % forward.id]
        port = packet.port
        if port is not None and forward.local_ports.certain:
            # A range is mapped one to one starting at the first local port.
            offset = port - forward.external_ports.certain[0][1] if forward.external_ports.certain else 0
            port = min(65535, forward.local_ports.certain[0][1] + max(0, offset))
        point = (targets[0][0], targets[0][1])
        owner = _owner(model, point)
        moved = Packet(
            packet.interface, packet.source, point, packet.protocol, port, owner.name if owner else None, _is_own(model, point)
        )
        return moved, forward, []
    return packet, None, []


def _management(model: Firewall, packet: Packet) -> Decision:
    """FortiOS: access to the unit's own services is decided per interface."""
    names = {"https": "https", "http": "http"}
    services = {}
    if model.webgui.port.isdigit():
        services[int(model.webgui.port)] = names.get(model.webgui.protocol, "https")
    if model.ssh.port.isdigit():
        services[int(model.ssh.port)] = "ssh"
    allowed = packet.interface.management or ()
    wanted = "ping" if packet.protocol == "icmp" else services.get(packet.port or 0) if packet.protocol == "tcp" else None
    name = packet.interface.name
    if wanted is None:
        return Decision(BLOCK, False, None, None, name, ["The unit's own services on this port are not modeled."])
    if wanted not in allowed:
        return Decision(BLOCK, True, None, None, name, ["%s is not in allowaccess of %s." % (wanted, name)])
    outcome = _walk(model.local_rules, packet, name, "in", PASS)
    decision = outcome.decision(packet, None)
    if decision.verdict == PASS and model.trusted_hosts is not None and wanted != "ping":
        trusted = model.trusted_hosts.contains(*packet.source)
        if trusted is False:
            return Decision(BLOCK, True, None, None, name, ["Every administrator is limited to trusted hosts."])
        if trusted is None:
            return Decision(PASS, False, None, None, name, ["The trusted hosts could not be read."])
    return decision


def evaluate(
    model: Firewall, source: str, destination: str, protocol: str, port: Optional[int] = None, interface: Optional[str] = None
) -> Decision:
    """Evaluate one connection attempt.

    ``source`` and ``destination`` accept an address, an interface name (some host of that
    network), ``internet`` or, for the destination, ``firewall``.
    """
    return decide(model, make_packet(model, source, destination, protocol, port, interface))


def decide(model: Firewall, packet: Packet) -> Decision:
    name = packet.interface.name
    packet, forward, doubts = _translate(model, packet)
    if doubts:
        return Decision(BLOCK, False, None, None, name, doubts)
    if model.interface_management and packet.to_firewall and forward is None:
        return _management(model, packet)
    if forward is not None and forward.passes:
        return Decision(PASS, True, None, forward, name)
    decision = _walk(model.auto_rules + model.rules, packet, name, "in", BLOCK, forward).decision(packet, forward)
    if decision.verdict == BLOCK or packet.egress is None or packet.to_firewall:
        return decision
    outgoing = [rule for rule in model.rules if rule.direction in ("out", ANY)]
    if outgoing:
        # Traffic leaving an interface passes unless an outbound rule stops it.
        leaving = _walk(outgoing, packet, packet.egress, "out", PASS, forward).decision(packet, forward)
        if leaving.verdict != PASS:
            return leaving if leaving.verdict == BLOCK and decision.certain else Decision(
                BLOCK, False, leaving.rule, forward, name, leaving.reasons or decision.reasons
            )
    return decision


def _superset(outer: Sequence[str], inner: Sequence[str]) -> bool:
    return ANY in outer or (ANY not in inner and set(inner) <= set(outer))


def _covers(first: Rule, rule: Rule) -> bool:
    """Whether every packet of ``rule`` is certainly taken by ``first``."""
    return (
        first.enabled
        and first.quick
        and first.action != MATCH
        and not first.conditions
        and first.direction in (rule.direction, ANY)
        and _superset(first.interfaces, rule.interfaces)
        and _superset(first.out_interfaces, rule.out_interfaces)
        and first.versions >= rule.versions
        and not first.forwards
        and not rule.forwards
        and is_subset(rule.destination_set.possible, first.destination_set.certain)
        and is_subset(rule.source_set.possible, first.source_set.certain)
        and all(any(own.covers(service) for own in first.services) for service in rule.services)
    )


def shadowing_rule(model: Firewall, rule: Rule) -> Optional[Rule]:
    """The single earlier rule that prevents ``rule`` from ever taking effect, if there is one."""
    for first in model.rules:
        if first is rule:
            return None
        if _covers(first, rule):
            return first
    return None


def segment_access(model: Firewall, origin: Interface, target: Interface) -> Tuple[Optional[Rule], Optional[Rule]]:
    """How the rules treat traffic from one internal network to another.

    Returns ``(allow, block)``: the first rule that lets ``origin`` reach the whole target
    network, and the rule that fully blocks it before any such allow.
    """
    for rule in model.rules:
        if not rule.enabled or rule.action == MATCH or rule.direction == "out" or not rule.on(origin.name):
            continue
        if not _superset(rule.out_interfaces, (target.name,)):
            continue
        network = target.network
        reached = rule.destination_set.covers(network) if network.possible else rule.destination_any or None
        if rule.destination == target.name:
            reached = True
        if rule.action == PASS:
            if reached is not False and not rule.forwards and rule.source_set.intersects(origin.network) is not False:
                return rule, None
            if reached is not False and not origin.network.possible:
                return rule, None
        elif (
            reached
            and rule.quick
            and not rule.conditions
            and (rule.source == origin.name or rule.source_set.covers(origin.network) is True)
            and any(service.is_everything for service in rule.services)
        ):
            return None, rule
    return None, None
