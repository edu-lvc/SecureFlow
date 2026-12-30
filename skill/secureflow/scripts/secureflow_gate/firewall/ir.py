"""Vendor-neutral firewall model.

Adapters translate a vendor export into :class:`Firewall`.  Everything that reasons about
a configuration (the auditor, the packet evaluator and the editor guardrails) works only
on this model, so each vendor is supported by one adapter instead of by every feature.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from .sets import ALL_ADDRESSES, ALL_PORTS, FuzzySet, is_subset

ANY = "any"
ALL_PROTOCOLS: FrozenSet[str] = frozenset({ANY})
PASS, BLOCK, REJECT, MATCH = "pass", "block", "reject", "match"


@dataclass(frozen=True)
class Service:
    """Protocols and ports accepted by a rule. ``unknown`` names objects that cannot be read."""

    protocols: FrozenSet[str] = ALL_PROTOCOLS
    ports: FuzzySet = FuzzySet.everything(ALL_PORTS)
    source_ports: FuzzySet = FuzzySet.everything(ALL_PORTS)
    unknown: Tuple[str, ...] = ()

    @property
    def any_protocol(self) -> bool:
        return ANY in self.protocols

    @property
    def has_ports(self) -> bool:
        return self.any_protocol or bool(self.protocols & {"tcp", "udp", "sctp"})

    def covers(self, other: "Service") -> bool:
        return (
            not self.unknown
            and not other.unknown
            and (self.any_protocol or other.protocols <= self.protocols)
            and self.ports.covers(other.ports) is True
            and self.source_ports.covers(other.source_ports) is True
        )

    @property
    def is_everything(self) -> bool:
        return self.any_protocol and not self.unknown and self.ports.is_everything


def _is_any(spec: str, values: FuzzySet, versions: FrozenSet[int]) -> bool:
    """Whether a spec accepts every address of the IP versions in use.

    "Everyone except X" counts: it is still exposure to any source.
    """
    space = tuple(item for item in ALL_ADDRESSES if item[0] in versions)
    return spec == ANY or spec.startswith("!") or is_subset(space, values.certain)


@dataclass
class Rule:
    id: str
    node: Any
    action: str
    interfaces: Tuple[str, ...]  # expanded group members; ("any",) matches every interface
    source: str  # as written, for people
    destination: str
    source_set: FuzzySet
    destination_set: FuzzySet
    services: Tuple[Service, ...]
    port: str = ""
    protocol: str = ANY
    interface: str = ""  # as written
    out_interfaces: Tuple[str, ...] = (ANY,)
    direction: str = "in"
    versions: FrozenSet[int] = frozenset({4})
    explicit_ipv6: bool = False
    description: str = ""
    enabled: bool = True
    log: bool = False
    quick: bool = True
    floating: bool = False
    auto: bool = False  # created by the firewall itself, not present as a rule in the export
    conditions: Tuple[str, ...] = ()  # match options that cannot be evaluated from the export
    forwards: Tuple[str, ...] = ()  # port forwards named as destination
    link: str = ""  # associated port forward
    nat: Optional[bool] = None  # FortiOS: source NAT set in the policy
    inspected: Optional[bool] = None  # FortiOS: an intrusion prevention sensor is active
    skips_forwarded: bool = False  # FortiOS: ordinary destinations do not match published traffic

    def on(self, name: str) -> bool:
        return name in self.interfaces or ANY in self.interfaces

    @property
    def source_any(self) -> bool:
        return _is_any(self.source, self.source_set, self.versions)

    @property
    def destination_any(self) -> bool:
        return _is_any(self.destination, self.destination_set, self.versions)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "enabled": self.enabled,
            "action": self.action,
            "interface": self.interface or ANY,
            **({} if self.out_interfaces == (ANY,) else {"to_interface": ",".join(self.out_interfaces)}),
            "direction": self.direction,
            "ip_version": "both" if len(self.versions) > 1 else "ipv6" if 6 in self.versions else "ipv4",
            "protocol": self.protocol,
            "source": self.source or ANY,
            "destination": self.destination or ANY,
            "port": self.port or ANY,
            "log": self.log,
            "quick": self.quick,
            "floating": self.floating,
            "description": self.description,
            **({"nat": self.nat} if self.nat is not None else {}),
            **({"conditions": list(self.conditions)} if self.conditions else {}),
        }


@dataclass
class Forward:
    id: str
    node: Any
    interfaces: Tuple[str, ...]
    protocols: FrozenSet[str]
    source: str
    source_set: FuzzySet
    external: str
    external_set: FuzzySet
    external_port: str
    external_ports: FuzzySet
    target: str
    target_set: FuzzySet
    local_port: str
    local_ports: FuzzySet
    interface: str = ""
    enabled: bool = True
    description: str = ""
    passes: bool = False  # traffic is accepted without consulting the filter rules
    excluded: bool = False  # "no redirect" entry
    used: bool = True  # FortiOS: a VIP does nothing until a policy names it
    link: str = ""

    @property
    def source_any(self) -> bool:
        return _is_any(self.source, self.source_set, frozenset({4}))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "enabled": self.enabled,
            "interface": self.interface or ANY,
            "protocol": ANY if ANY in self.protocols else "/".join(sorted(self.protocols)),
            "source": self.source or ANY,
            "external": self.external or ANY,
            "external_port": self.external_port or ANY,
            "target": self.target,
            "local_port": self.local_port or self.external_port or ANY,
            "description": self.description,
        }


@dataclass
class Interface:
    name: str
    node: Any
    label: str = ""
    address: str = ""  # as written: an address, dhcp, pppoe...
    ip_set: FuzzySet = FuzzySet()
    network: FuzzySet = FuzzySet()
    ip6_set: FuzzySet = FuzzySet()
    network6: FuzzySet = FuzzySet()
    ipv6: str = ""
    wan: bool = False
    enabled: bool = True
    segment: bool = False  # neither WAN nor the main LAN
    management: Optional[Tuple[str, ...]] = None  # FortiOS allowaccess

    @property
    def dynamic(self) -> bool:
        return bool(self.ip_set.certain) and self.ip_set.certain[0][0] == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "label": self.label,
            "address": self.address,
            **({"address_ipv6": self.ipv6} if self.ipv6 else {}),
            "role": "wan" if self.wan else "internal",
            "enabled": self.enabled,
            **({"management": list(self.management)} if self.management is not None else {}),
        }


@dataclass
class Alias:
    name: str
    type: str  # vendor type
    kind: str  # "address", "port", "service" or "other"
    values: Tuple[str, ...]
    node: Any
    description: str = ""
    store: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "type": self.type, "values": list(self.values), "description": self.description}


@dataclass
class AdminService:
    enabled: bool = False
    protocol: str = ""
    port: str = ""
    node: Any = None


@dataclass
class Administrator:
    """An account of the unit itself, where the export describes how it is protected."""

    name: str
    node: Any
    limited: bool = False  # only from trusted hosts
    second_factor: bool = False
    remote: bool = False  # authenticated by another server


@dataclass
class Tunnel:
    kind: str  # "ipsec" or "openvpn"
    mode: str
    node: Any


@dataclass
class Firewall:
    config: Any
    interfaces: List[Interface] = field(default_factory=list)
    groups: Dict[str, Tuple[str, ...]] = field(default_factory=dict)  # interface groups and zones
    aliases: Dict[str, Alias] = field(default_factory=dict)
    rules: List[Rule] = field(default_factory=list)  # in evaluation order, user rules only
    auto_rules: List[Rule] = field(default_factory=list)  # evaluated before the user rules
    local_rules: List[Rule] = field(default_factory=list)  # FortiOS local-in policies
    forwards: List[Forward] = field(default_factory=list)
    webgui: AdminService = field(default_factory=AdminService)
    ssh: AdminService = field(default_factory=AdminService)
    syslog: List[str] = field(default_factory=list)
    syslog_node: Any = None
    ntp: List[str] = field(default_factory=list)
    ntp_node: Any = None
    tunnels: List[Tunnel] = field(default_factory=list)
    vpn_section: bool = False
    filter_node: Any = None
    interfaces_node: Any = None
    # FortiOS decides access to its own services per interface instead of with rules.
    interface_management: bool = False
    trusted_hosts: Optional[FuzzySet] = None
    administrators: List[Administrator] = field(default_factory=list)
    weak_admin_crypto: List[str] = field(default_factory=list)
    central_nat: bool = False

    @property
    def vendor(self) -> str:
        return self.config.vendor

    @property
    def version(self) -> Optional[str]:
        return self.config.version

    def interface(self, name: str) -> Optional[Interface]:
        lowered = name.lower()
        for item in self.interfaces:
            if item.name.lower() == lowered:
                return item
        for item in self.interfaces:
            if item.label and item.label.lower() == lowered:
                return item
        return None

    @property
    def wans(self) -> List[Interface]:
        return [item for item in self.interfaces if item.wan]

    @property
    def internals(self) -> List[Interface]:
        return [item for item in self.interfaces if not item.wan]

    def faces_wan(self, rule: Any) -> bool:
        """Whether a rule or forward accepts traffic arriving from the Internet."""
        if getattr(rule, "direction", "in") == "out":
            return False
        if ANY in rule.interfaces or "wan" in rule.interfaces:
            return True
        return any(item.name in rule.interfaces for item in self.wans)

    def internal_destination(self, rule: Rule) -> Optional[Interface]:
        """The internal network a rule names as its destination, if any."""
        for item in self.internals:
            if rule.destination == item.name:
                return item
        if rule.destination_any and ANY not in rule.out_interfaces:
            for item in self.internals:
                if item.name in rule.out_interfaces:
                    return item
        for item in self.internals:
            network = item.network
            if (
                network.certain
                and not rule.destination_any
                and rule.destination_set.covers(network)
                and is_subset(rule.destination_set.possible, network.certain)
            ):
                return item
        return None

    def reaches_firewall(self, rule: Rule) -> Optional[bool]:
        """Whether the destination of a rule includes the firewall's address on a WAN interface."""
        if not self.wans:
            # An export without the interfaces section: only the written name is left.
            return rule.destination_any or rule.destination.lower() in ("wan", "wanip", "(self)", "thisfirewall")
        answers = [
            rule.destination_set.intersects(item.ip_set)
            for item in self.wans
            if rule.on(item.name) and item.ip_set.possible
        ]
        if True in answers:
            return True
        return None if None in answers else False

    def alias_references(self, name: str) -> List[str]:
        """Human-readable list of the objects that use an alias."""
        used = []
        for rule in self.rules + self.local_rules:
            tokens = _tokens(rule.source, rule.destination, rule.port, rule.protocol)
            if name in tokens:
                used.append("rule %s" % rule.id)
        for forward in self.forwards:
            if name in _tokens(
                forward.source, forward.external, forward.external_port, forward.target, forward.local_port
            ):
                used.append("port forward %s" % forward.id)
        used += ["alias %s" % alias.name for alias in self.aliases.values() if name in alias.values and alias.name != name]
        return used


def _tokens(*specs: str) -> List[str]:
    return [token.lstrip("!") for spec in specs for token in spec.replace(",", " ").split()]


class AliasResolver:
    """Expands aliases to sets. Cycles, missing names and remote lists stay unknown."""

    def __init__(self, aliases: Dict[str, Alias], parse: Any, universe: Any) -> None:
        self._aliases, self._parse, self._universe = aliases, parse, universe
        self._cache: Dict[str, FuzzySet] = {}

    def resolve(self, tokens: Sequence[str], seen: Tuple[str, ...] = ()) -> FuzzySet:
        result = FuzzySet((), (), self._universe)
        for token in tokens:
            result = result.union(self._one(token, seen))
        return result

    def _one(self, token: str, seen: Tuple[str, ...]) -> FuzzySet:
        negated = token.startswith("!")
        name = token[1:] if negated else token
        parsed = self._parse(name)
        if parsed is None:
            alias = self._aliases.get(name)
            if alias is None or alias.kind == "other" or not alias.values or name in seen:
                parsed = FuzzySet.unresolved(name, self._universe)
            elif name in self._cache:
                parsed = self._cache[name]
            else:
                included = [value for value in alias.values if not value.startswith("!")]
                excluded = [value[1:] for value in alias.values if value.startswith("!")]
                parsed = self.resolve(included, seen + (name,)).minus(self.resolve(excluded, seen + (name,)))
                if not seen:
                    self._cache[name] = parsed
        return parsed.inverted() if negated else parsed
