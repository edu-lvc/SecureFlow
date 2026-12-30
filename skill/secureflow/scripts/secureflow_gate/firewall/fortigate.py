"""FortiGate adapter: FortiOS configuration backups (``.conf``), one VDOM at a time."""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from .fortios import Block, FortiConfig, parse_fortios
from .ir import (
    ALL_PROTOCOLS,
    ANY,
    BLOCK,
    PASS,
    Administrator,
    AdminService,
    Alias,
    AliasResolver,
    Firewall,
    Forward,
    Interface,
    Rule,
    Service,
    Tunnel,
)
from .sets import ALL_ADDRESSES, ALL_PORTS, DYNAMIC, FuzzySet, Interval, parse_address, parse_ports, union_of

_IP_PROTOCOLS = {"1": "icmp", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "58": "icmp", "132": "sctp"}
# Factory service objects, for exports that leave them out.
_BUILTIN = {
    "HTTP": "tcp:80", "HTTPS": "tcp:443", "SSH": "tcp:22", "TELNET": "tcp:23", "RDP": "tcp:3389", "FTP": "tcp:21",
    "SMTP": "tcp:25", "SMB": "tcp:445", "NTP": "tcp/udp:123", "DNS": "tcp/udp:53", "VNC": "tcp:5900",
    "ALL_TCP": "tcp:1-65535", "ALL_UDP": "udp:1-65535",
}
# Policy options that restrict traffic in a way the evaluator does not model.
_CONDITIONS = (
    "groups", "users", "fsso-groups", "internet-service", "internet-service-src", "internet-service6",
    "ztna-status", "ztna-ems-tag", "geoip-match", "rtp-nat", "vlan-filter", "src-vendor-mac",
)


def _subnet(values: Sequence[str]) -> Optional[FuzzySet]:
    text = "/".join(values[:2])
    parsed = parse_address(text)
    if parsed is not None and parsed.certain[0][1] == 0 and text.endswith(("/0", "/0.0.0.0")):
        return FuzzySet.everything()
    return parsed


def _ranges(tokens: Sequence[str]) -> Tuple[FuzzySet, FuzzySet]:
    """Parse ``dst[:src]`` port ranges."""
    destination, source = [], []
    for token in tokens:
        dst, _, src = token.partition(":")
        destination.append(parse_ports(dst) or FuzzySet.unresolved(token, ALL_PORTS))
        source.append((parse_ports(src) or FuzzySet.unresolved(token, ALL_PORTS)) if src else FuzzySet.everything(ALL_PORTS))
    return union_of(destination, ALL_PORTS), union_of(source, ALL_PORTS)


class FortigateAdapter:
    def __init__(self, config: FortiConfig) -> None:
        self.config = config
        self.model = Firewall(config, interface_management=True)

    def build(self) -> Firewall:
        self.zones: Dict[str, Tuple[str, ...]] = {
            zone.name: tuple(zone.values("interface")) for zone in self.config.entries("system zone")
        }
        self._sdwan()
        self.model.groups = self.zones
        self._settings()
        self._interfaces()
        self._objects()
        self.model.forwards = self._forwards()
        self.model.rules = [self._policy(node) for node in self.config.entries("firewall policy")]
        # Before FortiOS 6.4, IPv6 policies had their own list.
        self.model.rules += [self._policy(node, old_ipv6=True) for node in self.config.entries("firewall policy6")]
        self.model.local_rules = [self._policy(node, local=True) for node in self.config.entries("firewall local-in-policy")]
        for rule in self.model.rules:
            if rule.enabled and rule.action == PASS:
                for forward in self.model.forwards:
                    forward.used = forward.used or forward.id in rule.forwards or self.central_nat
        self.model.filter_node = next(iter(self.config.sections("firewall policy")), None)
        return self.model

    def _sdwan(self) -> None:
        self.sdwan: List[str] = []
        for name in ("system sdwan", "system virtual-wan-link"):
            for section in self.config.sections(name):
                for child in section.children:
                    if child.name != "members":
                        continue
                    for member in child.entries:
                        port = member.get("interface")
                        zone = member.get("zone", "virtual-wan-link")
                        self.sdwan.append(port)
                        self.zones[zone] = self.zones.get(zone, ()) + (port,)

    # --- settings and interfaces -------------------------------------------------------

    def _own_interfaces(self) -> List[Block]:
        """Interfaces are listed globally; each belongs to one VDOM."""
        entries = self.config.entries("system interface")
        return [node for node in entries if not self.config.vdoms or node.get("vdom", "root") == self.config.vdom]

    def _settings(self) -> None:
        model, config = self.model, self.config
        settings = config.sections("system settings")
        self.central_nat = model.central_nat = any(block.get("central-nat") == "enable" for block in settings)
        self.policy_based = any(block.get("ngfw-mode") == "policy-based" for block in settings)
        node = next(iter(config.sections("system global")), config.root)
        access = [set(block.values("allowaccess")) for block in self._own_interfaces()]
        plain = any("http" in item for item in access) and node.get("admin-https-redirect") == "disable"
        port = node.get("admin-port", "80") if plain else node.get("admin-sport", "443")
        model.webgui = AdminService(any(item & {"http", "https"} for item in access), "http" if plain else "https", port, node)
        model.ssh = AdminService(any("ssh" in item for item in access), "ssh", node.get("admin-ssh-port", "22"), node)
        if node.get("strong-crypto") == "disable":
            model.weak_admin_crypto.append("strong-crypto is disabled")
        old = [value for value in node.values("admin-https-ssl-versions") if value in ("tlsv1-0", "tlsv1-1")]
        if old:
            model.weak_admin_crypto.append("the WebGUI accepts " + ", ".join(old))
        hosts: List[FuzzySet] = []
        admins = config.entries("system admin")
        limited = bool(admins)
        for admin in admins:
            own = [
                _subnet(setting.values) or FuzzySet.unresolved("a trusted host of %s" % admin.name)
                for name, setting in admin.settings.items()
                if re.match(r"^(ip6-)?trusthost\d+$", name)
            ]
            own = [item for item in own if not item.is_everything]
            limited = limited and bool(own)
            model.administrators.append(Administrator(
                admin.name, admin, bool(own), admin.get("two-factor", "disable") != "disable" or admin.get("peer-auth") == "enable",
                admin.get("remote-auth") == "enable",
            ))
            hosts += own
        model.trusted_hosts = union_of(hosts) if limited else None
        for name in ("syslogd", "syslogd2", "syslogd3", "syslogd4", "fortianalyzer", "fortianalyzer2", "fortianalyzer3"):
            for block in config.sections("log %s setting" % name):
                model.syslog_node = model.syslog_node or block
                if block.get("status") == "enable" and block.get("server"):
                    model.syslog.append(block.get("server"))
        for block in config.sections("system ntp"):
            if "ntpsync" not in block.settings:
                continue
            model.ntp_node = block
            if block.get("ntpsync") == "enable":
                if block.get("type", "fortiguard") == "fortiguard":
                    model.ntp = ["FortiGuard"]
                else:
                    servers = [entry for child in block.children if child.name == "ntpserver" for entry in child.entries]
                    model.ntp = [entry.get("server") for entry in servers if entry.get("server")]
        for name in ("vpn ipsec phase1-interface", "vpn ipsec phase1"):
            sections = config.sections(name)
            model.vpn_section = model.vpn_section or bool(sections)
            for section in sections:
                model.tunnels += [Tunnel("ipsec", entry.get("mode", "main"), entry) for entry in section.entries]

    def _interfaces(self) -> None:
        model = self.model
        sections = self.config.sections("system interface")
        model.interfaces_node = sections[0] if sections else None
        default_routes = {
            route.get("device")
            for route in self.config.entries("router static")
            if route.get("status") != "disable" and (_subnet(route.values("dst") or ["0.0.0.0/0"]) or FuzzySet()).is_everything
        }
        for index, node in enumerate(self._own_interfaces()):
            role, mode = node.get("role"), node.get("mode", "static")
            address = node.get("ip")
            ranges: List[Interval] = []
            network = FuzzySet()
            host = parse_address(node.values("ip")[0].split("/")[0]) if node.values("ip") else None
            if mode != "static":
                address = mode
                ranges, network = [(DYNAMIC, index, index)], FuzzySet((), ALL_ADDRESSES, unknown=("the %s network" % node.name,))
            elif host is not None and host.certain[0][1]:
                ranges, network = list(host.certain), parse_address("/".join(node.values("ip")[:2])) or host
            ipv6 = next((c.get("ip6-address") or c.get("ip6-mode") for c in node.children if c.name == "ipv6"), "")
            own6 = parse_address(ipv6.split("/")[0]) if "/" in ipv6 and ipv6 != "::/0" else None
            wan = role == "wan" or node.name in self.sdwan or (
                role in ("", "undefined") and (mode != "static" or node.name in default_routes or bool(re.match(r"wan\d*$", node.name)))
            )
            main = role == "lan" or (not role and node.name in ("internal", "lan"))
            model.interfaces.append(
                Interface(
                    name=node.name,
                    node=node,
                    label=node.get("alias") or role,
                    address=address,
                    ip_set=FuzzySet.of(ranges),
                    network=network,
                    ip6_set=own6 or FuzzySet(),
                    network6=(parse_address(ipv6) if own6 else None) or FuzzySet(),
                    ipv6="" if ipv6 in ("::/0", "static") else ipv6,
                    wan=wan,
                    enabled=node.get("status", "up") != "down",
                    segment=not wan and not main and bool(network.possible),
                    management=tuple(node.values("allowaccess")),
                )
            )

    # --- objects -----------------------------------------------------------------------

    def _objects(self) -> None:
        self.addresses: Dict[str, Alias] = {}
        literal: Dict[str, FuzzySet] = {ANY: FuzzySet.everything(), "all": FuzzySet.everything(), "none": FuzzySet()}
        fixed = set(literal)
        for section in ("firewall address", "firewall address6"):
            kind = "ipprefix" if section.endswith("6") else "ipmask"
            for node in self.config.entries(section):
                parsed, values = self._address(node)
                self._store(Alias(node.name, node.get("type", kind), "address", values, node, node.get("comment"), section))
                if node.name not in fixed:
                    # IPv4 and IPv6 objects may share a name. A packet has one version, so the union is exact.
                    found = parsed or FuzzySet.unresolved(node.name)
                    literal[node.name] = literal[node.name].union(found) if node.name in literal else found
        groups: Dict[str, Alias] = {}
        for section in ("firewall addrgrp", "firewall addrgrp6"):
            for node in self.config.entries(section):
                members = tuple(node.values("member"))
                if node.get("exclude") == "enable":
                    members += tuple("!" + name for name in node.values("exclude-member"))
                self._store(Alias(node.name, "group", "address", members, node, node.get("comment"), section))
                known = groups[node.name].values if node.name in groups else ()
                groups[node.name] = Alias(node.name, "group", "address", known + members, node)
        self._address_resolver = AliasResolver(groups, literal.get, ALL_ADDRESSES)
        self.services: Dict[str, Alias] = {}
        self._service_nodes: Dict[str, Block] = {}
        for node in self.config.entries("firewall service custom"):
            self._service_nodes[node.name] = node
            values = tuple("%s/%s" % (p, v) for p in ("tcp", "udp", "sctp") for v in node.values(p + "-portrange"))
            self.services[node.name] = Alias(
                node.name, "service", "service", values or (node.get("protocol", "TCP/UDP/SCTP"),), node, node.get("comment"),
                "firewall service custom",
            )
        for node in self.config.entries("firewall service group"):
            self.services[node.name] = Alias(
                node.name, "service-group", "service", tuple(node.values("member")), node, node.get("comment"), "firewall service group"
            )
        # Address and service names are separate in FortiOS. Prefix a service only on collision.
        self.model.aliases = dict(self.addresses)
        for name, item in self.services.items():
            self.model.aliases[name if name not in self.addresses else "service:" + name] = item

    def _store(self, alias: Alias) -> None:
        self.addresses[alias.name if alias.name not in self.addresses else "ipv6:" + alias.name] = alias

    def _address(self, node: Block) -> Tuple[Optional[FuzzySet], Tuple[str, ...]]:
        kind = node.get("type", "ipmask")
        if node.name.lower() == "all":
            return FuzzySet.everything(), ("0.0.0.0/0",)
        if kind in ("ipmask", "ipprefix"):
            values = node.values("subnet") or node.values("ip6") or (["::/0"] if "address6" in (node.parent.name if node.parent else "") else ["0.0.0.0/0"])
            return _subnet(values), ("/".join(values[:2]),)
        if kind == "iprange":
            text = "%s-%s" % (node.get("start-ip"), node.get("end-ip"))
            return parse_address(text), (text,)
        if kind == "interface-subnet":
            item = self.model.interface(node.get("interface"))
            return (item.network if item and item.network.certain else None), (node.get("interface"),)
        return None, (node.get("fqdn") or node.get("country") or kind,)

    def _service(self, name: str, seen: Tuple[str, ...] = ()) -> List[Service]:
        node = self._service_nodes.get(name)
        group = self.services.get(name)
        if node is None:
            if group is not None and group.type == "service-group" and name not in seen:
                return [item for member in group.values for item in self._service(member, seen + (name,))]
            if name.upper() == "ALL":
                return [Service()]
            if name.upper() in ("PING", "ALL_ICMP"):
                return [Service(frozenset({"icmp"}))]
            if name.upper() in _BUILTIN:
                protocols, _, ports = _BUILTIN[name.upper()].partition(":")
                return [Service(frozenset(protocols.split("/")), parse_ports(ports) or FuzzySet())]
            return [Service(unknown=(name,))]
        protocol = node.get("protocol", "TCP/UDP/SCTP").upper()
        if protocol == "IP":
            number = node.get("protocol-number", "0")
            known: FrozenSet[str] = ALL_PROTOCOLS if number == "0" else frozenset({_IP_PROTOCOLS.get(number, "ip-" + number)})
            return [Service(known)]
        if protocol.startswith("ICMP"):
            return [Service(frozenset({"icmp"}), unknown=(name,) if "icmptype" in node.settings and node.get("icmptype") != "8" else ())]
        result = []
        for transport in ("tcp", "udp", "sctp"):
            tokens = node.values(transport + "-portrange")
            if tokens:
                accepted, sources = _ranges(tokens)
                result.append(Service(frozenset({transport}), accepted, sources))
        limited = node.get("fqdn") or node.get("iprange") not in ("", "0.0.0.0")
        return [Service(unknown=(name,))] if limited or not result else result

    # --- policies ----------------------------------------------------------------------

    def _expand(self, names: Sequence[str]) -> Tuple[str, ...]:
        result: List[str] = []
        for name in names:
            result += self.zones.get(name, (name,))
        return tuple(dict.fromkeys(result)) or ("(none)",)

    def _set(self, names: Sequence[str], negated: bool) -> Tuple[str, FuzzySet]:
        result = self._address_resolver.resolve(names)
        written = ANY if any(name in ("all", ANY) for name in names) else ",".join(names)
        return ("!" + written, result.inverted()) if negated else (written, result)

    def _policy(self, node: Block, local: bool = False, old_ipv6: bool = False) -> Rule:
        vips = {item.id for item in self.model.forwards}
        groups = {group.name: group.values("member") for group in self.config.entries("firewall vipgrp")}
        named = node.values("dstaddr") + node.values("dstaddr6")
        forwards = [vip for name in named for vip in groups.get(name, [name]) if vip in vips]
        plain = [name for name in named if name not in vips and name not in groups]
        source, source_set = self._set(node.values("srcaddr") + node.values("srcaddr6"), node.get("srcaddr-negate") == "enable")
        _, destination_set = self._set(plain, node.get("dstaddr-negate") == "enable")
        destination = self._set(named, node.get("dstaddr-negate") == "enable")[0]
        versions = frozenset(
            version for version, key in ((4, "srcaddr"), (6, "srcaddr6")) if node.values(key) or node.get("internet-service") == "enable"
        )
        if old_ipv6:
            versions = frozenset({6})
        names = node.values("service")
        services = [item for name in names for item in self._service(name)]
        if node.get("service-negate") == "enable":
            services = [Service(unknown=("a negated service list",))]
        everything = any(item.is_everything for item in services)
        conditions = [key for key in _CONDITIONS if node.get(key) not in ("", "disable")]
        if node.get("schedule", "always") != "always":
            conditions.append("schedule %s" % node.get("schedule"))
        if self.policy_based and not local:
            conditions.append("the policy-based NGFW mode, whose security policies are not evaluated")
        for key in ("srcaddr6-negate", "dstaddr6-negate"):
            if node.get(key) == "enable":
                conditions.append(key)
        protocols = sorted({p for item in services for p in item.protocols})
        incoming = node.values("intf") if local else node.values("srcintf")
        return Rule(
            id=("ipv6-" if old_ipv6 else "") + node.name,
            node=node,
            action=PASS if node.get("action", "deny") in ("accept", "ipsec") else BLOCK,
            interface=",".join(incoming),
            interfaces=self._expand(incoming),
            out_interfaces=(ANY,) if local else self._expand(node.values("dstintf")),
            source=source,
            destination=destination,
            source_set=source_set,
            destination_set=destination_set,
            services=tuple(services),
            protocol=ANY if everything or not protocols else "/".join(protocols),
            port="" if everything else ",".join(names),
            versions=versions or frozenset({4}),
            explicit_ipv6=6 in versions,
            description=node.get("comments") or node.get("name"),
            enabled=node.get("status", "enable") == "enable",
            log=node.get("logtraffic") in ("all", "utm"),
            conditions=tuple(conditions),
            nat=None if local else node.get("nat") == "enable",
            inspected=None if local else node.get("utm-status") == "enable" and bool(node.get("ips-sensor") or node.get("profile-group")),
            forwards=tuple(forwards),
            skips_forwarded=not local and not self.central_nat and node.get("match-vip") != "enable",
        )

    def _external(self, node: Block) -> Optional[FuzzySet]:
        parsed = parse_address(node.get("extip"))
        if parsed is not None and parsed.certain[0][1:] == (0, 0):
            # 0.0.0.0 stands for the run-time address of the interface.
            item = self.model.interface(node.get("extintf"))
            return item.ip_set if item is not None and item.ip_set.certain else None
        return parsed

    def _forwards(self) -> List[Forward]:
        result = []
        for node in self.config.entries("firewall vip"):
            mapped = " ".join(node.values("mappedip"))
            ported = node.get("portforward") == "enable"
            external_port, local_port = (node.get("extport"), node.get("mappedport")) if ported else ("", "")
            interface = node.get("extintf", ANY)
            sources = node.values("src-filter")
            source_set = union_of(parse_address(s) or FuzzySet.unresolved(s) for s in sources) if sources else FuzzySet.everything()
            kind = node.get("type", "static-nat")
            result.append(
                Forward(
                    id=node.name,
                    node=node,
                    interface=interface,
                    interfaces=self._expand([interface]),
                    protocols=frozenset({node.get("protocol", "tcp")}) if ported else ALL_PROTOCOLS,
                    source=",".join(sources) or ANY,
                    source_set=source_set,
                    external=node.get("extip"),
                    external_set=self._external(node) or FuzzySet.unresolved("the external address of %s" % node.name),
                    external_port=external_port,
                    external_ports=(parse_ports(external_port) or FuzzySet.unresolved(external_port, ALL_PORTS))
                    if ported
                    else FuzzySet.everything(ALL_PORTS),
                    target=mapped,
                    target_set=(parse_address(mapped) if kind == "static-nat" else None) or FuzzySet.unresolved("the target of %s" % node.name),
                    local_port=local_port,
                    local_ports=(parse_ports(local_port or external_port) or FuzzySet.unresolved(local_port, ALL_PORTS))
                    if ported
                    else FuzzySet((), (), ALL_PORTS),
                    enabled=node.get("status", "enable") == "enable",
                    description=node.get("comment") or node.name,
                    used=False,
                )
            )
        return result


def parse_fortigate(path: str, vdom: str = "") -> FortiConfig:
    return parse_fortios(path, vdom)


def build(config: FortiConfig) -> Firewall:
    return FortigateAdapter(config).build()
