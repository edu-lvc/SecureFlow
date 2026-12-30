"""Firewall security analysis on the vendor-neutral model.

The checks read :class:`~.ir.Firewall` only.  They never look at vendor XML, so a check
behaves the same for every supported product.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Sequence, Tuple

from ..model import Check, ControlOutcome, Evidence, Finding, Status
from .ir import ANY, BLOCK, MATCH, PASS, Firewall, Interface, Rule
from .model import redact_config_snippet
from .sets import DYNAMIC, FuzzySet, parse_address, union_of
from .simulate import Decision, evaluate, segment_access, shadowing_rule

_SENSITIVE_PORTS = {"22", "23", "135", "139", "445", "3389", "5900", "5800"}
_RFC1918 = union_of(parse_address(text) or FuzzySet() for text in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


@dataclass
class _AnalyzerState:
    config: Any
    findings: List[Finding] = field(default_factory=list)
    checks: List[Check] = field(default_factory=list)


def _sensitive_ports_in(*sets: FuzzySet) -> List[str]:
    return sorted((p for p in _SENSITIVE_PORTS if any(s.contains(1, int(p)) for s in sets)), key=int)


def _describe_ports(spec: str, hits: List[str]) -> str:
    return spec if spec in hits else "%s (includes %s)" % (spec, ", ".join(hits))


def _network_name(model: Firewall, rule: Rule) -> str:
    network = model.internal_destination(rule)
    return network.name if network else rule.destination


def _add_finding(
    state: _AnalyzerState,
    rule_id: str,
    control: str,
    title: str,
    severity: str,
    result: Status,
    message: str,
    remediation: str,
    evidence: Evidence,
    targets: Sequence[Any] = (),
) -> None:
    evidence.snippet = redact_config_snippet(evidence.snippet)
    finding = Finding(
        rule_id=rule_id,
        control=control,
        title=title,
        severity=severity,
        confidence="high",
        result=result,
        message=message,
        remediation=remediation,
        cwe=[],
        asvs=[],
        owasp=[],
        evidence=evidence,
        locators=[state.config.locator(element) for element in targets],
    )
    state.findings.append(finding)


def _classify_sensitive_port_rule(model: Firewall, rule: Rule) -> Tuple[str, Status, str]:
    """Classify a pass rule on a sensitive port by exposure context.

    Returns ``(severity, result, context)`` where context is one of
    ``wan-any``, ``wan-restricted``, ``internal-any-origin``,
    ``internal-broad`` or ``internal-restricted``.  Internal rules that are
    restricted to specific source networks and specific destination hosts are
    legitimate service access and must not be reported as high-severity
    exposures.

    Exposure is determined by the rule interface: only rules on a WAN
    interface (inbound from the Internet) are WAN exposures; rules on internal
    interfaces are egress/service access and are judged by their source and
    destination scope instead.
    """
    if model.faces_wan(rule):
        if rule.source_any:
            return "critical", Status.FAIL, "wan-any"
        return "high", Status.FAIL, "wan-restricted"
    if rule.source_any:
        return "high", Status.FAIL, "internal-any-origin"
    if rule.destination_any:
        return "medium", Status.UNVERIFIED, "internal-broad"
    return "low", Status.UNVERIFIED, "internal-restricted"


_SENSITIVE_RULE_COPY = {
    "wan-any": (
        "Sensitive administrative port exposed to any source",
        "A WAN rule allows any source to reach sensitive port %s.",
        "Restrict the source network and expose management ports through a VPN or bastion host only.",
    ),
    "wan-restricted": (
        "Sensitive administrative port exposed on WAN",
        "A rule on the %s interface allows %s to reach sensitive port %s.",
        "Restrict the source to a trusted management network and expose management ports through a VPN or bastion host only.",
    ),
    "internal-any-origin": (
        "Sensitive port reachable from any origin",
        "An internal rule allows any source to reach sensitive port %s.",
        "Restrict the source networks to the hosts that legitimately require this service.",
    ),
    "internal-broad": (
        "Sensitive port reachable toward any destination",
        "A rule on %s allows %s to reach sensitive port %s on any destination.",
        "Limit the destination to the specific hosts that provide this service.",
    ),
    "internal-restricted": (
        "Internal access to a sensitive service",
        "Rule on %s allows %s to reach sensitive port %s on host %s. Confirm this internal access is intentional.",
        "Document and review this internal service access, and keep the source and destination sets as small as possible.",
    ),
}


def _aggregate(findings: List[Finding], checks: List[Check], has_surface: bool) -> Status:
    if any(f.result == Status.FAIL for f in findings):
        return Status.FAIL
    if any(f.result == Status.UNVERIFIED for f in findings):
        return Status.UNVERIFIED
    if any(c.status == Status.FAIL for c in checks):
        return Status.FAIL
    if any(c.status == Status.UNVERIFIED for c in checks):
        return Status.UNVERIFIED
    if not has_surface:
        return Status.NOT_APPLICABLE
    return Status.PASS


def _management_exposure(model: Firewall, port: str) -> List[Tuple[Interface, Decision]]:
    """WAN interfaces of a per-interface management product that answer on an admin port."""
    if not port.isdigit():
        return []
    exposed = []
    for item in model.wans:
        if not item.enabled or not item.ip_set.certain:
            continue
        decision = evaluate(model, "internet", "firewall", "tcp", int(port), interface=item.name)
        if decision.forward is None and decision.verdict != BLOCK:
            exposed.append((item, decision))
    return exposed


def _wan_rules_reaching_firewall(model: Firewall, port: str) -> List[Rule]:
    """Active WAN pass rules that reach a TCP port on the firewall itself."""
    return [
        rule
        for rule in model.rules
        if rule.enabled
        and rule.action == PASS
        and model.faces_wan(rule)
        and model.reaches_firewall(rule)
        and port.isdigit()
        and any(
            (s.any_protocol or "tcp" in s.protocols) and s.ports.contains(1, int(port)) for s in rule.services
        )
    ]


def _analyze_admin_exposure(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    webgui, ssh = model.webgui, model.ssh
    present = webgui.node is not None
    port = webgui.port

    if present and webgui.protocol == "http":
        _add_finding(
            state,
            "FW-ADMIN-001",
            "admin-exposure",
            "WebGUI uses cleartext HTTP",
            "high",
            Status.FAIL,
            "The administration interface is configured to use HTTP, exposing credentials and session tokens to interception.",
            "Use HTTPS for administration and restrict access to a trusted interface.",
            config.evidence(webgui.node),
        )
    else:
        state.checks.append(
            Check(
                id="webgui-protocol",
                title="WebGUI protocol",
                status=Status.PASS,
                detail="WebGUI is configured to use HTTPS.",
                evidence=[config.evidence(webgui.node)] if present else [],
            )
        )

    for item in model.interfaces:
        if item.enabled and "telnet" in (item.management or ()):
            _add_finding(
                state,
                "FW-ADMIN-005",
                "admin-exposure",
                "Telnet administration enabled",
                "critical" if item.wan else "high",
                Status.FAIL,
                "Interface %s accepts administration over Telnet, which sends credentials in cleartext." % item.name,
                "Remove telnet from the administrative access of the interface and use SSH.",
                config.evidence(item.node),
                targets=[item.node],
            )

    for account in model.administrators:
        if account.second_factor or account.limited:
            continue
        _add_finding(
            state,
            "FW-ADMIN-006",
            "admin-exposure",
            "Administrator without second factor or trusted hosts",
            "medium",
            Status.UNVERIFIED if account.remote else Status.FAIL,
            "The administrator %s can sign in from any address with %s."
            % (account.name, "a remote account; its second factor is not visible here" if account.remote else "a password only"),
            "Enable two-factor authentication or limit the account to trusted hosts.",
            config.evidence(account.node),
            targets=[account.node],
        )
    if model.weak_admin_crypto:
        _add_finding(
            state,
            "FW-ADMIN-007",
            "admin-exposure",
            "Weak cryptography for administration",
            "medium",
            Status.FAIL,
            "Administration accepts outdated cryptography: %s." % "; ".join(model.weak_admin_crypto),
            "Enable strong-crypto and accept TLS 1.2 and TLS 1.3 only.",
            config.evidence(webgui.node),
        )

    if present and port not in ("443", "8443"):
        _add_finding(
            state,
            "FW-ADMIN-002",
            "admin-exposure",
            "WebGUI listens on a non-standard port",
            "low",
            Status.UNVERIFIED,
            "The WebGUI port (%s) is not the standard HTTPS port. Verify that this is intentional and documented." % port,
            "Consider using port 443 or 8443 for the WebGUI unless a compensating control exists.",
            config.evidence(webgui.node),
        )

    if model.interface_management:
        for service, rule_id, label in ((webgui, "FW-ADMIN-004", "WebGUI"), (ssh, "FW-ADMIN-003", "SSH")):
            for item, decision in _management_exposure(model, service.port) if service.enabled else []:
                certain = decision.certain
                _add_finding(
                    state,
                    rule_id,
                    "admin-exposure",
                    "%s administration reachable from WAN" % label,
                    "critical" if certain else "medium",
                    Status.FAIL if certain else Status.UNVERIFIED,
                    "WAN interface %s accepts %s administration on port %s%s."
                    % (item.name, label, service.port, " from any source" if certain else "; the allowed sources could not be evaluated"),
                    "Remove the service from the administrative access of the interface and administer through a VPN or an internal network.",
                    config.evidence(item.node),
                    targets=[item.node],
                )
        if not any(f.rule_id in ("FW-ADMIN-003", "FW-ADMIN-004") for f in state.findings):
            state.checks.append(
                Check(
                    id="management-wan-access",
                    title="Management access on WAN",
                    status=Status.PASS if model.wans else Status.UNVERIFIED,
                    detail="No WAN interface accepts WebGUI or SSH administration from the Internet."
                    if model.wans
                    else "No WAN interface could be identified, so exposure cannot be decided.",
                )
            )
        status = _aggregate(state.findings, state.checks, True)
        reason = _reason_for_status(status, "administrative services", state.findings)
        return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)

    for rule in _wan_rules_reaching_firewall(model, port) if present else []:
        _add_finding(
            state,
            "FW-ADMIN-004",
            "admin-exposure",
            "WebGUI reachable from WAN",
            "critical" if rule.source_any else "high",
            Status.FAIL,
            "A WAN rule allows %s to reach the WebGUI port %s on the firewall." % (rule.source or "a source", port),
            "Disable the rule and administer the firewall from a management network or VPN.",
            config.evidence(rule.node),
            targets=[rule.node],
        )

    if ssh.enabled:
        wan_allow = _wan_rules_reaching_firewall(model, ssh.port)
        if wan_allow:
            _add_finding(
                state,
                "FW-ADMIN-003",
                "admin-exposure",
                "SSH administrative access allowed from WAN",
                "critical",
                Status.FAIL,
                "A firewall rule permits SSH access on the WAN interface.",
                "Remove the WAN SSH rule or restrict SSH to a trusted management network / VPN.",
                config.evidence(ssh.node),
                targets=[rule.node for rule in wan_allow],
            )
        else:
            state.checks.append(
                Check(
                    id="ssh-wan-access",
                    title="SSH WAN access",
                    status=Status.UNVERIFIED,
                    detail="SSH is enabled but no WAN allow rule was found. Verify management access is restricted.",
                    evidence=[config.evidence(ssh.node)],
                )
            )
    else:
        state.checks.append(
            Check(
                id="ssh-enabled",
                title="SSH enabled",
                status=Status.NOT_APPLICABLE,
                detail="SSH is not enabled in the configuration.",
            )
        )

    status = _aggregate(state.findings, state.checks, present or ssh.enabled)
    reason = _reason_for_status(status, "administrative services", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _analyze_rule_permissiveness(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    rules = model.rules
    if not rules:
        return ControlOutcome(
            status=Status.NOT_APPLICABLE,
            reason="No firewall rules were found in the configuration.",
            checks=[Check(id="rules-present", title="Rules present", status=Status.NOT_APPLICABLE, detail="No filter rules.")],
        )

    permissive_wan = []
    any_to_lan = []
    sensitive_port_rules: List[Tuple[Rule, str]] = []
    unresolved_ports: List[Tuple[Rule, List[str]]] = []
    portless_wan = []
    conflicts: List[Tuple[Rule, Rule]] = []

    shadowed: List[Tuple[Rule, Rule]] = []
    groups: Dict[Tuple[str, ...], List[Rule]] = {}

    for rule in rules:
        if not rule.enabled or rule.action == MATCH:
            continue
        unrestricted = any(s.has_ports and not s.unknown and s.ports.is_everything for s in rule.services)
        on_wan = model.faces_wan(rule)
        internal = model.internal_destination(rule)
        if rule.action == PASS and on_wan and rule.source_any and unrestricted and not rule.forwards:
            if rule.destination_any:
                permissive_wan.append(rule)
            elif not (rule.protocol == ANY and internal):
                portless_wan.append(rule)
        # A FortiOS policy between two internal interfaces names its source by interface.
        crosses = rule.out_interfaces == (ANY,) or on_wan
        if rule.action == PASS and rule.source_any and rule.protocol == ANY and internal and crosses and not (
            on_wan and rule.destination_any
        ):
            any_to_lan.append(rule)
        if rule.action == PASS and not unrestricted:
            hits = _sensitive_ports_in(*(s.ports for s in rule.services if s.has_ports))
            missing = [name for s in rule.services if s.has_ports or s.unknown for name in s.unknown + s.ports.unknown]
            if hits:
                sensitive_port_rules.append((rule, _describe_ports(rule.port, hits)))
            elif missing:
                unresolved_ports.append((rule, missing))
        # Conflicts: same interface, source, destination and service but different actions.
        key = (rule.interface, ",".join(rule.out_interfaces), rule.source, rule.destination, rule.protocol, rule.port)
        same = groups.setdefault(key, [])
        conflicting = [other for other in same if other.action != rule.action]
        conflicts.extend((other, rule) for other in conflicting)
        same.append(rule)
        if not conflicting:
            first = shadowing_rule(model, rule)
            if first is not None and (first.action == PASS) != (rule.action == PASS):
                shadowed.append((first, rule))

    for first, rule in shadowed:
        blocks = rule.action != PASS
        _add_finding(
            state,
            "FW-RULE-007",
            "rule-permissiveness",
            "Block rule never takes effect" if blocks else "Allow rule never takes effect",
            "high" if blocks else "low",
            Status.FAIL if blocks else Status.UNVERIFIED,
            "Rule %s (%s) is evaluated after rule %s (%s), which already %s all of its traffic."
            % (
                rule.id,
                rule.description or "no description",
                first.id,
                first.description or "no description",
                "allows" if blocks else "blocks",
            ),
            "Move the specific rule before the general one, or remove it if it is not needed.",
            config.evidence(rule.node),
            targets=[rule.node],
        )

    for rule in permissive_wan:
        _add_finding(
            state,
            "FW-RULE-001",
            "rule-permissiveness",
            "Overly permissive WAN allow rule",
            "critical",
            Status.FAIL,
            "A WAN rule allows any source to reach any destination without a port restriction (protocol: %s)." % rule.protocol,
            "Replace with least-privilege rules that limit source networks, destination addresses and protocols/ports.",
            config.evidence(rule.node),
            targets=[rule.node],
        )

    for rule in portless_wan:
        _add_finding(
            state,
            "FW-RULE-006",
            "rule-permissiveness",
            "WAN allow rule without a port restriction",
            "high",
            Status.FAIL,
            "A WAN rule allows any source to reach every %s port on %s."
            % (rule.protocol.upper() if rule.protocol != "any" else "TCP and UDP", rule.destination or "its destination"),
            "Limit the rule to the ports of the published service and restrict the source where possible.",
            config.evidence(rule.node),
            targets=[rule.node],
        )

    for rule, missing in unresolved_ports:
        _add_finding(
            state,
            "FW-RULE-005",
            "rule-permissiveness",
            "Port alias could not be resolved",
            "medium" if model.faces_wan(rule) else "low",
            Status.UNVERIFIED,
            "The destination port uses %s, which is missing, empty or self-referencing in the export. "
            "Its exposure cannot be evaluated." % ", ".join(sorted(set(missing))),
            "Export the complete configuration, or replace the alias with explicit ports, and audit again.",
            config.evidence(rule.node),
        )

    for rule in any_to_lan:
        _add_finding(
            state,
            "FW-RULE-002",
            "rule-permissiveness",
            "Any-to-internal network allow rule",
            "high",
            Status.FAIL,
            "A rule allows any source to reach the %s network with any protocol." % _network_name(model, rule),
            "Restrict the source to specific networks and limit the destination ports.",
            config.evidence(rule.node),
            targets=[rule.node],
        )

    for rule in rules:
        if rule.enabled and rule.action == PASS and rule.inspected is False and model.faces_wan(rule):
            _add_finding(
                state,
                "FW-RULE-008",
                "rule-permissiveness",
                "Internet-facing policy without intrusion prevention",
                "medium",
                Status.UNVERIFIED,
                "Policy %s accepts traffic from the Internet and has no active intrusion prevention sensor." % rule.id,
                "Set an intrusion prevention sensor, or confirm that another system inspects this traffic.",
                config.evidence(rule.node),
                targets=[rule.node],
            )

    for rule, ports in sensitive_port_rules:
        severity, result, context = _classify_sensitive_port_rule(model, rule)
        title, message_tpl, remediation = _SENSITIVE_RULE_COPY[context]
        if context == "wan-any":
            message = message_tpl % ports
        elif context == "wan-restricted":
            message = message_tpl % (rule.interface, rule.source, ports)
        elif context == "internal-any-origin":
            message = message_tpl % ports
        elif context == "internal-broad":
            message = message_tpl % (rule.interface, rule.source, ports)
        else:
            message = message_tpl % (rule.interface, rule.source, ports, rule.destination)
        _add_finding(
            state,
            "FW-RULE-003",
            "rule-permissiveness",
            title,
            severity,
            result,
            message,
            remediation,
            config.evidence(rule.node),
            targets=[rule.node],
        )

    for rule_a, rule_b in conflicts:
        _add_finding(
            state,
            "FW-RULE-004",
            "rule-permissiveness",
            "Conflicting firewall rules",
            "medium",
            Status.UNVERIFIED,
            "Two rules match the same interface, source, destination and protocol but have different actions (%s vs %s)."
            % (rule_a.action, rule_b.action),
            "Review rule ordering and remove or consolidate conflicting rules.",
            config.evidence(rule_b.node),
        )

    if not state.findings:
        state.checks.append(
            Check(
                id="rule-permissiveness",
                title="Rule permissiveness",
                status=Status.PASS,
                detail="No overly permissive WAN rules, any-to-internal rules or sensitive-port exposures were found.",
            )
        )

    status = _aggregate(state.findings, state.checks, True)
    reason = _reason_for_status(status, "firewall rules", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _analyze_nat_security(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    forwards = [item for item in model.forwards if item.enabled and item.used and not item.excluded]
    if not forwards:
        return ControlOutcome(
            status=Status.NOT_APPLICABLE,
            reason="No port forward rules were found.",
            checks=[Check(id="nat-present", title="NAT present", status=Status.NOT_APPLICABLE, detail="No port forwards.")],
        )

    for fwd in forwards:
        # Protocols without ports (GRE, ESP) cannot reach an administrative port.
        sets = [fwd.external_ports, fwd.local_ports] if (fwd.external_port or fwd.local_port) else []
        hits = _sensitive_ports_in(*sets)
        unresolved = [name for item in sets for name in item.unknown]
        if hits:
            _add_finding(
                state,
                "FW-NAT-001",
                "nat-security",
                "Port forward to sensitive administrative port",
                "critical",
                Status.FAIL,
                "A port forward on %s maps port %s to %s:%s, which includes sensitive port %s."
                % (
                    fwd.interface or "an unspecified interface",
                    fwd.external_port or "any",
                    fwd.target,
                    fwd.local_port or fwd.external_port,
                    ", ".join(sorted(set(hits), key=int)),
                ),
                "Remove the forward or restrict it to a VPN/bastion source and use a non-administrative port.",
                config.evidence(fwd.node),
                targets=[fwd.node],
            )
        elif unresolved:
            _add_finding(
                state,
                "FW-NAT-003",
                "nat-security",
                "Port forward alias could not be resolved",
                "medium",
                Status.UNVERIFIED,
                "The port forward uses %s, which is not defined in the export." % ", ".join(sorted(set(unresolved))),
                "Export the complete configuration and audit again.",
                config.evidence(fwd.node),
            )
        elif fwd.source_any:
            _add_finding(
                state,
                "FW-NAT-002",
                "nat-security",
                "Port forward accepts any source",
                "medium",
                Status.UNVERIFIED,
                "Port forward %s -> %s:%s accepts traffic from any source." % (fwd.external_port, fwd.target, fwd.local_port),
                "Restrict the source address/network in the NAT rule or associated filter rule.",
                config.evidence(fwd.node),
            )

    if not state.findings:
        state.checks.append(
            Check(
                id="nat-security",
                title="NAT security",
                status=Status.PASS,
                detail="No port forwards to sensitive ports were found; sources are restricted or documented.",
            )
        )

    status = _aggregate(state.findings, state.checks, True)
    reason = _reason_for_status(status, "NAT rules", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _analyze_segmentation(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    segments = [item for item in model.internals if item.segment]
    lans = [item for item in model.internals if not item.segment]
    interfaces_node = model.interfaces_node if model.interfaces_node is not None else config.root
    filter_node = model.filter_node if model.filter_node is not None else config.root

    if segments:
        state.checks.append(
            Check(
                id="segmentation-present",
                title="Segmentation present",
                status=Status.PASS,
                detail="At least one DMZ or optional/VLAN interface is configured: %s."
                % ", ".join(sorted(item.name for item in segments)),
                evidence=[config.evidence(interfaces_node)],
            )
        )
    else:
        _add_finding(
            state,
            "FW-SEG-001",
            "segmentation",
            "No DMZ or VLAN segmentation",
            "medium",
            Status.UNVERIFIED,
            "Only LAN and WAN interfaces are present. Segmentation of servers or guest networks cannot be verified.",
            "Consider adding a DMZ or VLAN interface for untrusted or public-facing systems.",
            config.evidence(interfaces_node),
        )

    def _named(*words: str) -> List[Interface]:
        return [item for item in segments if any(word in (item.name + " " + item.label).lower() for word in words)]

    # The rules are followed in evaluation order: a block that comes after a broad allow
    # does not isolate anything.
    for dmz in _named("dmz"):
        for lan in lans:
            allow, block = segment_access(model, dmz, lan)
            if allow is not None:
                _add_finding(
                    state,
                    "FW-SEG-002",
                    "segmentation",
                    "DMZ can reach the LAN",
                    "high",
                    Status.UNVERIFIED,
                    "Rule %s (%s) lets DMZ interface %s reach the %s network, and no earlier rule blocks that traffic."
                    % (allow.id, allow.description or "no description", dmz.name, lan.name),
                    "Add a block rule from the DMZ to the internal network before the broad allow rule.",
                    config.evidence(allow.node),
                )
            else:
                state.checks.append(
                    Check(
                        id="dmz-to-lan-block",
                        title="DMZ to LAN block",
                        status=Status.PASS,
                        detail="Traffic from DMZ interface %s to %s is blocked %s."
                        % (dmz.name, lan.name, "by rule %s" % block.id if block else "by the default deny"),
                        evidence=[config.evidence(block.node if block else filter_node)],
                    )
                )

    guests = _named("wifi", "wi-fi", "guest", "hotspot")
    for guest in guests:
        for lan in lans:
            allow, block = segment_access(model, guest, lan)
            if allow is not None:
                _add_finding(
                    state,
                    "FW-SEG-003",
                    "segmentation",
                    "Guest/WiFi network can reach internal networks",
                    "medium",
                    Status.UNVERIFIED,
                    "Interface %s has an allow rule toward %s (%s) with no preceding block to %s. "
                    "Guest clients may reach internal hosts."
                    % (guest.name, allow.destination, allow.description or "no description", lan.name),
                    "Add an explicit block rule from %s to the %s network before broad allow rules, or restrict the "
                    "allow rules to specific external destinations." % (guest.name, lan.name),
                    config.evidence(allow.node),
                )
            else:
                state.checks.append(
                    Check(
                        id="guest-isolation",
                        title="Guest/WiFi isolation",
                        status=Status.PASS,
                        detail="Interface %s cannot reach the whole %s network: %s (rules for specific hosts may still exist)."
                        % (guest.name, lan.name, "rule %s blocks it" % block.id if block else "the default deny applies"),
                        evidence=[config.evidence(block.node if block else filter_node)],
                    )
                )

    # The purpose of the other segments is not in the file, so reachability is a question, not a pass.
    named = {item.name for item in _named("dmz") + guests}
    for segment in segments:
        if segment.name in named:
            continue
        for lan in lans:
            allow, block = segment_access(model, segment, lan)
            if allow is not None:
                _add_finding(
                    state,
                    "FW-SEG-004",
                    "segmentation",
                    "Segment can reach the LAN",
                    "medium",
                    Status.UNVERIFIED,
                    "Rule %s (%s) lets segment %s (%s) reach the %s network. The file does not say whether this is intended."
                    % (allow.id, allow.description or "no description", segment.name, segment.label or "no name", lan.name),
                    "If the segment must be isolated, add a block rule from %s to the %s network before the broad "
                    "allow rule." % (segment.name, lan.name),
                    config.evidence(allow.node),
                )
            else:
                state.checks.append(
                    Check(
                        id="segment-isolation",
                        title="Segment isolation",
                        status=Status.PASS,
                        detail="Segment %s cannot reach the whole %s network: %s (rules for specific hosts may still exist)."
                        % (segment.name, lan.name, "rule %s blocks it" % block.id if block else "the default deny applies"),
                        evidence=[config.evidence(block.node if block else filter_node)],
                    )
                )

    status = _aggregate(state.findings, state.checks, True)
    reason = _reason_for_status(status, "network segmentation", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _analyze_logging_ntp(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    syslog = model.syslog_node
    remote = ", ".join(model.syslog)

    if syslog is not None and remote:
        state.checks.append(
            Check(
                id="remote-syslog",
                title="Remote syslog configured",
                status=Status.PASS,
                detail="Syslog events are forwarded to %s." % remote,
                evidence=[config.evidence(syslog)],
            )
        )
    elif syslog is not None:
        _add_finding(
            state,
            "FW-LOG-001",
            "logging-ntp",
            "No remote syslog server configured",
            "medium",
            Status.UNVERIFIED,
            "Logs are kept locally. Centralized logging is recommended for tamper resistance and incident response.",
            "Configure a remote syslog server.",
            config.evidence(syslog),
        )
    else:
        _add_finding(
            state,
            "FW-LOG-002",
            "logging-ntp",
            "Syslog configuration not found",
            "medium",
            Status.UNVERIFIED,
            "The configuration does not contain a syslog section. Verify that logging is enabled.",
            "Add syslog configuration and a remote log collector.",
            config.evidence(config.root),
        )

    if model.ntp:
        state.checks.append(
            Check(
                id="ntp-servers",
                title="NTP servers configured",
                status=Status.PASS,
                detail="NTP servers: %s" % " ".join(model.ntp),
                evidence=[config.evidence(model.ntp_node)],
            )
        )
    elif model.ntp_node is not None:
        _add_finding(
            state,
            "FW-LOG-003",
            "logging-ntp",
            "NTP servers not configured",
            "medium",
            Status.FAIL,
            "A time sync section exists but no time servers are defined. Clock drift breaks log correlation and certificate validation.",
            "Configure reliable NTP servers.",
            config.evidence(model.ntp_node),
        )
    else:
        _add_finding(
            state,
            "FW-LOG-004",
            "logging-ntp",
            "NTP configuration not found",
            "medium",
            Status.UNVERIFIED,
            "No time synchronization configuration was found. Verify that the firewall synchronizes time.",
            "Add NTP configuration.",
            config.evidence(config.root),
        )

    status = _aggregate(state.findings, state.checks, True)
    reason = _reason_for_status(status, "logging and time sync", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _analyze_vpn_security(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    if not model.tunnels:
        if model.vpn_section:
            detail = "VPN elements exist but contain no IPsec phase1 or OpenVPN tunnel definitions."
        else:
            detail = "No VPN tunnels."
        return ControlOutcome(
            status=Status.NOT_APPLICABLE,
            reason="No IPsec or OpenVPN tunnels are configured.",
            checks=[Check(id="vpn-present", title="VPN present", status=Status.NOT_APPLICABLE, detail=detail)],
        )

    for tunnel in model.tunnels:
        if tunnel.mode == "aggressive":
            _add_finding(
                state,
                "FW-VPN-001",
                "vpn-security",
                "IPsec aggressive mode",
                "high",
                Status.FAIL,
                "IPsec phase 1 is configured in aggressive mode, which is vulnerable to offline pre-shared-key attacks.",
                "Use main mode with certificate-based authentication or migrate to IKEv2.",
                config.evidence(tunnel.node),
                targets=[tunnel.node],
            )
        elif tunnel.mode == "p2p_shared_key":
            _add_finding(
                state,
                "FW-VPN-002",
                "vpn-security",
                "OpenVPN shared-key mode",
                "medium",
                Status.UNVERIFIED,
                "OpenVPN is using a pre-shared key. Key distribution and rotation are harder than with TLS.",
                "Use OpenVPN TLS mode with certificates and unique client keys.",
                config.evidence(tunnel.node),
            )

    if not state.findings:
        tunnel_elems = [tunnel.node for tunnel in model.tunnels]
        state.checks.append(
            Check(
                id="vpn-security",
                title="VPN security",
                status=Status.PASS,
                detail="No obviously weak VPN modes were detected across %d configured tunnel(s)." % len(tunnel_elems),
                evidence=[config.evidence(elem) for elem in tunnel_elems[:5]],
            )
        )

    status = _aggregate(state.findings, state.checks, True)
    reason = _reason_for_status(status, "VPN configuration", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _analyze_interface_security(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    if model.interfaces_node is None:
        return ControlOutcome(
            status=Status.NOT_APPLICABLE,
            reason="No interfaces section found.",
            checks=[Check(id="interfaces-present", title="Interfaces present", status=Status.NOT_APPLICABLE, detail="No interfaces.")],
        )

    disabled = [item for item in model.interfaces if not item.enabled]
    for item in disabled:
        _add_finding(
            state,
            "FW-IFACE-002",
            "interface-security",
            "Interface is disabled",
            "info",
            Status.UNVERIFIED,
            "Interface %s is not enabled. Verify this is intentional." % item.name,
            "Enable the interface or remove unused configuration.",
            config.evidence(item.node),
        )

    if not disabled:
        state.checks.append(
            Check(
                id="interface-enabled",
                title="Interfaces enabled",
                status=Status.PASS,
                detail="All %d configured interface(s) are enabled." % len(model.interfaces),
                evidence=[config.evidence(model.interfaces_node)],
            )
        )

    for item in model.wans:
        if not any(space != DYNAMIC for space, _, _ in item.ip_set.certain):
            # Dynamically addressed WAN: the RFC 1918 question cannot be
            # answered from the exported configuration alone.
            state.checks.append(
                Check(
                    id="wan-address",
                    title="WAN address",
                    status=Status.UNVERIFIED,
                    detail=(
                        "The address of %s is assigned dynamically (%s); whether the runtime address is "
                        "public or private cannot be verified from the configuration." % (item.name, item.address or "unspecified")
                    ),
                    evidence=[config.evidence(item.node)],
                )
            )
        elif _RFC1918.intersects(item.ip_set):
            _add_finding(
                state,
                "FW-IFACE-001",
                "interface-security",
                "WAN interface uses RFC 1918 address",
                "low",
                Status.UNVERIFIED,
                "The address %s of %s is in a private range. This may indicate double NAT; verify the deployment context."
                % (item.address, item.name),
                "Confirm the upstream connection and document whether double NAT is intentional.",
                config.evidence(item.node),
            )
        else:
            state.checks.append(
                Check(
                    id="wan-address",
                    title="WAN address",
                    status=Status.PASS,
                    detail="%s uses a static non-private address (%s)." % (item.name, item.address),
                    evidence=[config.evidence(item.node)],
                )
            )
    if not model.wans:
        state.checks.append(
            Check(
                id="wan-address",
                title="WAN address",
                status=Status.NOT_APPLICABLE,
                detail="No WAN interface was found in the configuration.",
            )
        )

    status = _aggregate(state.findings, state.checks, True)
    reason = _reason_for_status(status, "interface configuration", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _analyze_ipv6_security(model: Firewall) -> ControlOutcome:
    config = model.config
    state = _AnalyzerState(config)
    if model.interfaces_node is None:
        return ControlOutcome(
            status=Status.NOT_APPLICABLE,
            reason="No interfaces section found.",
            checks=[Check(id="ipv6-present", title="IPv6 present", status=Status.NOT_APPLICABLE, detail="No interfaces.")],
        )

    if not any(item.ipv6 for item in model.interfaces):
        return ControlOutcome(
            status=Status.NOT_APPLICABLE,
            reason="IPv6 does not appear to be enabled on any interface.",
            checks=[Check(id="ipv6-enabled", title="IPv6 enabled", status=Status.NOT_APPLICABLE, detail="IPv6 not enabled.")],
        )

    active_ipv6_rules = [rule for rule in model.rules if rule.explicit_ipv6 and rule.enabled]
    if not active_ipv6_rules:
        filter_elem = model.filter_node
        _add_finding(
            state,
            "FW-IPV6-001",
            "ipv6-security",
            "IPv6 enabled but no active IPv6 firewall rules",
            "medium",
            Status.UNVERIFIED,
            "IPv6 is configured on at least one interface, but no active (non-disabled) IPv6-specific "
            "rules were identified. Disabled rules do not provide protection.",
            "Add explicit IPv6 block rules on WAN and review ICMPv6 handling.",
            config.evidence(filter_elem if filter_elem is not None else config.root),
        )
    else:
        state.checks.append(
            Check(
                id="ipv6-rules",
                title="IPv6 rules",
                status=Status.PASS,
                detail="IPv6 is enabled and %d active IPv6-specific rule(s) were found." % len(active_ipv6_rules),
                evidence=[config.evidence(rule.node) for rule in active_ipv6_rules[:5]],
            )
        )

    status = _aggregate(state.findings, state.checks, True)
    reason = _reason_for_status(status, "IPv6 configuration", state.findings)
    return ControlOutcome(status=status, reason=reason, checks=state.checks, findings=state.findings)


def _reason_for_status(status: Status, topic: str, findings: List[Finding]) -> str:
    subject = topic[:1].upper() + topic[1:]
    if status == Status.PASS:
        return "%s: all configured checks passed." % subject
    if status == Status.FAIL:
        return "%s: %d finding(s) failed." % (subject, sum(1 for f in findings if f.result == Status.FAIL))
    if status == Status.UNVERIFIED:
        return "%s: unresolved checks need manual review." % subject
    return "%s: not applicable to this configuration." % subject


_ANALYZERS = [
    ("admin-exposure", _analyze_admin_exposure),
    ("rule-permissiveness", _analyze_rule_permissiveness),
    ("nat-security", _analyze_nat_security),
    ("segmentation", _analyze_segmentation),
    ("logging-ntp", _analyze_logging_ntp),
    ("vpn-security", _analyze_vpn_security),
    ("interface-security", _analyze_interface_security),
    ("ipv6-security", _analyze_ipv6_security),
]


def analyze_firewall(model: Firewall) -> List[Tuple[str, ControlOutcome]]:
    return [(control_id, analyzer(model)) for control_id, analyzer in _ANALYZERS]


def control_ids() -> List[str]:
    return [control_id for control_id, _ in _ANALYZERS]
