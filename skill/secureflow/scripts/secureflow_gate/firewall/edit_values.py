"""Validation of the values an edit may write.

An edit request usually comes from an AI agent, so nothing in it is trusted: every field is
checked against a closed grammar and against the objects that exist in the configuration.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .ir import ANY, BLOCK, PASS, REJECT, Firewall
from .model import FirewallError
from .sets import DYNAMIC, parse_address, parse_ports


class EditError(FirewallError):
    """The request is invalid or unsafe. Nothing was written."""


ACTIONS = (PASS, BLOCK, REJECT)
PROTOCOLS = (ANY, "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "sctp", "igmp")
WITH_PORTS = ("tcp", "udp", "tcp/udp", "sctp")
VERSIONS = ("ipv4", "ipv6", "both")
RULE_FIELDS = (
    "action", "interface", "to_interface", "direction", "ip_version", "protocol", "source", "destination", "port",
    "log", "enabled", "description", "nat", "ips_sensor",
)
FORWARD_FIELDS = (
    "name", "interface", "to_interface", "protocol", "source", "external", "external_port", "target", "local_port",
    "description", "enabled", "filter_rule",
)
# Sensors that FortiOS ships; exports may leave them out.
_FACTORY_SENSORS = ("default", "all_default", "all_default_pass", "protect_client", "protect_http_server", "protect_email_server", "high_security")
ALIAS_TYPES = ("host", "network", "port")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff\ufffe\uffff]")
_FQDN = re.compile(r"^(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
_PF_ALIAS = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,30}$")
_FORTI_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,34}$")
_RESERVED = {
    ANY, "all", "none", "self", "firewall", "internet", "tcp", "udp", "icmp", "pass", "block", "match", "in", "out", "on", "from",
    "to", "port", "table", "rdr", "nat", "quick", "log", "proto", "inet", "inet6", "http", "https", "ssh", "ftp", "smtp", "domain",
}


def short_hash(*parts: Any) -> str:
    return hashlib.sha256("\x1f".join(str(part) for part in parts).encode("utf-8")).hexdigest()


def text_value(value: Any, name: str, limit: int = 255) -> str:
    if not isinstance(value, str):
        raise EditError("%s must be a string." % name)
    if _CONTROL.search(value):
        raise EditError("%s contains control characters." % name)
    if len(value) > limit:
        raise EditError("%s is longer than %d characters." % (name, limit))
    return value.strip()


def bool_value(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise EditError("%s must be true or false." % name)
    return value


def list_value(value: Any, name: str) -> List[str]:
    if not isinstance(value, list) or not value or len(value) > 5000:
        raise EditError("%s must be a non-empty list of strings." % name)
    result = [text_value(item, name) for item in value]
    if any(not item or re.search(r"\s", item) for item in result):
        raise EditError("%s must hold one value per entry, without spaces." % name)
    if len(set(result)) != len(result):
        raise EditError("%s contains the same value twice." % name)
    return result


def known_fields(data: Any, allowed: Sequence[str], where: str) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise EditError("%s must be an object." % where)
    unknown = sorted(str(key) for key in set(data) - set(allowed))
    if unknown:
        raise EditError("%s has unknown fields: %s. Allowed: %s." % (where, ", ".join(unknown), ", ".join(allowed)))
    return dict(data)


class Values:
    """Checks values against one configuration."""

    def __init__(self, model: Firewall) -> None:
        self.model = model
        self.forti = model.vendor == "fortigate"

    # --- names -----------------------------------------------------------------------

    def interface(self, value: Any, name: str, several: bool = True) -> str:
        parts = [part.strip() for part in text_value(value, name).split(",")]
        if len(parts) > 1 and not several:
            raise EditError("%s must name one interface." % name)
        result = []
        for part in parts:
            item = self.model.interface(part) if part else None
            if item is not None:
                result.append(item.name)
            elif part in self.model.groups or part.lower() in self.model.groups:
                result.append(part if part in self.model.groups else part.lower())
            elif part.lower() == ANY and self.forti:
                result.append(ANY)
            else:
                raise EditError(
                    '%s: "%s" is not an interface. Available: %s.'
                    % (name, part, ", ".join([i.name for i in self.model.interfaces] + list(self.model.groups)))
                )
        if len(set(result)) != len(result):
            raise EditError("%s names an interface twice." % name)
        return ",".join(result)

    def address(self, value: Any, name: str, version: str = "ipv4") -> str:
        """Return the canonical spec: ``any``, an object or interface name, or a literal address."""
        text = text_value(value, name)
        negated = text.startswith("!")
        body = text[1:].strip() if negated else text
        lowered = body.lower()
        prefix = "!" if negated else ""
        if lowered == ANY:
            if negated:
                raise EditError('%s: "!any" matches nothing.' % name)
            return ANY
        if lowered in ("firewall", "(self)"):
            if self.forti:
                raise EditError(
                    "%s: FortiGate policies do not control access to the unit itself; use the interface.management setting." % name
                )
            return prefix + "(self)"
        if body in self.model.aliases:
            alias = self.model.aliases[body]
            if alias.kind in ("port", "service"):
                raise EditError('%s: "%s" holds ports, not addresses.' % (name, body))
            return prefix + body
        if any(forward.id == body for forward in self.model.forwards) and self.forti and not negated:
            return body
        if not self.forti and lowered.endswith("ip") and self.model.interface(lowered[:-2]) is not None:
            return prefix + lowered
        item = self.model.interface(body)
        if item is not None:
            return prefix + item.name
        self.literal(body, name, version)
        return prefix + body

    def literal(self, text: str, name: str, version: str = "ipv4", host: bool = False) -> str:
        parsed = parse_address(text) if "-" not in text else None
        if parsed is None:
            raise EditError(
                '%s: "%s" is not "any", an interface, an existing alias or an IP address or network.' % (name, text)
                if not host
                else '%s: "%s" is not an IP address.' % (name, text)
            )
        space, low, high = parsed.certain[0]
        if host and low != high:
            raise EditError("%s must be a single IP address." % name)
        if version == "both":
            raise EditError('%s: a literal address needs ip_version "ipv4" or "ipv6".' % name)
        if (space == 6) != (version == "ipv6"):
            raise EditError("%s: %s is an IPv%d address but the rule is for %s." % (name, text, space, version))
        return text

    def port(self, value: Any, name: str) -> str:
        """``any``, a number, a range ``a-b`` or a port alias. Numbers may be JSON integers."""
        if isinstance(value, int) and not isinstance(value, bool):
            value = str(value)
        text = text_value(value, name)
        if text.lower() == ANY:
            return ""
        alias = self.model.aliases.get(text)
        if alias is not None and alias.kind in ("port", "service"):
            return text
        parsed = parse_ports(text)
        if parsed is None or parsed.certain[0][1] == 0:
            raise EditError('%s: "%s" is not a port from 1 to 65535, a range or a port alias.' % (name, text))
        low, high = parsed.certain[0][1:]
        return str(low) if low == high else "%d-%d" % (low, high)

    @staticmethod
    def choice(value: Any, name: str, options: Sequence[str]) -> str:
        if not isinstance(value, str) or value.lower() not in options:
            raise EditError("%s: %r is not valid. Use one of: %s." % (name, value, ", ".join(options)))
        return value.lower()

    # --- composite values --------------------------------------------------------------

    def rule(self, data: Any, base: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Validate a rule. With ``base`` only the given fields are checked and returned."""
        fields = known_fields(data, RULE_FIELDS, "rule")
        if base is None:
            required = ("action", "interface", "source", "destination", "protocol") + (("to_interface",) if self.forti else ())
            missing = [key for key in required if key not in fields]
            if missing:
                raise EditError("rule is missing: %s." % ", ".join(missing))
        elif not fields:
            raise EditError("set must name at least one field to change.")
        if "to_interface" in fields and not self.forti:
            raise EditError("to_interface only exists on FortiGate. Use destination.")
        current = {"ip_version": "ipv4", "direction": "in", "port": "", "log": False, "enabled": True, "description": ""}
        current.update(base or {})
        result: Dict[str, Any] = {}
        if "ip_version" in fields:
            result["ip_version"] = self.choice(fields["ip_version"], "ip_version", VERSIONS)
        version = result.get("ip_version", current["ip_version"])
        if self.forti and base is not None and "ip_version" in fields:
            raise EditError("ip_version of an existing FortiGate policy cannot be changed. Add a policy instead.")
        if not self.forti and {"nat", "ips_sensor"} & set(fields):
            raise EditError("nat and ips_sensor only exist on FortiGate.")
        if "action" in fields:
            result["action"] = self.choice(fields["action"], "action", ACTIONS)
            if self.forti and result["action"] == REJECT:
                raise EditError("FortiGate has no reject action; use block.")
        if "protocol" in fields:
            result["protocol"] = self.choice(fields["protocol"], "protocol", PROTOCOLS)
        if "direction" in fields:
            result["direction"] = self.choice(fields["direction"], "direction", ("in", "out", ANY))
        for key in ("interface", "to_interface"):
            if key in fields:
                result[key] = self.interface(fields[key], key)
        for key in ("source", "destination"):
            if key in fields:
                result[key] = self.address(fields[key], key, version)
        if "port" in fields:
            result["port"] = self.port(fields["port"], "port")
        for key in ("log", "enabled", "nat"):
            if key in fields:
                result[key] = bool_value(fields[key], key)
        if "description" in fields:
            result["description"] = text_value(fields["description"], "description")
        if "ips_sensor" in fields:
            result["ips_sensor"] = self.sensor(fields["ips_sensor"])
        merged = {**current, **result}
        if merged["port"] and ("port" in fields or "protocol" in fields) and merged["protocol"] not in WITH_PORTS:
            raise EditError('A port needs protocol tcp, udp, tcp/udp or sctp, not "%s".' % merged["protocol"])
        if base is not None and "ip_version" in fields:
            for key in ("source", "destination"):
                self.address(merged[key], key, version)
        return merged if base is None else result

    def sensor(self, value: Any) -> str:
        name = text_value(value, "ips_sensor")
        known = [entry.name for entry in self.model.config.entries("ips sensor")] + list(_FACTORY_SENSORS)
        if name and name not in known:
            raise EditError('ips_sensor: no sensor "%s". Available: %s.' % (name, ", ".join(dict.fromkeys(known))))
        return name

    def forward(self, data: Any, base: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        fields = known_fields(data, FORWARD_FIELDS, "forward")
        if base is None:
            required = ("interface", "protocol", "source", "external_port", "target") + (("to_interface",) if self.forti else ())
            missing = [key for key in required if key not in fields]
            if missing:
                raise EditError("forward is missing: %s." % ", ".join(missing))
        elif not fields:
            raise EditError("set must name at least one field to change.")
        else:
            fixed = sorted(set(fields) & {"name", "filter_rule", "to_interface"})
            if fixed:
                raise EditError("%s cannot be changed on an existing port forward." % ", ".join(fixed))
        if not self.forti and set(fields) & {"name", "to_interface"}:
            raise EditError("name and to_interface only exist on FortiGate.")
        result: Dict[str, Any] = {}
        if "interface" in fields:
            result["interface"] = self.interface(fields["interface"], "interface", several=False)
        if "to_interface" in fields:
            result["to_interface"] = self.interface(fields["to_interface"], "to_interface")
        if "protocol" in fields:
            result["protocol"] = self.choice(fields["protocol"], "protocol", ("tcp", "udp") + (() if self.forti else ("tcp/udp",)))
        for key in ("source", "external"):
            if key in fields:
                result[key] = self.address(fields[key], key)
        for key in ("external_port", "local_port"):
            if key in fields:
                result[key] = self.port(fields[key], key)
                if not result[key] and key == "external_port":
                    raise EditError("external_port must name the published port.")
        if "target" in fields:
            text = text_value(fields["target"], "target")
            alias = self.model.aliases.get(text)
            result["target"] = text if alias is not None and alias.kind == "address" and not self.forti else self.literal(text, "target", host=True)
        for key in ("enabled", "filter_rule"):
            if key in fields:
                result[key] = bool_value(fields[key], key)
        if "description" in fields:
            result["description"] = text_value(fields["description"], "description")
        if "name" in fields:
            result["name"] = self.object_name(fields["name"])
        if base is None:
            result = {
                "local_port": result["external_port"], "enabled": True, "filter_rule": True, "description": "", **result,
            }
        return result

    def object_name(self, value: Any) -> str:
        name = text_value(value, "name")
        pattern = _FORTI_NAME if self.forti else _PF_ALIAS
        if not pattern.match(name):
            raise EditError('"%s" is not a valid object name.' % name)
        if name.lower() in _RESERVED or self.model.interface(name) is not None or name in self.model.groups:
            raise EditError('"%s" is a reserved or interface name.' % name)
        if any(existing.lower() == name.lower() for existing in self.model.aliases) or any(f.id == name for f in self.model.forwards):
            raise EditError('An object named "%s" already exists.' % name)
        return name

    def alias_values(self, value: Any, kind: str, owner: str) -> List[str]:
        values = list_value(value, "values")
        for item in values:
            alias = self.model.aliases.get(item)
            if item == owner:
                raise EditError('Alias "%s" cannot contain itself.' % owner)
            if kind == "port":
                if (alias is None or alias.kind not in ("port", "service")) and not self.port(item, "values"):
                    raise EditError("An alias cannot hold any port.")
            elif alias is not None:
                if alias.kind == "address" and self._contains(item, owner):
                    raise EditError('Alias "%s" already contains "%s".' % (item, owner))
                if alias.kind in ("port", "service"):
                    raise EditError('"%s" holds ports, not addresses.' % item)
            elif not (kind == "host" and _FQDN.match(item)):
                parsed = parse_address(item)
                if parsed is None or (kind == "network" and "-" in item and self.forti):
                    raise EditError('values: "%s" is not an address, a network or an existing alias.' % item)
                if kind == "host" and "/" in item and parsed.certain[0][1] != parsed.certain[0][2]:
                    raise EditError('values: "%s" is a network; use an alias of type network.' % item)
        return values

    def _contains(self, name: str, owner: str, seen: Tuple[str, ...] = ()) -> bool:
        alias = self.model.aliases.get(name)
        if alias is None or name in seen:
            return False
        return owner in alias.values or any(self._contains(value, owner, seen + (name,)) for value in alias.values)


def has_static_address(model: Firewall, name: str) -> bool:
    item = model.interface(name)
    return item is not None and any(space != DYNAMIC for space, _, _ in item.ip_set.certain)
