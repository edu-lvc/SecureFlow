"""Random edit requests for a firewall configuration, for the parity tests."""

import hashlib
import json

KINDS = ["add_rule"] * 5 + ["update_rule"] * 4 + ["enable_rule", "disable_rule", "delete_rule", "delete_rule", "move_rule", "move_rule", "move_rule"] + [
    "add_alias", "add_alias", "update_alias", "update_alias", "delete_alias", "add_forward", "add_forward", "add_forward", "update_forward", "update_forward",
    "enable_forward", "disable_forward", "delete_forward", "set", "set", "set", "set"]


def vdoms_of(text):
    """VDOMs of a backup, or none for a file that cannot be read."""
    from secureflow_gate.firewall.fortios import list_vdoms

    try:
        return list_vdoms(text.encode("utf-8")) if "config vdom" in text else []
    except Exception:  # noqa: BLE001
        return []


def _load(path, text, vdom):
    from secureflow_gate.firewall import load_firewall

    path.write_bytes(text.encode("utf-8"))
    try:
        return load_firewall(str(path), "auto", vdom)
    except Exception:  # noqa: BLE001 - the case then compares how both programs reject it
        return None


class Requests:
    """Builds requests whose names mostly exist in the configuration."""

    def __init__(self, rng, path, text):
        names = vdoms_of(text)
        self.vdom = rng.choice(names) if len(names) > 1 else ""
        self.rng, self.text, self.model = rng, text, _load(path, text, self.vdom)
        self.forti = "config-version" in text or "config system" in text
        model = self.model
        self.interfaces = [i.name for i in model.interfaces] if model else ["lan"]
        self.groups = list(model.groups) if model else []
        self.rules = [r.id for r in model.rules] if model else []
        self.forwards = [f.id for f in model.forwards] if model else []
        self.aliases = {a.name: a.kind for a in model.aliases.values()} if model else {}
        self.added = []

    def pick(self, good, bad=(), chance=0.03):
        pool = list(good)
        return self.rng.choice(list(bad)) if bad and (not pool or self.rng.random() < chance) else self.rng.choice(pool or ["none"])

    def address(self, version="ipv4"):
        names = [n for n, kind in self.aliases.items() if kind not in ("port", "service")]
        literal = ["10.0.0.5", "192.168.1.0/24", "192.168.2.7", "10.0.0.0/8", "203.0.113.9"] if version != "ipv6" else ["2001:db8::1", "2001:db8::/32"]
        if self.forti:
            # Objects of the same IP version most of the time.
            stores = {a.name for a in self.model.aliases.values() if a.store.endswith("6") == (version == "ipv6")} if self.model else set()
            names = [n for n in names if n in stores] or names
        good = ["any"] * 4 + literal + names * 2 + self.interfaces + ["!" + x for x in literal[:2] + names[:1]] * (version != "ipv6" or not self.forti)
        good += [] if self.forti else ["firewall", "(self)", "lanip", "wanip"]
        return self.pick(good, ["!any", "missing", "10.0.0.1-10.0.0.9", "300.1.1.1", "", 5, None, "ports", "web", " any ", "10.0.0.5/33", "firewall"])

    def port(self, alias=True):
        names = [n for n, kind in self.aliases.items() if kind in ("port", "service")] if alias else []
        return self.pick([443, "443", 22, "80-90", 3389, "8443", "8000:8010", 53] + names, ["any", 0, 70000, "x", "", True, "90-80", 4.5, "1-65535"])

    def interface(self, several=True):
        good = self.interfaces * 2 + self.groups + ([",".join(self.rng.sample(self.interfaces, 2))] if several and len(self.interfaces) > 1 else [])
        return self.pick(good, ["any", "nothing", "", "lan,lan", "LAN", 3])

    def rule(self, partial=False):
        rng = self.rng
        version = "ipv4" if rng.random() < (0.7 if self.forti else 0.85) else rng.choice(("ipv6", "both"))
        protocol = self.pick(["tcp"] * 4 + ["udp", "tcp/udp", "any", "icmp", "TCP"], ["ospf", 4, ""])
        rule = {"action": self.pick(["pass", "pass", "block"] + ([] if self.forti else ["reject"]), ["PASS", "deny", None, "reject"]),
                "interface": self.interface(), "source": self.address(version), "destination": self.address(version), "protocol": protocol}
        if self.forti:
            rule["to_interface"] = self.interface()
        if version != "ipv4":
            rule["ip_version"] = version
        if protocol in ("tcp", "udp", "tcp/udp", "TCP") and rng.random() < 0.8 or rng.random() < 0.02:
            rule["port"] = self.port()
        for key, value in (("log", rng.random() < 0.8), ("enabled", rng.random() < 0.7), ("direction", self.pick(["in", "in", "out", "any"], ["x"])),
                           ("description", self.pick(["Rule <a> & \"b\"", "Caf\u00e9", "", "  spaced  ", "it's", "back\\slash"], ["a\nb", "x" * 300, "\u2028", 7]))):
            if rng.random() < 0.4:
                rule[key] = value
        if self.forti or rng.random() < 0.02:
            for key, value in (("nat", self.pick([True, False], ["yes", None])), ("ips_sensor", self.pick(["edge", "default", "high_security", ""], ["missing", 4]))):
                if rng.random() < 0.25:
                    rule[key] = value
        if partial and self.forti and rng.random() < 0.9:
            rule.pop("ip_version", None)
        if partial:
            rule = {k: rule[k] for k in rng.sample(sorted(rule), min(len(rule), rng.choice((1, 1, 2, 3))))}
        if rng.random() < 0.02:
            rule["extra"] = 1
        if rng.random() < 0.02 and rule:
            rule.pop(rng.choice(sorted(rule)))
        return rule

    def forward(self, partial=False):
        rng = self.rng
        hosts = [n for n, kind in self.aliases.items() if kind == "address"] if not self.forti else []
        forward = {"interface": self.interface(False), "protocol": self.pick(["tcp", "tcp", "udp"] + ([] if self.forti else ["tcp/udp"]), ["any", "icmp", "tcp/udp"]),
                   "source": self.address(), "external_port": self.port(), "target": self.pick(["192.168.1.10", "10.0.0.5"] + hosts, ["10.0.0.0/8", "any", "x", ""])}
        if self.forti and not partial:
            forward["to_interface"] = self.interface()
        for key, value in (("local_port", self.port()), ("external", self.pick(["203.0.113.9"] + ([] if self.forti else ["wanip", "any"]), ["x", "lan"])),
                           ("enabled", rng.random() < 0.7), ("description", self.pick(["nat <1>", ""], [None]))):
            if rng.random() < 0.4:
                forward[key] = value
        if not partial or rng.random() < 0.03:
            if rng.random() < 0.3:
                forward["filter_rule"] = rng.random() < 0.6
            if self.forti and rng.random() < 0.6 or rng.random() < 0.02:
                forward["name"] = self.name()
        if partial:
            forward = {k: forward[k] for k in rng.sample(sorted(forward), rng.choice((1, 1, 2, 3)))}
        return forward

    def name(self):
        name = self.pick(["new%d" % self.rng.randrange(9), "Mail_%d" % self.rng.randrange(9), "zone x"[: 6 if self.forti else 4]],
                         ["any", "lan", "wan", "bad name!", "", "servers", "-x", "x" * 40, 4])
        return name

    def values(self, kind):
        names = [n for n, k in self.aliases.items() if (k in ("port", "service")) == (kind == "port")]
        pool = {"port": ["80", "443", "8000-8010", "22", "9000:9001"], "host": ["10.0.0.5", "192.168.1.9", "a.example.org", "2001:db8::5"]}.get(
            kind, ["10.0.0.0/8", "192.168.1.0/24", "10.9.0.0/16", "2001:db8::/32"])
        if kind == "network" and self.forti and self.rng.random() < 0.3:
            pool = ["2001:db8:7::/48", "2001:db8:1::10/128", "fd00::/8", "2001:db8:1::/64"]
        bad = ["x y", "10.0.0.0/8", "80", "", 4, "-", "10.0.0.1-10.0.0.4", "a.b", "missing"]
        result = [self.pick(pool + names[:2], bad, 0.05) for _ in range(self.rng.choice((1, 2, 3)))]
        result = result if self.rng.random() < 0.1 else [v for i, v in enumerate(result) if v not in result[:i]]
        return self.pick([result], [[], "x", None, {}], 0.02)

    def position(self):
        return self.pick(["first", "last"] + [{side: self.pick(self.rules, ["nope"])} for side in ("before", "after")] * 2,
                         [None, "middle", {}, {"before": 4}, {"at": "x"}, {"before": "a", "after": "b"}, {"before": ""}])

    def operation(self):
        rng = self.rng
        kind = rng.choice(KINDS)
        op = {"op": kind}
        if kind == "set":
            op.update(self.setting())
        elif kind.endswith("_alias"):
            if kind == "add_alias":
                op.update(name=self.name(), type=self.pick(["host", "network", "port"], ["HOST", "url", 4]))
                op["values"] = self.values(str(op["type"]).lower())
                if isinstance(op["name"], str) and self.model is not None and rng.random() < 0.7:
                    self.aliases[op["name"]] = "port" if op["type"] == "port" else "address"
            else:
                op["name"] = self.pick(self.aliases, ["missing", "", 4])
                if kind == "update_alias" and rng.random() < 0.9:
                    op["values"] = self.values("port" if self.aliases.get(op["name"]) in ("port", "service") else rng.choice(("host", "network")))
            if kind != "delete_alias" and rng.random() < 0.4:
                op["description"] = self.pick(["Text & more", "", "\u00f1"], ["a\tb", 4])
        elif kind == "add_forward":
            op["forward"] = self.forward()
        elif kind == "add_rule":
            op["rule"] = self.rule()
            if rng.random() < 0.6:
                op["position"] = self.position()
        else:
            op["id"] = self.pick(self.rules if kind.endswith("rule") else self.forwards, ["nope", "", 5, "1"])
            if kind == "move_rule":
                op["position"] = self.position()
            elif kind == "update_rule":
                op["set"] = self.rule(True)
            elif kind == "update_forward":
                op["set"] = self.forward(True)
        if rng.random() < 0.01:
            op["odd"] = 1
        return op

    def setting(self):
        rng = self.rng
        name = self.pick(["webgui.protocol", "webgui.port", "ssh.enabled", "ssh.port", "ntp.servers", "syslog.servers"] + ["interface.management"] * (4 if self.forti else 0),
                         ["interface.management", "x", 4, "ntp"])
        value = {
            "webgui.protocol": lambda: self.pick(["https", "http"], ["HTTPS", "ftp", 1]),
            "webgui.port": lambda: self.port(False), "ssh.port": lambda: self.port(False), "ssh.enabled": lambda: self.pick([True, False], ["yes", 1]),
            "ntp.servers": lambda: self.pick([["0.pool.ntp.org"], ["10.0.0.1", "10.0.0.2"], ["a", "b", "c", "d"]], [[], "x", ["a b"], ["a", "a"], ["a_b"]]),
            "syslog.servers": lambda: self.pick([["10.0.0.9"], ["10.0.0.9", "log.example.org"], ["10.0.0.9:5140"]], [[], ["a", "b", "c", "d", "e"], ["x\n"]]),
        }.get(name, lambda: self.pick([["https", "ping"], ["ssh"], [], ["https"]], [["telnet", "x y"], ["nothing"], None]))()
        op = {"setting": name, "value": value}
        if (name == "interface.management") != (rng.random() < 0.02):
            op["interface"] = self.interface(False)
        return op

    def expectations(self):
        ends = self.interfaces + ["internet", "firewall", "10.0.0.5", "192.168.1.10"] + ["2001:db8:1::10", "2600::1"] * (self.forti and self.rng.random() < 0.3)
        return [{"from": self.pick(ends, ["nowhere", 4], 0.02), "to": self.pick(ends, ["x"], 0.02), "protocol": "tcp", "port": self.pick([443, 22, 80, 3389], ["1", 0, None]),
                 "expect": self.pick(["pass", "block"], ["maybe"], 0.02)} for _ in range(self.rng.choice((1, 2)))]

    def request(self):
        rng = self.rng
        request = {"schema_version": "secureflow.firewall.edit/v1", "config_sha256": hashlib.sha256(self.text.encode("utf-8")).hexdigest(),
                   "operations": [self.operation() for _ in range(rng.choice((1, 1, 1, 2, 3, 5)))]}
        if self.vdom and rng.random() < 0.97 or rng.random() < 0.01:
            request["vdom"] = self.pick([self.vdom], ["nothing", 4, ""])
        if rng.random() < 0.3:
            request["reason"] = self.pick(["because"], [4, "x" * 1001])
        if rng.random() < 0.25:
            request["expect"] = self.expectations()
        if rng.random() < 0.02:
            request[rng.choice(("schema_version", "config_sha256", "operations", "other", "expect"))] = rng.choice(("x", [], None))
        return json.dumps(request, ensure_ascii=rng.random() < 0.5)
