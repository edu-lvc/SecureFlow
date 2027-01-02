"""Random firewall configurations and questions for the parity tests."""

ADDRESSES = ["any"] * 12 + ["lan", "lan", "opt1", "192.168.1.0/24", "!lan", "lan", "opt1", "wan", "wanip", "lanip", "(self)", "10.0.0.5", "10.0.0.0/24", "192.168.1.10", "192.168.2.0/24", "203.0.113.9",
             "servers", "nets", "loop", "missing", "remote", "2001:db8::1", "10.0.0.1-10.0.0.9", "0.0.0.0/0", "192.168.0.0/16", "ports", "", "ANY"]
PORTS = ["", "", "any", "443", "80", "22", "443", "80-90", "8000:8010", "web", "admin", "ssh", "https", "missing", "1-65535", "22,443", "servers", "0", "3389", "70000"]
ENDPOINTS = ["internet", "internet", "10.0.0.5", "192.168.1.10", "192.168.1.10", "192.168.2.7", "203.0.113.9", "8.8.8.8", "172.16.5.5"]
ENDPOINTS6 = ["internet", "2001:db8:1::10", "2001:db8:2::7", "2001:db8:1::25", "2001:db8:1::1", "2600::1", "fd00:5::5", "2001:db8:f::9"]
PROTOCOLS = ["tcp", "tcp", "tcp", "udp", "icmp", "esp", "sctp", "gre"]


def questions(rng, count, text=b""):
    """Random questions, most of them about interfaces that exist in the configuration."""
    text = text if isinstance(text, str) else text.decode("utf-8", "replace")
    names = [n for n in ("wan", "lan", "opt1", "opt2") if "<%s>" % n in text] + [n for n in ("wan1", "port1", "port2", "dmz") if 'edit "%s"' % n in text]
    result = []
    for _ in range(count):
        wrong = rng.random() < 0.06
        ends = ENDPOINTS6 if "ip6" in text and rng.random() < 0.4 else ENDPOINTS
        pick = lambda extra: rng.choice(["2001:db8::1", "2600::1", "nowhere", "Guests", "opt2"] if wrong else ends + names * (1 if ends is ENDPOINTS6 else 3) + extra)
        protocol = rng.choice(PROTOCOLS)
        port = rng.choice((22, 443, 443, 80, 85, 8003, 3389, 53, 65535)) if protocol in ("tcp", "udp", "sctp") or wrong else None
        result.append((pick([]), pick(["firewall"] * 4), protocol, port, rng.choice(names) if names and rng.random() < 0.2 else "", rng.random() < 0.5))
    return result


def _some(rng, chance, text):
    return text if rng.random() < chance else ""


def _side(rng, tag):
    kind = rng.randrange(12)
    port = rng.choice(PORTS) if rng.random() < 0.5 else ""
    body = "<any/>" if kind < 3 else "" if kind == 3 else "<%s>%s</%s>" % ((rng.choice(("network", "address")), rng.choice(ADDRESSES)) * 2)[:3]
    return "<%s>%s%s%s</%s>" % (tag, body, _some(rng, 0.12, rng.choice(("<not/>", "<not>1</not>", "<not>0</not>"))),
                                "<port>%s</port>" % port if port else "", tag)


def _flag(rng, tag, chance):
    return _some(rng, chance, rng.choice(("<%s/>", "<%s>1</%s>", "<%s>0</%s>", "<%s>yes</%s>")).replace("%s", tag))


def _legacy_rule(rng, number):
    interface = rng.choice(("wan", "wan", "lan", "lan", "opt1", "opt2", "INTERNAL", "wan,lan", ""))
    return "<rule%s>%s%s<type>%s</type><interface>%s</interface>%s%s%s%s%s%s%s%s%s%s</rule>" % (
        _some(rng, 0.3, ' uuid="u-%d"' % rng.randrange(20)), _some(rng, 0.5, "<tracker>%d</tracker>" % rng.randrange(1, 12)),
        _some(rng, 0.2, "<floating>yes</floating><direction>%s</direction>" % rng.choice(("in", "out", "any"))),
        rng.choice(("pass",) * 8 + ("block", "block", "reject", "match", "PASS")), interface,
        _some(rng, 0.5, "<ipprotocol>%s</ipprotocol>" % rng.choice(("inet", "inet6", "inet46"))),
        _some(rng, 0.7, "<protocol>%s</protocol>" % rng.choice(("tcp", "tcp", "udp", "tcp/udp", "icmp", "any", "esp", "TCP", "ipv6-icmp"))),
        _side(rng, "source"), _side(rng, "destination"), _flag(rng, "disabled", 0.15), _flag(rng, "log", 0.4), _flag(rng, "quick", 0.2),
        _some(rng, 0.7, "<descr>%s</descr>" % rng.choice(("Rule %d" % number, "a &amp; b", "<![CDATA[Caf\u00e9 <x>]]>", " "))),
        _some(rng, 0.08, "<sched>office</sched>"), _some(rng, 0.1, "<associated-rule-id>nat_%d</associated-rule-id>" % rng.randrange(3)))


def _mvc_rule(rng, number):
    yes = lambda tag, chance: _some(rng, chance, "<%s>%s</%s>" % (tag, rng.choice("01"), tag))
    return '<rule%s>%s%s%s<action>%s</action>%s<interface>%s</interface>%s%s%s%s%s%s%s%s<description>m%d</description>%s</rule>' % (
        _some(rng, 0.9, ' uuid="m-%d"' % rng.randrange(30)), yes("enabled", 0.6), _some(rng, 0.8, "<sequence>%d</sequence>" % rng.randrange(1, 40)),
        yes("quick", 0.4), rng.choice(("pass", "pass", "block", "reject")), yes("interfacenot", 0.1), rng.choice(("wan", "lan", "opt1", "lan,opt1", "", "INTERNAL")),
        _some(rng, 0.6, "<direction>%s</direction>" % rng.choice(("in", "out", "any"))), _some(rng, 0.7, "<ipprotocol>%s</ipprotocol>" % rng.choice(("inet", "inet6", "inet46"))),
        _some(rng, 0.7, "<protocol>%s</protocol>" % rng.choice(("TCP", "UDP", "any", "ICMP", "TCP/UDP"))),
        "<source_net>%s</source_net>" % rng.choice(ADDRESSES), yes("source_not", 0.2), "<destination_net>%s</destination_net>" % rng.choice(ADDRESSES),
        yes("destination_not", 0.2), _some(rng, 0.5, "<destination_port>%s</destination_port>" % rng.choice(PORTS)), number, yes("log", 0.4))


def _forward(rng, number):
    return "<rule%s><interface>%s</interface>%s%s%s<target>%s</target>%s%s<descr>nat %d</descr>%s%s%s</rule>" % (
        _some(rng, 0.4, ' uuid="n-%d"' % rng.randrange(9)), rng.choice(("wan", "wan", "lan", "INTERNAL", "")),
        _some(rng, 0.8, "<protocol>%s</protocol>" % rng.choice(("tcp", "udp", "tcp/udp", "gre"))), _side(rng, "source"), _side(rng, "destination"),
        rng.choice(("192.168.1.10", "servers", "10.0.0.5", "missing", "")), _some(rng, 0.8, "<local-port>%s</local-port>" % rng.choice(PORTS)),
        _some(rng, 0.3, "<associated-rule-id>%s</associated-rule-id>" % rng.choice(("pass", "nat_1", ""))), number, _flag(rng, "disabled", 0.1),
        _flag(rng, "nordr", 0.08), _some(rng, 0.3, "<sequence>%d</sequence>" % rng.randrange(9)))


def _interfaces(rng):
    result = ""
    for name in ["wan", "lan", "opt1", "opt2"][:rng.randrange(1, 5)] if rng.random() < 0.95 else []:
        address = {"wan": ("dhcp", "203.0.113.9", "pppoe", "10.9.9.9", ""), "lan": ("192.168.1.1",), "opt1": ("192.168.2.1", "10.0.0.1"), "opt2": ("dhcp", "172.16.5.1", "")}[name]
        result += "<%s>%s<ipaddr>%s</ipaddr><subnet>%s</subnet><descr>%s</descr>%s%s%s</%s>" % (
            name, _flag(rng, "enable", 0.9), rng.choice(address), rng.choice(("24", "24", "16", "30", "32", "")), rng.choice(("DMZ", "Guests", "LAN", "Wifi", "x")),
            _some(rng, 0.25, "<ipaddrv6>%s</ipaddrv6><subnetv6>64</subnetv6>" % rng.choice(("2001:db8::5", "dhcp6", "none", "track6"))),
            _some(rng, 0.15, "<gateway>GW</gateway>"), _flag(rng, "blockpriv", 0.3), name)
    return "<interfaces>%s</interfaces>" % result if result or rng.random() < 0.5 else ""


ALIASES = [("servers", "host", "192.168.1.10 10.0.0.5"), ("nets", "network", "10.0.0.0/8 !10.1.0.0/16 servers"), ("loop", "host", "loop 10.0.0.1"),
           ("web", "port", "80 443"), ("admin", "port", "22 3389:3390 web"), ("remote", "urltable", "https://example.org/list"), ("fq", "host", "a.example.org")]


def pf_config(rng):
    vendor = rng.choice(("pfsense", "opnsense"))
    aliases = "".join("<alias><name>%s</name><type>%s</type><address>%s</address><descr>d</descr></alias>" % a for a in ALIASES if rng.random() < 0.8)
    system = "<system><hostname>fw</hostname><domain>example.org</domain>%s%s%s</system>" % (
        _some(rng, 0.9, "<webgui>%s%s%s</webgui>" % (_some(rng, 0.8, "<protocol>%s</protocol>" % rng.choice(("http", "https"))),
                                                      _some(rng, 0.4, "<port>%s</port>" % rng.choice(("443", "8443", "10443", "x"))), _flag(rng, "noantilockout", 0.2))),
        _some(rng, 0.6, "<ssh>%s%s%s</ssh>" % (_flag(rng, "enable", 0.6), _flag(rng, "enabled", 0.3), _some(rng, 0.4, "<port>2222</port>"))),
        _some(rng, 0.5, "<timeservers>%s</timeservers>" % rng.choice(("", "0.pool.ntp.org 1.pool.ntp.org"))))
    rules = "".join(_legacy_rule(rng, i) for i in range(rng.choice((0, 2, 6, 14))))
    parts = [system, _interfaces(rng), "<aliases>%s</aliases>" % aliases, _some(rng, 0.95, "<filter>%s</filter>" % rules),
             _some(rng, 0.5, "<nat>%s</nat>" % "".join(_forward(rng, i) for i in range(rng.randrange(6)))),
             _some(rng, 0.4, "<ifgroups><ifgroupentry><ifname>INTERNAL</ifname><members>lan opt1</members></ifgroupentry></ifgroups>"),
             _some(rng, 0.6, "<syslog>%s</syslog>" % rng.choice(("", "<remoteserver>10.0.0.9</remoteserver>", "<remoteserver/><remoteserver2>a.b</remoteserver2>"))),
             _some(rng, 0.3, "<ntp/>"), _some(rng, 0.4, "<ipsec>%s</ipsec>" % rng.choice(("", "<phase1><mode>aggressive</mode><pre-shared-key>s3cret</pre-shared-key></phase1>", "<phase1><mode>main</mode></phase1>"))),
             _some(rng, 0.3, "<openvpn><openvpn-server><mode>%s</mode><shared_key>abc</shared_key></openvpn-server></openvpn>" % rng.choice(("p2p_shared_key", "server_tls")))]
    if vendor == "opnsense":
        mvc = "".join(_mvc_rule(rng, i) for i in range(rng.choice((0, 3, 9))))
        alias = "".join('<alias uuid="a-%d"><enabled>%s</enabled><name>%s</name><type>%s</type><content>%s</content></alias>' % (
            i, rng.choice("1110"), a[0], a[1], a[2].replace(" ", "\n")) for i, a in enumerate(ALIASES) if rng.random() < 0.4)
        parts.append("<OPNsense><Firewall><Filter><rules>%s</rules>%s</Filter><Alias><aliases>%s</aliases></Alias></Firewall>%s%s</OPNsense>" % (
            mvc, _some(rng, 0.1, "<general><no_antilockout>1</no_antilockout></general>"), alias,
            _some(rng, 0.4, "<Syslog><general><enabled>%s</enabled></general><destinations><destination><enabled>%s</enabled><hostname>log.x</hostname></destination></destinations></Syslog>"
                  % (rng.choice("01"), rng.choice("01"))),
            _some(rng, 0.2, "<Swanctl><Connections><Connection><aggressive>%s</aggressive></Connection></Connections></Swanctl>" % rng.choice("01"))))
    if rng.random() < 0.3:
        rng.shuffle(parts)
    text = "<?xml version=\"1.0\"?>\n<%s>%s%s</%s>\n" % (vendor, _some(rng, 0.8, "<version>21.7</version>"), "".join(parts), vendor)
    if rng.random() < 0.7:
        text = _pretty(text, rng.choice(("\t", "  ")))
    return text.replace("\n", "\r\n") if rng.random() < 0.2 else text


def _pretty(text, unit):
    """Put every element of the first levels on its own line."""
    import re

    lines, depth = [], 0
    for token in re.findall(r"<[^>]+>[^<]*(?:<!\[CDATA\[.*?\]\]>)?", text):
        if token.startswith("</"):
            depth -= 1
        if depth < 5 and lines and (not token.startswith("</") or not lines[-1].strip().startswith("<" + token[2:].strip()[:-1])):
            lines.append("\n" + unit * depth + token.strip())
        else:
            lines.append(token.strip() if token.endswith("\n") else token)
        if not token.startswith("</") and not token.startswith("<?") and "/>" not in token and "<![CDATA[" != token[:9]:
            depth += 1
    return "".join(lines) + "\n"


FORTI_ADDRESSES = ["all"] * 5 + ["lan-net", "servers", "servers", "lan-net", "range", "host1", "fq", "grp", "missing", "vip-web", "none", "vip-grp", "geo"]
FORTI_SERVICES = ["ALL"] * 5 + [ "HTTP", "HTTPS", "SSH", "RDP", "custom", "svcgrp", "PING", "missing", "proto47", "both", "DNS", "ALL_TCP"]


def _names(rng, pool, count=2):
    return " ".join('"%s"' % n for n in dict.fromkeys(rng.sample(pool, rng.choice((1, 1, count)))))


def _policy(rng, number, kind="policy"):
    local, old6 = kind == "local", kind == "old6"
    ports = ["port1", "port2", "wan1", "dmz", "any", "inside"]
    objects6 = ["all", "all", "v6net", "servers", "v6host", "v6range", "v6empty", "v6fq", "grp6", "grp"]
    lines = ["edit %d" % number]
    lines += ["set intf " + _names(rng, ports)] if local else ["set srcintf " + _names(rng, ports), "set dstintf " + _names(rng, ports)]
    if rng.random() < 0.6:
        lines.append('set name "p%d"' % number)
    if old6:
        lines += ["set srcaddr " + _names(rng, objects6), "set dstaddr " + _names(rng, objects6)]
    elif rng.random() < 0.85:
        lines += ["set srcaddr " + _names(rng, FORTI_ADDRESSES), "set dstaddr " + _names(rng, FORTI_ADDRESSES)]
    if not old6 and rng.random() < 0.25:
        lines += ["set srcaddr6 " + _names(rng, objects6), "set dstaddr6 " + _names(rng, objects6)]
    lines.append("set service " + _names(rng, FORTI_SERVICES))
    for chance, line in ((0.75, "set action accept"), (0.05, "set action ipsec"), (0.9, 'set schedule "always"'), (0.05, 'set schedule "office"'), (0.1, "set status disable"),
                         (0.4, "set logtraffic all"), (0.1, "set srcaddr-negate enable"), (0.1, "set dstaddr-negate enable"), (0.05, "set service-negate enable"),
                         (0.05, 'set groups "vpn"'), (0.05, "set match-vip enable"), (0.05, "set internet-service enable"),
                         (0.5, "set nat enable"), (0.05, "set nat disable"), (0.3, "set utm-status enable"), (0.25, 'set ips-sensor "edge"'), (0.05, 'set profile-group "pg"'),
                         (0.03, "set srcaddr6-negate enable"), (0.03, "set dstaddr6-negate enable"), (0.2, 'set comments "note \\"q\\" %d"' % number)):
        if rng.random() < chance:
            lines.append(line)
    return lines + ["next"]


def _block(name, entries):
    return ["config " + name, *(line for entry in entries for line in entry), "end"]


def _forti_global(rng, vdoms):
    """Sections that describe the unit: interfaces, administrators and time."""
    maybe = lambda chance, *lines: list(lines) if rng.random() < chance else []
    out = _block("system global", [maybe(0.9, "set hostname \"fgt\""), maybe(0.3, "set admin-https-redirect disable"), maybe(0.3, "set admin-sport 8443"), maybe(0.2, "set admin-port 8080"),
                                   maybe(0.2, "set admin-ssh-port 2222"), maybe(0.2, "set strong-crypto " + rng.choice(("disable", "enable"))),
                                   maybe(0.2, "set admin-https-ssl-versions " + rng.choice(("tlsv1-2 tlsv1-3", "tlsv1-1 tlsv1-2", "tlsv1-0 tlsv1-1")))])
    access = ["ping https ssh", "ping", "https http telnet", "ssh http", "ping https fgfm"]
    networks6 = {"wan1": ("2001:db8:f::9/64", "::/0"), "port1": ("2001:db8:1::1/64", "2001:db8:1::1/128"), "port2": ("2001:db8:2::1/64", "2001:db8:2::1"), "dmz": ("fd00:5::1/48", "x/y")}
    interfaces = [["edit \"%s\"" % name, *([] if not vdoms else maybe(0.9, 'set vdom "%s"' % rng.choice(vdoms))),
                   *maybe(0.95, "set mode " + mode if mode else "set ip " + ip), *maybe(0.5, "set allowaccess " + rng.choice(access)), *maybe(0.4, "set role " + role),
                   *maybe(0.3, 'set alias "%s"' % rng.choice(("DMZ", "Guest wifi", "x"))), *maybe(0.1, "set status down"),
                   *maybe(0.4, "config ipv6", *maybe(0.9, "set ip6-address " + rng.choice(networks6[name])), *maybe(0.2, "set ip6-mode " + rng.choice(("dhcp", "static"))), "end"), "next"]
                  for name, mode, ip, role in (("wan1", rng.choice(("", "dhcp")), rng.choice(("203.0.113.9 255.255.255.0", "0.0.0.0 0.0.0.0", "10.9.9.9 255.255.255.252")), "wan"),
                                               ("port1", "", "192.168.1.1 255.255.255.0", "lan"), ("port2", "", "192.168.2.1/24", rng.choice(("dmz", "undefined", "lan"))),
                                               ("dmz", "", "10.0.0.1 255.255.255.0", "dmz"))]
    out += _block("system interface", interfaces[:rng.randrange(1, 5)])
    admins = [["edit \"%s\"" % name, *maybe(0.4, "set trusthost1 192.168.1.0 255.255.255.0"), *maybe(0.1, "set trusthost2 0.0.0.0 0.0.0.0"), *maybe(0.1, "set ip6-trusthost1 " + rng.choice(("::/0", "2001:db8::/32"))),
               *maybe(0.3, "set two-factor " + rng.choice(("fortitoken", "email", "disable"))), *maybe(0.1, "set peer-auth enable"), *maybe(0.2, "set remote-auth enable"),
               "set password ENC abcdef", "next"] for name in rng.choice((["admin"], ["admin"], ["admin", "ops"], ["admin", "remote.ops", "a b"]))]
    out += _block("system admin", admins) if rng.random() < 0.7 else []
    out += ["config system ntp", *maybe(0.7, "set ntpsync enable"), *maybe(0.4, "set type custom"), *maybe(0.5, "config ntpserver", "edit 1", "set server \"pool.ntp.org\"", "next", "end"), "end"] if rng.random() < 0.7 else []
    return out


def _forti_domain(rng):
    """Sections that each VDOM has for itself: objects, policies and routes."""
    maybe = lambda chance, *lines: list(lines) if rng.random() < chance else []
    out = ["config system settings", *maybe(0.3, "set central-nat enable"), *maybe(0.3, "set ngfw-mode " + rng.choice(("policy-based", "profile-based"))), "end"] if rng.random() < 0.2 else []
    out += _block("system zone", [["edit \"inside\"", "set interface \"port1\" \"port2\"", "next"]]) if rng.random() < 0.4 else []
    out += ["config system sdwan", "set status enable", "config members", "edit 1", "set interface \"port2\"", *maybe(0.5, "set zone \"inside\""), "next", "end", "end"] if rng.random() < 0.15 else []
    out += _block("firewall address", [['edit "%s"' % name, *lines, *maybe(0.2, 'set comment "c"'), "next"] for name, lines in (
        ("all", []), ("servers", ["set subnet 192.168.2.0 255.255.255.0"]), ("lan-net", ["set subnet 192.168.1.0/24"]), ("host1", ["set subnet 10.0.0.5 255.255.255.255"]),
        ("range", ["set type iprange", "set start-ip 10.0.0.10", "set end-ip 10.0.0.20"]), ("fq", ["set type fqdn", 'set fqdn "a.example.org"']), ("geo", ["set type geography", 'set country "ES"']),
        ("none", ["set subnet 0.0.0.0 255.255.255.255"]), ("ifnet", ["set type interface-subnet", 'set interface "port1"'])) if rng.random() < 0.85])
    # Some names also exist as IPv4 objects: FortiOS keeps both lists apart.
    out += _block("firewall address6", [['edit "%s"' % name, *lines, *maybe(0.2, 'set comment "six"'), "next"] for name, lines in (
        ("v6net", ["set ip6 2001:db8::/32"]), ("servers", ["set ip6 2001:db8:2::/64"]), ("v6host", ["set ip6 2001:db8:1::10/128"]), ("all", []), ("v6empty", []),
        ("v6range", ["set type iprange", "set start-ip 2001:db8:1::20", "set end-ip 2001:db8:1::30"]), ("v6fq", ["set type fqdn", 'set fqdn "b.example.org"'])) if rng.random() < 0.7]) if rng.random() < 0.5 else []
    out += _block("firewall addrgrp", [['edit "grp"', "set member " + _names(rng, ["servers", "host1", "grp", "fq"], 3), *maybe(0.2, "set exclude enable", 'set exclude-member "host1"'), "next"]]) if rng.random() < 0.8 else []
    out += _block("firewall addrgrp6", [['edit "%s"' % rng.choice(("grp", "grp6")), "set member " + _names(rng, ["v6net", "servers", "v6host", "grp6"], 3), "next"]]) if rng.random() < 0.3 else []
    out += _block("firewall service custom", [["edit \"%s\"" % name, *lines, "next"] for name, lines in (
        ("custom", ["set tcp-portrange 8000-8010 22:1024-65535"]), ("both", ["set tcp-portrange 443", "set udp-portrange 443 53"]), ("proto47", ["set protocol IP", "set protocol-number 47"]),
        ("PING", ["set protocol ICMP", "set icmptype 8", "unset icmpcode"]), ("HTTPS", ["set tcp-portrange 443"]), ("servers", ["set tcp-portrange 1"]), ("ALL_ICMP6", ["set protocol ICMP6"]),
        ("fqs", ["set fqdn \"x\"", "set tcp-portrange 9"])) if rng.random() < 0.7])
    out += _block("firewall service group", [['edit "svcgrp"', "set member " + _names(rng, ["custom", "HTTPS", "svcgrp", "SSH"], 3), "next"]]) if rng.random() < 0.7 else []
    out += _block("ips sensor", [['edit "edge"', "next"], *maybe(0.3, ['edit "default"', "next"])]) if rng.random() < 0.4 else []
    out += _block("firewall vip", [['edit "vip-web"', "set extip " + rng.choice(("203.0.113.9", "0.0.0.0", "203.0.113.10-203.0.113.12")), 'set mappedip "192.168.2.7"', 'set extintf "%s"' % rng.choice(("wan1", "any")),
                                     *maybe(0.8, "set portforward enable", "set extport " + rng.choice(("443", "8000-8010", "22")), *maybe(0.8, "set mappedport " + rng.choice(("443", "3389", "8000-8010")))),
                                     *maybe(0.2, 'set src-filter "198.51.100.0/24"'), *maybe(0.1, "set status disable"), *maybe(0.1, "set type server-load-balance"), "next"]]) if rng.random() < 0.7 else []
    out += _block("firewall vipgrp", [['edit "vip-grp"', 'set member "vip-web"', "next"]]) if rng.random() < 0.4 else []
    policies = [_policy(rng, i + 1) for i in range(rng.choice((0, 1, 4, 10)))]
    if len(policies) > 2 and rng.random() < 0.3:
        policies.append(["move 1 %s %d" % (rng.choice(("before", "after")), rng.randrange(1, len(policies) + 2))])
    out += _block("firewall policy", policies) if policies or rng.random() < 0.7 else []
    out += _block("firewall policy6", [_policy(rng, i + 1, "old6") for i in range(rng.choice((1, 3)))]) if rng.random() < 0.15 else []
    out += _block("firewall local-in-policy", [_policy(rng, i + 1, "local") for i in range(2)]) if rng.random() < 0.3 else []
    out += _block("log syslogd setting", [maybe(0.7, "set status enable"), maybe(0.7, 'set server "10.0.0.9"')]) if rng.random() < 0.6 else []
    out += _block("router static", [["edit 1", *maybe(0.3, "set dst 0.0.0.0 0.0.0.0"), 'set device "%s"' % rng.choice(("wan1", "port2")), "next"]]) if rng.random() < 0.5 else []
    out += _block("vpn ipsec phase1-interface", [['edit "vpn"', *maybe(0.5, "set mode aggressive"), "set psksecret ENC zzz", "next"]]) if rng.random() < 0.4 else []
    return out


VDOMS = ["root", "office", "plant a"]


def fortigate_config(rng, several=0.2):
    """A backup. Some have one VDOM and some, with the chance `several`, more than one."""
    out = ["#config-version=FGT60F-7.2.5-FW-build1517-230606:opmode=0:vdom=0:user=admin"] if rng.random() < 0.9 else []
    kind = rng.random()
    if kind < several:
        vdoms = rng.sample(VDOMS, rng.choice((2, 2, 3)))
        out += ["config vdom", *(line for name in vdoms for line in ('edit "%s"' % name, "next")), "end"] if rng.random() < 0.8 else []
        out += ["config global", *_forti_global(rng, vdoms), "end"]
        for name in vdoms:
            out += ["config vdom", 'edit "%s"' % name, *_forti_domain(rng), *rng.choice((["next"], [])), "end"]
    elif kind < several + 0.1:
        out = ["config vdom", "edit root", *out, *_forti_global(rng, ["root"] * 5 + ["other"]), *_forti_domain(rng), "next", "end"]
    else:
        out += _forti_global(rng, []) + _forti_domain(rng)
    depth, lines = 0, []
    for line in out:
        word = line.split(" ")[0]
        depth = max(0, depth - (word in ("end", "next")))
        lines.append("    " * depth + line)
        depth += word in ("config", "edit")
    text = "\n".join(lines) + "\n"
    return text.replace("\n", "\r\n") if rng.random() < 0.2 else text
