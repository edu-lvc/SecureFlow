# Firewall recipes

Complete solutions for common requests. Read `firewall.md` first; its rules apply to every recipe. In
each recipe:

1. Get names, identifiers and `config_sha256` with `show-firewall`.
2. Ask the question with `test-firewall` **before** the edit. It shows whether a change is needed.
3. Write the request to a file, run `edit-firewall` without `--confirm`, and show the whole preview.
4. Stop. The user decides.

The operations below use pfSense names (`opt1`). On OPNsense the fields are the same. On FortiGate, add
`to_interface` to rules and forwards, and use the interface names of the unit.

## Isolate a network (DMZ, guests, IoT)

The block goes **before** the rule that allows the network to go anywhere.

```json
"operations": [{"op": "add_rule", "rule": {"action": "block", "interface": "opt1", "source": "opt1", "destination": "lan", "protocol": "any", "log": true, "description": "DMZ must not reach the LAN"}, "position": {"before": "<id of the broad allow rule>"}}],
"expect": [
  {"from": "opt1", "to": "lan", "protocol": "tcp", "port": 445, "expect": "block"},
  {"from": "opt1", "to": "internet", "protocol": "tcp", "port": 443, "expect": "pass"}
]
```

Ask which other internal networks must be unreachable, and add one block for each.

## A block rule does not work

Finding `FW-RULE-007`: an earlier rule already allows the traffic. Move the block.

```json
"operations": [{"op": "move_rule", "id": "<block rule>", "position": {"before": "<allow rule>"}}],
"expect": [{"from": "opt2", "to": "lan", "protocol": "tcp", "port": 445, "expect": "block"}]
```

## Close a service that is open to the Internet

Disable, do not delete. State that the internal access stays.

```json
"operations": [{"op": "disable_rule", "id": "<rule>"}],
"expect": [
  {"from": "internet", "to": "firewall", "protocol": "tcp", "port": 22, "expect": "block"},
  {"from": "lan", "to": "firewall", "protocol": "tcp", "port": 22, "expect": "pass"}
]
```

On FortiGate, access to the unit is not a policy:

```json
"operations": [{"op": "set", "setting": "interface.management", "interface": "wan1", "value": ["ping"]}]
```

## Publish an internal service

Ask for the source networks. Do not assume `any`. Never publish RDP, SMB, databases or administration;
propose a VPN.

```json
"operations": [
  {"op": "add_alias", "name": "PARTNER", "type": "network", "values": ["198.51.100.0/24"], "description": "Partner network"},
  {"op": "add_forward", "forward": {"interface": "wan", "protocol": "tcp", "source": "PARTNER", "external_port": 443, "target": "10.0.10.20", "description": "Partner web access"}}
],
"expect": [
  {"from": "198.51.100.20", "to": "firewall", "protocol": "tcp", "port": 443, "interface": "wan", "expect": "pass"},
  {"from": "internet", "to": "firewall", "protocol": "tcp", "port": 443, "expect": "block"}
]
```

The accepting rule is created with the forward.

## Limit what a network may use

Add the specific permissions before the broad rule, then narrow the broad rule. State a denied port in
`expect`, otherwise the request only proves that the permissions work.

```json
"operations": [
  {"op": "add_rule", "rule": {"action": "pass", "interface": "opt1", "source": "opt1", "destination": "any", "protocol": "tcp/udp", "port": 53, "description": "DNS"}, "position": {"before": "<broad rule>"}},
  {"op": "update_rule", "id": "<broad rule>", "set": {"protocol": "tcp", "port": 443}}
],
"expect": [
  {"from": "opt1", "to": "internet", "protocol": "tcp", "port": 443, "expect": "pass"},
  {"from": "opt1", "to": "internet", "protocol": "tcp", "port": 25, "expect": "block"}
]
```

This rule still allows port 443 to the LAN. Add the block of the first recipe when that is not wanted.

## FortiGate: outgoing policy with NAT and IPS

```json
"operations": [{"op": "add_rule", "rule": {"action": "pass", "interface": "dmz", "to_interface": "wan1", "source": "dmz", "destination": "any", "protocol": "tcp", "port": 443, "nat": true, "ips_sensor": "protect_client", "log": true, "description": "DMZ updates"}}]
```

Ask for the name of the sensor; SecureFlow does not check that it exists. For IPv6, add
`"ip_version": "ipv6"` and leave `nat` out.

## FortiGate: several VDOMs

`show-firewall` lists the VDOMs and stops. Ask the user which one is meant, then use `--vdom <name>` in
every reading command and `"vdom": "<name>"` in the request.

## Fix everything the audit found

```bash
secureflow plan-firewall --config config.xml --edits edit.json
secureflow edit-firewall --config config.xml --edits edit.json
```

The plan lists findings that need a decision. Ask about them; do not invent addresses for log
collectors or administrators.

## How to report the result

> I prepared a change for `config.xml`; nothing has been written yet. It adds one block rule before
> rule 1700000102. From the DMZ to the LAN, ports 22, 443, 445 and 3389 change from allowed to blocked.
> Internet access stays. FW-SEG-002 is resolved. Not checked: static routes, outbound NAT and the
> behavior on the device. Do you approve this preview?
