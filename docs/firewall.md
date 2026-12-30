# Firewall configurations

SecureFlow reads a firewall configuration file, audits it, answers questions about it and edits it.
It works on files only. It never connects to a firewall, and importing a result is your decision.

## Supported products

| Product | File | Audit | Edit |
| --- | --- | --- | --- |
| pfSense | `config.xml` from **Diagnostics > Backup & Restore** | Yes | Yes |
| OPNsense | `config.xml` from **System > Configuration > Backups** | Rules of both the current and the older rule list | Yes, in the list that holds your rules |
| FortiGate | FortiOS `.conf` backup | IPv4 and IPv6 policies, one VDOM at a time | IPv4 and IPv6 policies, one VDOM at a time |

Ready-made configurations and 21 edit requests are in [examples/firewall](../examples/firewall/README.md).

The product is detected from the file. `--vendor` overrides the detection. The file contains
secrets, also when SecureFlow does not show them: store it accordingly.

Adapters are tested with synthetic files. Generated OPNsense elements were also compared with the
field definitions of the OPNsense project, and the FortiOS parser was tried with sample files of the
Batfish project. **No edited file has been imported into a device.** Try it in a lab first.

## Ask before you change

```bash
secureflow show-firewall --config config.xml --out inventory.json
secureflow test-firewall --config config.xml --from internet --to firewall --port 443
secureflow test-firewall --config config.xml --from opt1 --to lan --port 445 --expect block
```

`show-firewall` prints interfaces, aliases, rules in evaluation order, port forwards and the
identifiers that an edit needs. `test-firewall` follows the rules the way the product does:

- **pfSense, OPNsense:** port forwards, then automatic rules, floating rules, interface groups and
  single interfaces. Without *quick*, the last matching floating rule decides.
- **FortiGate:** published addresses (VIP), then policies from top to bottom. Access to the unit
  itself follows `allowaccess`, local-in policies and trusted hosts.

The answer is `pass`, `block` or `unknown`. It is `unknown` when it depends on something the file does
not contain, such as a remote block list, a schedule or a country object. No traffic is sent.

## Edit with an agent

An agent does not write XML. It writes a request with typed operations, and SecureFlow makes the
smallest possible change to the original text. Comments, order, indentation and unknown settings stay
as they are.

```json
{
  "schema_version": "secureflow.firewall.edit/v1",
  "config_sha256": "<config_sha256 from show-firewall>",
  "reason": "The DMZ must not reach the LAN",
  "operations": [
    {
      "op": "add_rule",
      "rule": {
        "action": "block", "interface": "opt1", "source": "opt1", "destination": "lan",
        "protocol": "any", "log": true, "description": "Isolate DMZ"
      },
      "position": {"before": "1700000002"}
    }
  ],
  "expect": [
    {"from": "opt1", "to": "lan", "protocol": "tcp", "port": 445, "expect": "block"},
    {"from": "opt1", "to": "internet", "protocol": "tcp", "port": 443, "expect": "pass"}
  ]
}
```

1. **Preview.** Nothing is written. The output shows the difference, the traffic that changes, the
   findings that appear or disappear, and a result hash.

   ```bash
   secureflow edit-firewall --config config.xml --edits edit.json
   ```

2. **Review.** A person reads the preview.
3. **Write.** The hash ties the approval to exactly the reviewed result.

   ```bash
   secureflow edit-firewall --config config.xml --edits edit.json --output config-new.xml \
     --confirm <hash> --report change-record.json
   ```

The change record stores the request, the difference, the effect and both hashes. For FortiGate,
`--commands changes.txt` also writes the equivalent CLI commands, so that you do not have to restore a
complete backup.

SecureFlow cannot know who types the hash. Install the hook below so that an agent cannot confirm its own
edit.

### Require a person: the Claude Code hook

```bash
secureflow guard-firewall --print-settings
```

Merge the printed JSON into `.claude/settings.json`. Paths are specific to your computer; to share the
settings, replace them. The hook checks each shell and file-writing call:

| Call | Result |
| --- | --- |
| Reading, `show-firewall`, `test-firewall`, preview | Continues |
| `edit-firewall` with `--confirm` or `--allow` | Asks you, with a preview that the hook makes from the files |
| The same in a mode without questions, such as `bypassPermissions` | Denied; you run the command in a terminal |
| Wrong hash, refused edit, variables that hide the arguments | Denied |
| `Edit`, `Write` or an MCP file tool on a firewall configuration | Denied |
| Shell command that may change a configuration, `apply-firewall`, a script that confirms | Asks you |
| The hook fails | Denied. A hook that cannot start or times out blocks from Claude Code 2.1.295 |

The denials were verified in a live Claude Code 2.1.358 session. The question dialog was not. The hook is a
guard rail, not a sandbox: a program that hides its purpose can still write files, and an agent that may
edit its settings can remove the hook. Add `Edit(.claude/settings.json)` to the deny rules.

### What is refused

| Code | Reason | Accept with |
| --- | --- | --- |
| `new-findings` | The result has a new failure, a more severe one, or lost network isolation | `--allow new-findings` |
| `lockout` | No internal network could reach the administration any more | `--allow lockout` |
| `no-effect` | An earlier rule already decides the traffic of the new rule the other way | `--allow no-effect` |
| `expectation` | A flow listed in `expect` gives another answer, or `unknown` | Not possible |

A request is also rejected if it was made for a different file, names something that does not exist,
has an unknown field, or would delete an object that is in use. The input file and existing output
files are never overwritten.

### Operations

| Operation | Fields |
| --- | --- |
| `add_rule` | `rule`, optional `position` |
| `update_rule` | `id`, `set` with the fields to change |
| `enable_rule`, `disable_rule`, `delete_rule` | `id` |
| `move_rule` | `id`, `position` |
| `add_alias` | `name`, `type` (`host`, `network`, `port`), `values`, optional `description` |
| `update_alias` | `name`, `values` (complete list) or `description` |
| `delete_alias` | `name` |
| `add_forward` | `forward` |
| `update_forward` | `id`, `set` |
| `enable_forward`, `disable_forward`, `delete_forward` | `id` |
| `set` | `setting`, `value`; `interface` for `interface.management` |

`position` is `"first"`, `"last"` (default), `{"before": "<id>"}` or `{"after": "<id>"}`. On pfSense
and OPNsense, first and last refer to the rules of the same interface.

**Rule fields.** `action` (`pass`, `block`, `reject`), `interface`, `source`, `destination`,
`protocol` (`any`, `tcp`, `udp`, `tcp/udp`, `icmp`, `esp`, `ah`, `gre`, `sctp`, `igmp`), `port`,
`ip_version` (`ipv4`, `ipv6`, `both`), `direction`, `log`, `enabled`, `description`. FortiGate also
needs `to_interface` and accepts `nat` and `ips_sensor`. Several interfaces, separated by commas, make a floating rule on pfSense and
OPNsense.

**Addresses.** `any`, an interface name (its network), `<interface>ip` (its address), `firewall`, an
alias, an address or a network. `!` in front negates it.

**Port forward fields.** `interface`, `protocol`, `source`, `external_port`, `target`; optional
`external`, `local_port`, `description`, `enabled`, `filter_rule` (default `true`: also create the
rule that accepts the traffic). FortiGate also needs `to_interface`. pfSense links the two, so a change
or deletion applies to both. OPNsense does not: the preview names the rule that is left, and you decide.

**Settings.** `webgui.protocol`, `webgui.port`, `ssh.enabled`, `ssh.port`, `ntp.servers`,
`syslog.servers`, and for FortiGate `interface.management`.

### FortiGate

- **VDOMs.** Each VDOM is a firewall of its own. If a backup has several, choose one with `--vdom office`,
  or in the request with `"vdom": "office"`. Without a choice, SecureFlow lists the names and stops. An
  edit changes only that VDOM. Findings about administrators concern the whole unit and appear for each
  VDOM.
- **Objects.** SecureFlow uses a matching address or service object and creates one if there is none.
- **IPv6.** Set `"ip_version": "ipv6"` in the rule. The version of an existing policy cannot be changed, and
  negated IPv6 addresses are refused. Policies in the older `firewall policy6` section can be audited but
  not edited; their identifiers start with `ipv6-`.
- **NAT.** `"nat": true` translates the source to the address of the outgoing interface. A new policy to the
  Internet without it gives a warning.
- **Intrusion prevention.** `"ips_sensor": "protect_client"` activates an IPS sensor. SecureFlow does not
  check whether the sensor exists on the unit or which signatures it contains.
- **Unit access.** `interface.management` sets `allowaccess` of one `interface`.
- **Policy-based NGFW mode** has other rules. Questions about traffic give `unknown`.

```bash
secureflow audit-firewall --config fortigate.conf --vdom office
secureflow edit-firewall --config fortigate.conf --edits edit.json --output new.conf \
  --confirm <hash> --commands changes.txt
```

### Identifiers

| Product | Rule id |
| --- | --- |
| pfSense | `tracker` |
| OPNsense | `uuid`; a content hash for older rules without one |
| FortiGate | Policy number; `ipv6-<number>` for `firewall policy6` |

An id that starts with `rule-` or `nat-` is derived from the content and changes with it. Inside one
request the old id keeps working. New identifiers are derived from the file and the request, so the
same request always gives the same result.

## From findings to an edit

```bash
secureflow audit-firewall --config config.xml --markdown audit.md
secureflow plan-firewall --config config.xml --edits edit.json
```

The proposed request disables exposed rules and port forwards, and does not delete them. Findings
that need a decision, such as the address of your log collector, are listed instead of guessed.

`plan-firewall --changes` and `apply-firewall` remain for pfSense. New work should use
`edit-firewall`, which has the checks above.

## Limits

- Static routes, policy routing, outbound NAT and 1:1 NAT are not evaluated.
- Schedules, users, remote lists, dynamic names and country objects give `unknown`.
- FortiGate: links between VDOMs are not followed. Files with `move` statements can be audited but their
  policies cannot be reordered. Central SNAT and security profiles other than IPS are not evaluated.
- pfSense separators are cosmetic and may shift when rules are added.
- A rule that several earlier rules hide together, but none of them alone, is not reported.
- The file can differ from the running configuration.
