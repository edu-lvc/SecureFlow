# Firewall examples

| File | Situation |
| --- | --- |
| `pfsense/config.xml` | Office with DMZ and guest network. SSH is open to the Internet and one block rule never applies |
| `opnsense/config.xml` | Branch with an IoT network that reaches the LAN |
| `fortigate/config.conf` | Plant with a published web server. Administration is open on `wan1` |
| `fortigate/multi-vdom.conf` | Unit with the VDOMs `root`, `office` and `plant` |

Run the commands in this folder. Nothing is sent to a firewall, and only the last pfSense step writes
a file.

## Ask questions

```bash
secureflow show-firewall --config pfsense/config.xml
secureflow test-firewall --config pfsense/config.xml --from internet --to firewall --port 22
secureflow test-firewall --config pfsense/config.xml --from opt2 --to lan --port 445 --expect block  # exit 1
secureflow test-firewall --config opnsense/config.xml --from opt1 --to lan --port 554
secureflow test-firewall --config fortigate/config.conf --from internal --to 2001:db8:61::20 --port 443
```

The second question shows a real mistake: there is a rule that blocks guests, but an earlier rule
already lets them through.

## Audit

```bash
secureflow audit-firewall --config pfsense/config.xml  # exit 1
secureflow audit-firewall --config opnsense/config.xml
secureflow audit-firewall --config opnsense/config.xml --fail-on unverified  # exit 2
secureflow audit-firewall --config fortigate/config.conf  # exit 1
secureflow audit-firewall --config fortigate/multi-vdom.conf  # exit 3
secureflow audit-firewall --config fortigate/multi-vdom.conf --vdom office
```

A backup with several VDOMs contains several firewalls. Without `--vdom`, SecureFlow lists them and
stops.

## Preview an edit, then write it

```bash
secureflow edit-firewall --config pfsense/config.xml --edits pfsense/edits/02-isolate-dmz.json
secureflow edit-firewall --config pfsense/config.xml --edits pfsense/edits/02-isolate-dmz.json --output pfsense-new.xml --confirm f10a5f214f945cc7a2c486a85d1fb0ef1f91be7939c5ce756896c103cb92ae99 --report change.json
secureflow test-firewall --config pfsense-new.xml --from opt1 --to lan --port 445 --expect block
```

The hash belongs to exactly this configuration and this request. The same request always gives the
same result.

## Library of requests

Copy a request, replace the names and identifiers with yours, and set `config_sha256` to the value
from `show-firewall`.

### pfSense

| Request | Purpose |
| --- | --- |
| [01-close-ssh-on-wan](pfsense/edits/01-close-ssh-on-wan.json) | Disable a rule that exposes SSH |
| [02-isolate-dmz](pfsense/edits/02-isolate-dmz.json) | Block DMZ to LAN before the general rule |
| [03-fix-hidden-guest-rule](pfsense/edits/03-fix-hidden-guest-rule.json) | Move a rule that never applied and add a second one |
| [04-publish-https](pfsense/edits/04-publish-https.json) | Port forward for one partner network, with an alias |
| [05-restrict-administration](pfsense/edits/05-restrict-administration.json) | No WebGUI or SSH from DMZ and guest network, with a port alias |
| [06-logs-and-time](pfsense/edits/06-logs-and-time.json) | Log collector and time servers |
| [07-limit-dmz-egress](pfsense/edits/07-limit-dmz-egress.json) | The DMZ may use DNS and HTTPS only |
| [refused-open-rdp](pfsense/edits/refused-open-rdp.json) | Refused: remote desktop from anywhere |
| [refused-rule-without-effect](pfsense/edits/refused-rule-without-effect.json) | Refused: the rule would be hidden by an earlier one |

### OPNsense

| Request | Purpose |
| --- | --- |
| [01-isolate-iot](opnsense/edits/01-isolate-iot.json) | IoT devices keep the Internet and lose the LAN |
| [02-cameras-without-internet](opnsense/edits/02-cameras-without-internet.json) | Block an existing alias |
| [03-publish-vpn-portal](opnsense/edits/03-publish-vpn-portal.json) | Port forward with a different internal port |
| [04-central-logging](opnsense/edits/04-central-logging.json) | Log collector |
| [refused-webgui-on-wan](opnsense/edits/refused-webgui-on-wan.json) | Refused: administration from the Internet |

### FortiGate

| Request | Purpose |
| --- | --- |
| [01-close-administration-on-wan](fortigate/edits/01-close-administration-on-wan.json) | `allowaccess` of `wan1` without HTTPS and SSH |
| [02-dmz-updates](fortigate/edits/02-dmz-updates.json) | Outgoing policy with source NAT |
| [03-intrusion-prevention](fortigate/edits/03-intrusion-prevention.json) | IPS sensor on an existing policy |
| [04-publish-to-partner](fortigate/edits/04-publish-to-partner.json) | VIP and policy for one partner |
| [05-ipv6-policy](fortigate/edits/05-ipv6-policy.json) | IPv6 policy with a new address object |
| [refused-lockout](fortigate/edits/refused-lockout.json) | Refused: nobody could administer the unit |
| [vdom-01-close-plant](fortigate/edits/vdom-01-close-plant.json) | Edit one VDOM of `multi-vdom.conf` |

For FortiGate, `--commands` writes CLI commands as well, so that you can review and apply only the
change:

```bash
secureflow edit-firewall --config fortigate/config.conf --edits fortigate/edits/01-close-administration-on-wan.json --output fortigate-new.conf --confirm 64a7a60cb8aee3b4cd84f31fab8b03057d807eb76787d7c18eb729ed2a9f6da9 --commands fortigate-commands.txt
secureflow edit-firewall --config fortigate/multi-vdom.conf --edits fortigate/edits/vdom-01-close-plant.json
```

## Let SecureFlow propose the request

```bash
secureflow plan-firewall --config pfsense/config.xml --edits proposed.json --fail-on never
secureflow edit-firewall --config pfsense/config.xml --edits proposed.json
```

See the [firewall guide](../../docs/firewall.md) for all fields and limits.
