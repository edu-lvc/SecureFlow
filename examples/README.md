# Examples

Small, complete inputs for every part of SecureFlow. All companies, addresses, people and
credentials are synthetic.

| Folder | What you can try |
| --- | --- |
| [firewall](firewall/README.md) | Audit, question and edit pfSense, OPNsense and FortiGate files. 21 edit requests |
| [agent-security](agent-security/README.md) | Weak and hardened agent settings, three policies, tool-call logs, approval hook |
| [wazuh](wazuh/README.md) | Weak and hardened `ossec.conf` |
| [workspace](workspace/README.md) | One assessment of firewalls, SIEM, application and agent, with an accepted risk |
| [csharp-secure](csharp-secure/README.md), [csharp-vulnerable](csharp-vulnerable/README.md) | The same API with and without the six baseline controls, and claim checks |
| [ci](ci/README.md) | Templates for GitHub Actions, GitLab and a Git hook |

Install SecureFlow with `python -m pip install .` in the repository, change to the folder of the
example and run the commands of its README. A comment such as `# exit 1` gives the exit code when it is
not 0. The test suite runs every one of these commands, so they work with this version.

The examples show how SecureFlow behaves. They are not templates for a production configuration.
