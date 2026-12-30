# Claude Code notes

Claude Code discovers the installed skill at `.claude/skills/secureflow` (project) or
`~/.claude/skills/secureflow` (user). No Claude-specific hook is required for the core
workflow.

- Invoke the skill with `/secureflow` or by asking for a security review that matches its
  description.
- Claude Code supports additional frontmatter fields that other agents do not. SecureFlow
  deliberately ships only portable fields (`name`, `description`, `license`, `compatibility`,
  `metadata`) so the same directory remains usable everywhere.
- If your organization restricts command execution, allow the gate script explicitly in your
  Claude Code permission policy. SecureFlow does not install or modify that policy.
- The optional `--build` gate adapter runs `dotnet build`. Enable it only in an environment
  where compiling the target repository is acceptable.

## Install as a plugin

```text
/plugin install secureflow --marketplace edu-lvc/SecureFlow
```

The plugin contains the skill and no hooks. Its skill is named `/secureflow:secureflow`. Do not install
the plugin and a copied skill together.

## Require approval for firewall edits

`secureflow guard-firewall --print-settings` prints a hook that asks a person before a firewall
configuration is written, and denies direct changes to such files. See
[docs/firewall.md](../../docs/firewall.md#require-a-person-the-claude-code-hook).

## Audit settings and record tool calls

`secureflow audit-agent --path .` reviews the settings, MCP servers, hooks and instruction files of
a project. `settings-hook.example.json` in this directory records every requested tool call in a
redacted, hash-chained log. Merge it into `.claude/settings.json` by hand, and add
`.secureflow-trace/` to `.gitignore`. The steps are in
[docs/integrations.md](../../docs/integrations.md#claude-code).

The recorder hook was tested as a process with documented payloads, not in a live Claude Code session.

The installer and file layout are tested automatically. Use of the skill was tried by hand in Claude Code
2.1.358 with synthetic firewall and Wazuh files.
