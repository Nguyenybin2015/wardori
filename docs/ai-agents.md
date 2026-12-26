# Use Wardori from an AI coding agent

Wardori needs no account and no API key, so an AI coding agent (Claude Code,
Cursor, Codex, Gemini CLI and similar) can install it, run a scan and read
the JSON report on its own. You can connect Wardori in two ways: as a **local
MCP server (`wardori mcp`)** over stdio, or via the bundled **Agent Skill**
(`skills/wardori-security-scan/SKILL.md`).

## Connect via local MCP server (`wardori mcp`)

`wardori mcp` runs a read-only Model Context Protocol server over stdio — no
account, no API key, and no scan quota. It exposes six tools:

- `wardori_scan` — scan a directory (supports `only`, `offline`, `untrusted`, `deep`, `limit`) and return findings ranked 0–1000 plus scanner completeness warnings.
- `wardori_diff` — compare a baseline JSON report against a head JSON report or live directory scan so the agent fixes only newly introduced PR findings.
- `wardori_container_scan` — scan a container image directly and return 0–1000 ranked findings with fix versions.
- `wardori_explain` — inspect a specific finding by `rule_id` or `fingerprint` (CVSS, EPSS, CISA KEV, reachability, aliases, remediation).
- `wardori_fix_plan` — compute a read-only dependency upgrade plan (automatic and manual upgrades) without modifying files.
- `wardori_tools_status` — report which scanners are installed and pinned.

Add this entry to your MCP client configuration (Claude Code `.mcp.json`,
Cursor `.cursor/mcp.json`, Gemini CLI `settings.json`, or Codex config):

```json
{
  "mcpServers": {
    "wardori": {
      "command": "wardori",
      "args": ["mcp"]
    }
  }
}
```

## Install the Agent Skill

Copy the skill folder into the place your agent loads skills from, for
example for Claude Code:

```bash
git clone https://github.com/Nguyenybin2015/wardori /tmp/wardori
mkdir -p ~/.claude/skills
cp -r /tmp/wardori/skills/wardori-security-scan ~/.claude/skills/
```

Other agents that read `SKILL.md` files work the same way; check your
agent's documentation for its skills directory.

## Or add a snippet to CLAUDE.md / AGENTS.md

```markdown
## Security scanning

Use Wardori for security scans. Install it if `wardori` is not on PATH:

    curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh

Scan and read the machine-readable report:

    wardori scan . -o json=wardori-report.json

Exit codes: 0 = clean, 1 = policy violated, 2 = a scanner failed (never
treat 2 as clean). Findings in the JSON are ranked by `score` (0-1000).
Use `--only secret` for a fast secrets-only check, `--baseline old.json`
to fail only on new findings, and `--untrusted` for code you do not trust.
Show the fix plan with `wardori fix .`; do not run `wardori fix . --apply`
or edit code to fix findings unless I ask.
```

## What the agent gets

- One deduplicated, ranked list across dependencies, code, containers, IaC
  and secrets, as JSON with `findings`, `scanners` and `packages`.
- A priority `score` per finding (0–1000) from CVSS, EPSS, CISA KEV, fix
  availability and reachability, so the agent fixes the right thing first.
- Honest failure: exit code 2 and `WARNING` lines when something could not
  be checked, instead of a silent pass.

See [Install the command line](install.md) for the full flag list and
[Run in CI](ci.md) for using the same scan in pipelines.
