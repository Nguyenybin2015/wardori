# Use Wardori from an AI coding agent

Wardori needs no account and no API key, so an AI coding agent (Claude Code,
Cursor, Codex, Gemini CLI and similar) can install it, run a scan and read
the JSON report on its own. This repository ships an Agent Skill at
[`skills/wardori-security-scan/SKILL.md`](https://github.com/Nguyenybin2015/wardori/blob/main/skills/wardori-security-scan/SKILL.md)
that teaches an agent the commands, exit codes and safety rules.

## Install the skill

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
