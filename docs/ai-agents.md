# Use Wardori from an AI coding agent

AI coding agents scan frequently — after edits, before commits, and during PR review. Metered cloud scanners burn through quotas quickly and send uncommitted code to third-party servers. Wardori runs locally with no account, no API key, and no scan limit, giving Claude Code, Cursor, Codex, and Gemini CLI a closed **scan → fix → verify** loop.

You can connect Wardori in three complementary ways:
1. **Local MCP server (`wardori mcp`)** — 8 read-only tools over stdio.
2. **Local agent hooks (`wardori hook install`)** — automatic scan/verify hooks in your editor or CLI agent.
3. **Agent Skill (`skills/wardori-security-scan/SKILL.md`)** + compact `--format agent` CLI output.

## 1. Connect via local MCP server (`wardori mcp`)

`wardori mcp` runs a pure-stdlib JSON-RPC 2.0 Model Context Protocol server over stdio — no account, no API key, and no scan quota. It exposes **8 read-only tools**:

| Tool | Purpose |
|---|---|
| `wardori_scan` | Scan a directory (supports `only`, `offline`, `untrusted`, `deep`, `limit`) and return findings ranked 0–1000 plus scanner completeness warnings. |
| `wardori_diff` | Compare a baseline JSON report against a head JSON report or live directory scan so the agent fixes only newly introduced PR findings. |
| `wardori_container_scan` | Scan a container image directly and return 0–1000 ranked findings with fix versions (rejects flag-like image refs starting with `-`). |
| `wardori_explain` | Inspect a specific finding by `rule_id` or `fingerprint` (CVSS, EPSS, CISA KEV, reachability, what your code uses of the package, aliases, remediation). |
| `wardori_fix_plan` | Compute a read-only dependency upgrade plan (automatic and manual upgrades) without modifying files; fails closed to `Manual` when a package CLI is missing. |
| `wardori_verify` | Fast fail-closed verification of git-changed files since the branch left the default branch (or `base`), committed or not, with optional `baseline` report diffing (`directory`, `base`, `baseline`, `only`, `offline`, `untrusted`, `limit`), returning token-minimal findings and setting `incomplete: true` if any scanner fails, a lockfile is missing or Maven repositories refuse to answer. |
| `wardori_admit` | Check packages **before** installing them (`ecosystem`, `packages` of up to 20 `name`/`version`, `strict`, `offline`). Returns `ALLOW`, `WARN`, `BLOCK` or `UNKNOWN`. See below. |
| `wardori_tools_status` | Report which pinned, SHA-256-verified scanners are installed locally. |

Add this entry to your MCP client configuration (Claude Code `.mcp.json`, Cursor `.cursor/mcp.json`, Gemini CLI `settings.json`, or Codex config):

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

### Check packages before installing them

Agents sometimes invent package names, and attackers register those names and lookalikes of popular ones.
`wardori admit` (MCP: `wardori_admit`) checks a name before `npm install`, `pip install`, `go get` or `cargo add`:

```bash
wardori admit --eco pypi reqeusts flask==3.1.0
wardori admit --eco npm --format json --strict left-pad
```

- Exit status: `0` allowed (warnings included), `1` at least one `BLOCK`, `2` none blocked but some `UNKNOWN`.
  A registry that fails, is slow or sends something unreadable gives `UNKNOWN`, never `ALLOW`.
- Signals: no such package or version (0.9), npm security placeholder (0.9), lookalike of a popular name
  (0.5, +0.3 if also new or unused), first published under 30 days ago (0.3), under 100 downloads a week
  (0.25, npm and crates.io only), no provenance or no wheel (0.15), npm install script (0.1).
  `BLOCK` from 0.7, `WARN` from 0.4.
- Widely used packages are allowed without asking a registry. Their versions are **not** checked: use
  `wardori scan` or `verify` for known vulnerabilities and compromised releases.
- The result holds no text written by package authors (description, readme, scripts), so a package cannot
  instruct the agent that reads it. Only the checked name and version are echoed.
- Answers are cached: 24 hours, 10 minutes for a missing package, 1 hour for a new one; `UNKNOWN` never.
  `--offline` uses only the cache, `--no-cache` none of it.
- Names are sent to the public registry of the ecosystem (also the Go module proxy), so do not check
  names that are private.

## 2. Token-efficient CLI output (`--format agent`) & verification (`wardori verify`)

When an agent invokes the CLI directly instead of MCP, full JSON or SARIF output wastes context tokens on boilerplate. Use `--format agent` for a compact, deterministic representation containing only the fields an agent needs to triage and patch (ranked by 0–1000 score, with redacted secrets and explicit scanner failure status):

```bash
wardori scan . --format agent
```

`gate` tells what each finding means for the exit code: `fails`, or `passes: ` and the reason, such as `passes: the package is not imported`. Findings that fail come first, so `--limit` cuts them last. Nothing is dropped silently: `scan` and `verify` also print how many open findings do not violate the policy, and why.

After the agent edits code or upgrades dependencies, verify the fix instead of assuming it worked:

```bash
wardori verify --baseline before.json .
```

`wardori verify` re-runs the relevant checks fail-closed (`exit 2` if any scanner errors), confirms target findings are gone, and flags any newly introduced findings. It checks every file that changed since the branch left the default branch, committed or not, and unchanged files in which the change causes a new code or infrastructure finding. It reads `.wardori.yml` from that commit. Use `--base <ref>` to compare with another commit and `--staged` to check what is staged instead of the working tree. In a repository whose default branch is checked out and has no remote, commits cannot be told apart: only uncommitted changes are checked and the report says so.

Following data between files can take minutes in a large repository. `--fast` checks the code of each changed file by itself, which takes seconds, and says so in the report. Use it while editing or before a commit (`wardori hook install --fast`), and keep the full check in CI. It has no effect on more than 200 changed files.

For dependency upgrades, combine with `wardori fix . --apply --verify` so Wardori installs the upgrades in a temporary copy of the project, runs `verify_cmd` from `.wardori.yml` there, and changes your manifests and lockfiles only if it passes.

With `--format json` the result is one JSON object: `status` (`planned`, `applied`, `verified` or `not_applied`), `changed`, the plan as `automatic` and `manual`, and on a failure `failure` with the `step` (`edit`, `install`, `verify`, or `changed` when somebody edited the project meanwhile), `exitCode`, `timedOut` and the last 2,000 bytes of `output`. The exit code is `2` then.

## 3. Install local agent hooks (`wardori hook install`)

To run Wardori automatically inside your agent loop without relying on the model to remember to invoke it:

```bash
wardori hook install
```

Claude Code is set up only when a `.claude` directory exists in the project or in your home, or when you ask with `--claude-code` or `--target claude`.

`wardori hook install` configures local security hooks for supported coding agents (such as Claude Code and Cursor) so secret checks, targeted scans, or post-edit verification run automatically and fail closed when a scanner crashes. The Claude Code hook sends Claude back with the findings once per turn. If the check still fails after that, it lets Claude finish and warns you. See [how well this works](benchmarks.md#the-claude-code-hook). The Cursor rule is an instruction to the agent and cannot block it. The git hook checks the staged files. Local hooks can be skipped (`git commit --no-verify`), so keep the same check in CI. Preview changes with `wardori hook install --dry-run`, or inspect and remove installed hooks directly in the generated files (`.git/hooks/pre-commit`, `.claude/settings.json`, `.cursor/rules/wardori-verify.mdc`).

### Before a commit or push (Claude Code)

`wardori hook install --claude-code` installs only the Claude Code hooks. Besides the `Stop` hook this is a `PreToolUse` hook: when a shell command mentions `git` together with `commit` or `push`, it runs `wardori verify` on the repository that is committed or pushed, and stops the command if there are findings that fail the policy, the check is incomplete, or Wardori cannot run. The reason goes to Claude on stderr with exit code 2. Other commands pass, so the agent can still repair what was found.

- The hook holds the absolute path of the binary that installed it. Do not commit that entry for other machines. After the binary moves, for example after `brew upgrade`, the hook blocks every shell command until you run `wardori hook install --claude-code` again, in your own terminal. `wardori doctor` detects this and prints the command.
- It sets `onFailure: "block"`, which Claude Code 2.1.295 and later use for timeouts. Every other failure becomes exit code 2 in the command itself.
- The repository is found through chains (`&&`, `||`, `;`, `|`), wrappers such as `env`, `sudo`, `command` and `VAR=value`, `git -C <dir>`, `--work-tree`, `cd <dir>`, `bash -c`/`sh -c`, `eval` and `$(...)`. A `-C`, `--work-tree` or `--git-dir` that holds a variable, names a directory that does not exist yet, or points at a bare repository blocks the command.
- It is a check against mistakes, not a sandbox. It reads the command and expands nothing, so these are **not seen**: a git alias (`git ci`), a script, `Makefile` target or shell function that commits, a command or subcommand held in a variable set elsewhere, and other tools that commit or push (`gh`, `jj`, libraries). A `cd` to a variable is not followed: the directory before it is checked.
- It does not check packages before they are installed. A vulnerable or denied dependency is found in the changed files at commit time.

Remove the Claude Code hooks with `wardori hook uninstall --claude-code`; your own hooks and settings stay.

### Check the setup (`wardori doctor`)

`wardori doctor` checks the binary, the SHA-256 of the installed scanners and the hooks of the project, without changing anything. It exits 0 when healthy (warnings, such as a hook that is not installed, included) and 2 when something has to be fixed, with the command that fixes it.

### Which scanner binaries run

A scanner that `wardori tools install` put in place is checked against its pinned SHA-256 each time before it is used. If it was changed or removed, the scan fails; a copy on `PATH` does not replace it. The same holds if its directory is deleted, and after an upgrade that pins a new version: run `wardori tools install` again. A scanner that was never installed is taken from `PATH` without a check. Set `WARDORI_STRICT_TOOLS=1` to refuse that too.

## 4. Install the Agent Skill

Copy the skill folder into the directory your agent loads skills from, for example Claude Code:

```bash
git clone https://github.com/Nguyenybin2015/wardori /tmp/wardori
mkdir -p ~/.claude/skills
cp -r /tmp/wardori/skills/wardori-security-scan ~/.claude/skills/
```

Other agents that read `SKILL.md` files work the same way; check your agent's documentation for its skills directory.

## Or add a snippet to `CLAUDE.md` / `AGENTS.md`

```markdown
## Security scanning

Use Wardori for security scans. Install it if `wardori` is not on PATH:

    curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh

Scan with compact agent output (or call the `wardori mcp` server):

    wardori scan . --format agent

Exit codes: 0 = clean, 1 = policy violated, 2 = a scanner failed (never
treat 2 as clean). Findings are ranked by `score` (0-1000). Use
`--only secret` for a fast secrets-only check, `--baseline old.json` to
fail only on new findings, and `--untrusted` for code you do not trust.
Show the upgrade plan with `wardori fix .` (`wardori_fix_plan`); do not
run `wardori fix . --apply` or edit code unless I ask. After any approved
fix, run `wardori verify` (or `wardori_verify`) and the project's tests.
```

## What the agent gets

- **Noise cut before the prompt**: deduplicated, ranked findings across dependencies, code, containers, IaC, and secrets — delivered via 7 MCP tools or `--format agent`.
- **Explainable 0–1000 priority**: exact points from CVSS, EPSS, CISA KEV, fix availability, and reachability so the agent patches reachable, exploited issues first.
- **Closed verification loop**: `wardori_verify` / `wardori verify` and `--verify` rollback confirm fixes actually work instead of trusting unverified edits.
- **Fail-closed honesty**: exit code `2` and `WARNING` lines whenever a scanner fails or a manifest lacks a lockfile, never a silent pass.

See [Install the command line](install.md) for the full flag list and [Run in CI](ci.md) for using the same fail-closed gate in pipelines.
