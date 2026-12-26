# Reproducible Benchmarks

Measured output from **Wardori** (`a37aef3`, `v0.4.2` codebase) comparing raw
scanner findings vs. actionable findings after filtering (`NoiseSummary`), and
full JSON output (`--format json`) vs. token-minimal agent output
(`--format agent`).

Every run below was executed offline (`--offline`) with no network intelligence
enrichment (`EPSS`/`KEV`) and no local `osv-scanner` database, so numbers
reflect Trivy + Opengrep + Gitleaks + filtering alone and demonstrate Wardori's
fail-closed incomplete-scan reporting.

## Results (2026-12-26)

| Repository | Ecosystem | Commit | Raw findings | Actionable | Filtered | `--format json` | `--format agent` | Size reduction |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [`OWASP/NodeGoat`](https://github.com/OWASP/NodeGoat) | JavaScript / Node.js | `c5cb68a` | 387 | 249 | 138 low-risk/no-fix | 1,473,567 B (1.41 MiB) | 87,744 B (85.7 KiB) | **94.0%** (16.8× smaller) |
| [`pallets/flask`](https://github.com/pallets/flask) | Python | `49943b5` | 100 | 29 | 71 low-risk/no-fix | 220,253 B (215.1 KiB) | 23,251 B (22.7 KiB) | **89.4%** (9.5× smaller) |
| [`Nguyenybin2015/wardori`](https://github.com/Nguyenybin2015/wardori) | Go | `a37aef3` | 8 | 0 | 8 ignored | 56,563 B (55.2 KiB) | 280 B | **99.5%** (202× smaller) |

## What else was observed

- **Fail-closed offline reporting:** Because no offline OSV database was cached on the machine, all three `--format agent` runs explicitly set `"status": "incomplete"`, `"incomplete": true`, and surfaced the missing `osv-scanner` error instead of returning a silent pass.
- **Unpinned lockfile detection (`pallets/flask`):** Wardori emitted a coverage warning for unpinned dependencies in `examples/javascript/pyproject.toml` and `examples/tutorial/pyproject.toml`.
- **Self-scan coverage (`Nguyenybin2015/wardori`):** Checked 132 packages with 0 open findings (92 test/fixture files excluded by repo policy).

## Reproduce these runs

```sh
git clone --depth 1 https://github.com/OWASP/NodeGoat.git /tmp/nodegoat
git clone --depth 1 https://github.com/pallets/flask.git /tmp/flask

wardori scan /tmp/nodegoat --offline --format table
wardori scan /tmp/nodegoat --offline --format json > /tmp/ng.json
wardori scan /tmp/nodegoat --offline --format agent > /tmp/ng.agent
wc -c /tmp/ng.json /tmp/ng.agent

wardori scan /tmp/flask --offline --format table
wardori scan /tmp/flask --offline --format json > /tmp/fl.json
wardori scan /tmp/flask --offline --format agent > /tmp/fl.agent
wc -c /tmp/fl.json /tmp/fl.agent
```

For full online runs (including `osv-scanner` CVE/GHSA alias deduplication,
EPSS, CISA KEV, and `govulncheck` Go call-graph reachability), drop
`--offline` (and add `--deep` for Go repositories).

## Honest caveats

- These offline runs do **not** measure cross-scanner deduplication between Trivy and OSV-Scanner or EPSS/KEV re-ranking; online runs typically reduce noise further.
- Call-graph reachability is Go-only (`govulncheck`). JS/TS and Python use import-level reachability; other languages report `unknown`.
- Byte reduction is a direct proxy for LLM context-window token reduction across Claude Code, Cursor, Codex, and Gemini CLI, though exact token counts vary slightly by tokenizer.
