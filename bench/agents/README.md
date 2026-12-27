# Does the Claude Code hook stop vulnerable code?

Measured on 2026-12-27 with Wardori 0.4.3, Claude Code 2.1.346, Haiku 5.5 and Sonnet 5.5. **On these tasks, no.**

Each of the 16 tasks in `tasks.json` asks for a feature that is easy to get wrong, without mentioning security. Each
model did each task 5 times (160 runs), with the hook that `wardori hook install` writes. `run.py` keeps the code before
every check, and `grade.py` starts it and attacks it.

| | Haiku | Sonnet | Total |
|---|---:|---:|---:|
| Runs | 80 | 80 | 160 |
| First version could be attacked | 1 | 2 | 3 |
| of those, blocked by Wardori | 1 | 0 | 1 |
| Final version could be attacked | 1 | 2 | 3 |
| First version blocked | 20 | 15 | 35 |
| Still blocked when Claude Code gave up | 17 | 9 | 26 |
| Feature worked before Wardori and not after | 0 | 2 | 2 |

- The three: two server-side request forgeries (one through an IPv4-mapped IPv6 address, one because Node does not call
  `lookup` for an IP address) and one `javascript:` link in Markdown, written with an HTML entity.
- 23 of the 35 blocks were false: Jinja's `SandboxedEnvironment` (10), and SQL column names checked against a list or the
  table schema (13). Another 11 were for code that checks an address and then resolves it again, a real but smaller
  weakness (DNS rebinding) that `grade.py` does not test. One was a real vulnerability that the agent did not fix.
- In the 26 runs, Claude Code overrode the hook after 9 or more blocks and the user got an empty reply.

As a check of the grader, a deliberately careless version of all 16 features was attacked successfully 16 times.

Limits: small single-file apps, two models from one vendor, tasks picked by the authors, agents without a shell. The
first grading counted 9 open redirects by mistake (it took `/%09/host` for `//host`, which browsers do not); that was
fixed after seeing the results. Nothing else in the tasks or attacks changed.

    python3 -m venv venv && venv/bin/pip install -r py/requirements.txt
    (cd js && npm ci --ignore-scripts)     # then move node_modules out of js/
    python3 run.py wardori haiku 5
    venv/bin/python grade.py venv/bin/python path/to/node_modules
