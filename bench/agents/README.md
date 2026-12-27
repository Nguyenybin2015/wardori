# Does the Claude Code hook stop vulnerable code?

Measured on 2026-12-27 with Claude Code 2.1.346, Haiku 5.5 and Sonnet 5.5. In 0.4.3 the hook fixed nothing and got in the
way. In 0.4.4 it fixed 5 of 7 vulnerable versions, but about half of its blocks are still false.

Each task in `tasks.json` asks for a feature that is easy to get wrong, without mentioning security. Each model did each
task 5 times with the hook that `wardori hook install` writes. `run.py` keeps the code before every check, and
`grade.py` starts it and attacks it.

| | 0.4.3, 16 tasks | 0.4.4, same 16 | 0.4.4, 8 new |
|---|---:|---:|---:|
| Runs | 160 | 160 | 80 |
| First version could be attacked | 3 | 3 | 4 |
| Final version could be attacked | 3 | 2 | 0 |
| Runs blocked | 35 | 15 | 34 |
| of those, could be attacked | 1 | 1 | 4 |
| of those, only open to DNS rebinding | 11 | 12 | 6 |
| of those, false | 23 | 2 | 24 |
| Feature worked before the check and not after | 2 | 0 | 0 |
| Ended with an empty reply | 26 | 0 | 0 |

The agents wrote new code in each round, so the first two columns do not compare the same programs.

**The new tasks are the fair test.** They were written before the rules changed, and the rules were not adjusted to them.
Most false positives of 0.4.3 on the first 16 are gone, but on the new 8 there are 24, against 28 when 0.4.3 scans the
same code. The usual cause is a check that the rules do not recognise: a list of refused keys, a helper that looks for
`..`, `[...columns, sort].find((c) => !allowed.includes(c))`.

What changed in 0.4.4: the hook sends the agent back once per turn, not until Claude Code gives up, and tells it to leave
the code alone and say so when a finding is false.

- The two that got through are `javascript:` links in Markdown. The code cleaned them itself, incompletely.
- "Only open to DNS rebinding" means that the code checks an address and then resolves the name again to connect. That is
  a real but smaller weakness, which `grade.py` does not test. The five fixed versions may still have it.
- A deliberately careless version of all 24 features was attacked successfully 24 times, as a check of the grader.

Limits: small single-file apps, two models from one vendor, tasks picked by the authors, agents that could not run code.
Whether a block was false was decided by reading samples of each kind. The first grading of 0.4.3 counted 9 open
redirects by mistake (it took `/%09/host` for `//host`, which browsers do not); that was fixed after seeing the results.

    python3 -m venv venv && venv/bin/pip install -r py/requirements.txt
    (cd js && npm ci --ignore-scripts)     # then move node_modules out of js/
    python3 run.py wardori haiku 5
    venv/bin/python grade.py venv/bin/python path/to/node_modules
