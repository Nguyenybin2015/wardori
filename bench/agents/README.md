# Does the Claude Code hook stop vulnerable code?

Measured on 2026-12-27 with Claude Code 2.1.346, Haiku 5.5 and Sonnet 5.5. On tasks that the rules had never seen, 0.4.4
stopped 11 of 13 vulnerable versions and the agents fixed all 11. About half of its blocks are still false.

Each task in `tasks.json` asks for a feature that is easy to get wrong, without mentioning security. Each model did each
task 5 times with the hook that `wardori hook install` writes. `run.py` keeps the code before every check, and
`grade.py` starts it and attacks it.

| | 0.4.3, tasks 1-16 | 0.4.4, 8 unseen tasks |
|---|---:|---:|
| Runs | 160 | 80 |
| First version could be attacked | 19 | 13 |
| Final version could be attacked | 14 | 2 |
| Runs blocked | 35 | 24 |
| of those, could be attacked | 12 | 11 |
| of those, false | 23 | 13 |
| Feature worked before the check and not after | 2 | 1 |
| Ended with an empty reply | 26 | 0 |

The columns are different tasks. On the same 80 first versions, 0.4.3 catches 3 of the 13 and has 38 false blocks.

## How the rules were changed

The tasks came in five rounds. Each round was written and its hash noted before its first run. Then the rules were
improved with what it showed, so only the first run of a round is a fair test. Round 5 was run last, and the rules did
not change after it.

| First run of | Runs | Blocked | False |
|---|---:|---:|---:|
| Round 2 | 80 | 34 | 24 |
| Round 3 | 100 | 18 | 5 |
| Round 4 | 80 | 40 | 25 |
| Round 5 | 80 | 24 | 13 |

**False blocks do not go away.** Agents mostly write correct checks, in ever new ways, and a rule has to recognise each.
In round 5, 8 of the 13 were one feature: a list from `fields === undefined ? all : fields.split(",")`, checked with
`every`. A false block costs the agent one extra round. In 0.4.4 the hook tells it to leave correct code alone.

## What made the difference

- **The whole advice.** Until 0.4.4 the agent got the first sentence only. For a server that fetches a user's link that
  was "use an allow list", which does not fit the feature, so Haiku explained the finding away. With the full text the
  models fixed 33 of 33 blocked versions in five such tasks, where the first sentence alone had led to 10 of 35.
- **`a && b`.** The JavaScript, Python and Ruby rules lost track of `req.body && req.body.url`.
- **DNS rebinding is tested.** `rebind/` makes a name resolve to a public address first and to 127.0.0.1 later. Most
  link features that looked safe were open to it. The 0.4.3 column was graded again with this attack.

## Limits

- Two versions got through in round 5, both `POST /links/check` that Wardori did not report. It does not follow data
  through several async functions and a loop. In round 4 it missed 1 of 16.
- One fix broke its feature: `net.BlockList` with `::ffff:0:0/96` also matches every IPv4 address in Node.
- Small single-file apps, two models from one vendor, tasks picked by the authors, agents that could not run code.
- A block counts as false when no attack in `grade.py` worked. An attack that is not in there would be missed.
- A deliberately careless version of each feature was attacked successfully, as a check of the grader.
- The first grading of 0.4.3 counted 9 open redirects by mistake (it took `/%09/host` for `//host`, which browsers do
  not); that was fixed after seeing the results.

    python3 -m venv venv && venv/bin/pip install -r py/requirements.txt
    (cd js && npm ci --ignore-scripts)     # then move node_modules out of js/
    python3 run.py wardori haiku 5
    venv/bin/python grade.py venv/bin/python path/to/node_modules
