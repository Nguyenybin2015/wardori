# Does the Claude Code hook stop vulnerable code?

Measured on 2026-12-27 with Claude Code 2.1.346, Haiku 5.5 and Sonnet 5.5. On tasks that the rules had never seen,
Wardori stopped all 29 vulnerable versions and the agents fixed 24. About a quarter of its blocks were false.

Each task in `tasks.json` asks for a feature that is easy to get wrong, without mentioning security. Each model did each
task 5 times with the hook that `wardori hook install` writes. `run.py` keeps the code before every check, and
`grade.py` starts it and attacks it.

| | 0.4.3, tasks 1-16 | 0.4.4, 10 unseen tasks |
|---|---:|---:|
| Runs | 160 | 100 |
| First version could be attacked | 19 | 29 |
| Final version could be attacked | 14 | 5 |
| Runs blocked | 35 | 38 |
| of those, could be attacked | 12 | 29 |
| of those, false | 23 | 9 |
| Feature worked before the check and not after | 2 | 1 |
| Ended with an empty reply | 26 | 0 |

The columns are different tasks. On the same 100 first versions, 0.4.3 misses 17 of the 29 and has 11 false blocks.

The second column is the build that was frozen before round 6. 0.4.4 also has the fixes listed under
[After round 6](#after-round-6), which no new task has tested.

## How the rules were changed

The tasks came in six rounds. Each round was written and its hash noted before its first run. Then the rules were
improved with what it showed, so only the first run of a round is a fair test. Round 6 is the last one.

| First run of | Runs | Blocked | False |
|---|---:|---:|---:|
| Round 2 | 80 | 34 | 24 |
| Round 3 | 100 | 18 | 5 |
| Round 4 | 80 | 40 | 25 |
| Round 5 | 80 | 24 | 13 |
| Round 6 | 100 | 38 | 9 |

**False blocks do not go away.** Agents mostly write correct checks, in ever new ways, and a rule has to recognise
each. In round 5, 8 of the 13 were one feature, and in round 6, 7 of the 9: names checked in one loop over the rows
and used in a second. Of the 71 safe first versions in round 6, 13% were blocked. A false block costs the agent one
extra round. In 0.4.4 the hook tells it to leave correct code alone.

## What made the difference

- **The whole advice.** Until 0.4.4 the agent got the first sentence only. For a server that fetches a user's link that
  was "use an allow list", which does not fit the feature, so Haiku explained the finding away. With the full text the
  models fixed 33 of 33 blocked versions in five such tasks, where the first sentence alone had led to 10 of 35.
- **`a && b`.** The JavaScript, Python and Ruby rules lost track of `req.body && req.body.url`.
- **DNS rebinding is tested.** `rebind/` makes a name resolve to a public address first and to 127.0.0.1 later. Most
  link features that looked safe were open to it. The 0.4.3 column was graded again with this attack.

## After round 6

Tested only on the code that led to these changes, so expect less on new code:

- Names checked in an earlier loop over the same rows count as checked. 2 of the 9 false blocks remain.
- `hostname.replace(/^\[|\]$/, "")` without the `g` flag leaves a bracket, `net.isIP` returns 0 and the check is skipped.
- marked ignores its `walkTokens` option when `lexer()` and `parser()` are called instead of `parse()`.

With these, the final rules report every vulnerable version of rounds 2 to 6, the rewrites included.

## Limits

- Round 6 missed no first version, but two of the five that stayed open were rewrites that Wardori no longer reported.
  The other three were still reported: the hook sends Claude back once, then it warns the user.
- Rounds differ. The build before missed 2 of 13 in round 5 and 1 of 16 in round 4.
- One fix each in rounds 5 and 6 broke its feature, in the same way: `net.BlockList` with `::ffff:0:0/96` also matches every IPv4 address in Node.
- Large code bases are harder. On Directus, 0.4.4 no longer runs out of time and reports 16 more findings than 0.4.3. From
  a first reading most are false or harmless.
- Small single-file apps, two models from one vendor, tasks picked by the authors, agents that could not run code.
- A block counts as false when no attack in `grade.py` worked. An attack that is not in there would be missed.
- A deliberately careless version of each feature was attacked successfully, as a check of the grader.
- The first grading of 0.4.3 counted 9 open redirects by mistake (it took `/%09/host` for `//host`, which browsers do
  not); that was fixed after seeing the results.

    python3 -m venv venv && venv/bin/pip install -r py/requirements.txt
    (cd js && npm ci --ignore-scripts)     # then move node_modules out of js/
    python3 run.py wardori haiku 5
    venv/bin/python grade.py venv/bin/python path/to/node_modules
