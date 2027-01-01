# The 60-second demo

Three things, run for real: no recorded output and no canned answers.

| Time | Beat | Command | Exit |
|---|---|---|---:|
| 0–20 s | A package name that an AI agent made up is stopped before the install | `wardori admit --eco npm …` | `1` (`BLOCK`) |
| 20–40 s | A scanner is missing, so the answer is `UNKNOWN_INCOMPLETE`, not a pass | `wardori scan . --receipt …` | `2` |
| 40–60 s | A fix is published only after relock, build, tests and a clean rescan | `wardori fix . --pr --policy-ref HEAD` | `0` |

The script holds each beat for 20 seconds so that it can be read. The commands are faster: without the pauses the three
beats took 1.4 s, 1.5 s and 5.7 s on the machine of the [benchmarks](../benchmarks.md), with databases and npm cache
already downloaded.

## Which build each beat was checked on

This was done on 2027-01-02, before Gates 1–5 were integrated. Each beat was run alone, with a binary built from the
commit named here:

| Beat | Command | Gate | Commit | Exit |
|---|---|---|---|---:|
| 1 | `wardori admit` | 3 | `704862b` | `1` |
| 2 | `wardori scan --receipt` | 2 | `0fb0fdd` | `2` |
| 3 | `wardori fix --pr` | 4 | `4261e93` | `0` |

No one of these commits is the release. **To run all three beats from a single binary you need the integrated `v0.6.0`
build, with Gates 1–5 merged.** A binary built from this demo's own branch alone has no `admit`, so the script stops at
its first check, before any beat.

## Run it in a terminal

```bash
wardori tools install
docs/demo/run-60s-demo.sh               # all three beats
docs/demo/run-60s-demo.sh 2             # one beat
DEMO_BEAT=0 WARDORI=./bin/wardori docs/demo/run-60s-demo.sh   # no pauses
```

It stops with exit `2` if Wardori does not have a command that a beat shows, or answers with another exit code than the
table says. It works in a temporary directory, which it removes, and leaves your git configuration alone.

It needs Linux, git, npm, python3, openssl, the scanners of `wardori tools install`, and network: the npm and PyPI
registries for beat 1, and the npm registry and vulnerability databases for beat 3. The first scan downloads those
databases, which takes much longer than the rest of the demo.

## Render the video

With [VHS](https://github.com/charmbracelet/vhs) installed, from the repository root:

```bash
vhs docs/demo/wardori-60s.tape          # writes docs/demo/wardori-60s.gif
```

No rendered file is in the repository yet. The tape was written without VHS on the machine, so it has not been
rendered: check the first render before you publish it.

## What is staged

- **The forge in beat 3 is a stand-in.** [`local-forge.py`](local-forge.py) answers the two GitHub API calls on
  `127.0.0.1`, with a certificate that the script creates and only that command trusts. The push goes to a bare
  repository in the temporary directory. No pull request exists anywhere. The relock, install, build, tests, rescan and
  the Remediation Evidence Block are Wardori's own.
- **The missing scanner in beat 2 is removed on purpose**, by pointing `WARDORI_HOME` at a directory with every scanner
  but Opengrep.
- **The invented package name in beat 1** did not exist when this was written. Should somebody register it, the beat
  fails and needs another name.
- The Claude Code hook of `wardori hook install` is not shown: it checks before `git commit` and `git push`, not before
  package installs. An agent checks packages with the MCP tool `wardori_admit` or the command above.
