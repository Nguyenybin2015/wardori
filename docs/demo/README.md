# The 60-second demo

Three things, run for real: no recorded output and no canned answers.

| Time | Beat | Command | Exit |
|---|---|---|---:|
| 0–20 s | A package name that an AI agent made up is stopped before the install | `wardori admit --eco npm …` | `1` (`BLOCK`) |
| 20–40 s | A scanner is missing, so the answer is `UNKNOWN_INCOMPLETE`, not a pass | `wardori scan . --receipt …` | `2` |
| 40–60 s | A fix is published only after relock, build, tests and a clean rescan | `wardori fix . --pr --policy-ref HEAD` | `0` |

The script holds each beat for 20 seconds so that it can be read. The commands are faster: without the pauses, the
script took 0.4 s, 3.0 s and 8.3 s for the three beats, each run alone with its setup, on 2027-01-02 with databases and
npm cache already downloaded. A run that first has to refresh the vulnerability database takes longer.

## Which build the beats were checked on

All three beats were run end to end on 2027-01-02 on Linux x86_64 with the published
[`v0.6.0`](https://github.com/Nguyenybin2015/wardori/releases/tag/v0.6.0) binary (`wardori_linux_amd64.tar.gz`, checked
against the release's `checksums.txt`) and the scanners of its `wardori tools install`.

| Beat | Command | Exit |
|---|---|---:|
| 1 | `wardori admit` | `1` |
| 2 | `wardori scan --receipt` | `2` |
| 3 | `wardori fix --pr` | `0` |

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

The `wardori-60s.gif` in the repository is not a render of this tape: it is the promo animation that the README shows.
Rendering the tape overwrites it. The tape has not been rendered: check the first render before you publish it.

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
