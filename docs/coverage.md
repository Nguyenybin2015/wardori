# What Wardori checks, and what it misses

A clean report means the scanners that ran found nothing. It does not mean the
code is safe. This page lists the known gaps.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | No finding broke the policy. |
| `1` | The policy was violated. |
| `2` | A scanner failed, or with `--strict` something could not be checked. |

Without `--strict`, a gap such as a `package.json` without a lockfile is a
`WARNING` in the report and does not change the exit code. `--no-fail` and
`--allow-partial` turn off exit `1` and the scanner-failure exit.

## Languages

| Language | Dependencies | Reachability | Automatic fix | Code rules |
|---|---|---|---|---|
| JavaScript, TypeScript | npm, pnpm, Yarn, `bun.lock` lockfiles | import level | npm, pnpm, Yarn (Bun: suggestion only) | yes |
| Python | pinned requirements and lockfiles | `imported` or `unknown` | pinned `requirements.txt`, Poetry, uv | yes |
| Go | `go.mod` | import level; call graph with `--deep` | `go.mod` | yes |
| Java, PHP, Ruby, C# | lockfiles | `unknown` | suggestion only | yes |
| Rust, Elixir, Dart | lockfiles | `unknown` | suggestion only | no |

Automatic fixes need the ecosystem's own command line tool. See the
[README](../README.md#limits) for limits of dependency, secret and
infrastructure scanning.

## Code analysis

Code rules run on [Opengrep](https://github.com/opengrep/opengrep). Inline
`nosem` comments are ignored; only `.wardori.yml` hides findings.

### All languages

- Data is followed across files through ES module and Python imports. It is not
  followed through CommonJS `require` with destructuring, `eval`, dynamic import
  or reflection.
- `*.min.js` and minified files are skipped.
- A JavaScript file that is broken from line 1 is skipped without a message.
- A file or rule that times out is reported as a gap, which is exit `2` only
  with `--strict`.
- A path check compares text. A symbolic link changed between the check and the
  use gets past it.

### What counts as a guard

The rules stop reporting a value after the code has checked it. They recognize a
check by its shape, not by what it does at run time. A function named like a
check is trusted by its name, and so is a list named like a list of allowed
values. Anything listed below as a miss is a finding you will not get.

The Python and JavaScript lists below are **Tier-B** limits: known gaps that are
documented and still open.

### Python: Tier-B limits

Not reported, although the value is not really checked:

- The refusal leaves only under a second condition:
  `if x not in ALLOWED: if debug: return`.
- The list is changed elsewhere (`alias.append(...)`, a global appended to in
  the same or another function), or was read from the request into a local
  variable first.
- The value is replaced after the check through another variable (`x = y`), by
  a `nonlocal` assignment, or with a statement between the new value and its
  use.
- A path made with `os.path.join` is tested with `startswith` without being
  normalized, and other statements stand between the two.
- A path check joined with `and`: `if not p.startswith(ROOT) and strict:`.

Reported although the code may be safe:

- A guard with an `else` branch that passes the value to any function, even
  only to log it: the guard no longer counts.
- A guard that keeps its result in a variable and, when it fails, does
  something other than `return`, `raise`, `abort()` or replacing the value, for
  example `sys.exit()` or `continue`.
- A new value taken from the request after a check is used in the next
  statement.

### JavaScript and TypeScript: Tier-B limits

Not reported, although the value is not really checked:

- A use inside `finally` after the guard left the `try`.
- An allow list that is a rest parameter, or that is changed through a second
  name or by another function.
- A checked `let` variable reassigned inside a closure by destructuring, through
  a parameter of the same name, or in a named inner function.
- With `Object.entries`, checking the key and then using the value.
- Redirect rules, aliasing caveat (`nv15`): `res.redirect(u.pathname)` is
  reported, but `const p = u.pathname; res.redirect(p)` is not, and `pathname`
  may start with `//`.
- SSRF through a DNS lookup check (dynamic lookup misses): the rule expects
  `const host = url.hostname`. It does not follow:
  - `nv48`: a `let` URL that is reassigned after the check.
  - `nv49`: a helper that only returns true or false, with the result ignored.
  - `nv50`: the name read another way, such as `const h = url.hostname`.

Reported although the code may be safe:

- `cond || !isAllowed(x)` and other guards that do not match the expected shape.
- A statement between `new URL(raw)` and the host check, when the code then
  fetches `raw`.
- A redirect guard split into several `if` statements that leave with `throw`.
- A regular expression kept in a named constant in a path check.
- `continue` as the exit of a prototype pollution guard.
- A list whose name contains `bad`, `ban`, `block` or `proto`, such as
  `ALLOWED_BANKS` or `ALLOWED_BADGES`. Such names are read as deny lists.

Maintainers: Opengrep 2.2.0 reads a regular expression literal bound by
`metavariable-pattern` one character late. The JavaScript rules that test such
a literal start their expression with `^.?/`. Check this when the engine is
upgraded.

### Go, Java, PHP, Ruby and C#

The guard rules of these languages have not had the adversarial review that
JavaScript and Python had. A check that never leaves the function, or that sits
on another branch, may hide a finding. Do not rely on them to verify your own
sanitizers. In Go, the engine also does not follow data into `defer` calls.
