# Wardori architecture

Wardori runs best-of-breed open source scanners, turns their output into one
finding model (`internal/model`), removes duplicates, ranks what is left, and
tracks it over time in a self-hosted dashboard.

    CLI (cmd/wardori) -> engine -> scanner adapters -> external binaries
                             |-> intel (EPSS, CISA KEV)
                             |-> reach (import analysis, govulncheck)
                             |-> policy (.wardori.yml)
                             `-> report (table json sarif html markdown)
    CLI --push--> server (REST + PostgreSQL) -> React dashboard (embedded)

## Rules for all code

- Go stdlib first. Allowed deps: cobra, yaml.v3, pgx/v5, x/mod, x/crypto, go-oidc, x/oauth2.
- Scanners are separate processes, exec'd without a shell, with a context, and
  with cwd set to an empty temp dir so config files in a scanned (untrusted)
  repo are not picked up by accident. Untrusted values never start with `-` in argv.
- A failed scanner is an error, never "no findings". Never fail open. A run with
  status ok and an error text was incomplete; every report format shows it.
- Secret values never reach a Finding, a log, or disk outside a 0700 temp dir.
- Never use Semgrep/Opengrep registry rules: their licences forbid commercial
  use. All SAST rules are original work.

## Go package contracts

    package scanner
      type Options struct {
        Target     string          // absolute directory, or image reference
        TargetType string          // directory | image
        Offline    bool
        Untrusted  bool            // never contact hosts named by the target
        Kinds      map[model.Kind]bool // nil = all
        Extra      map[string]bool     // opt-in scanners: checkov, grype, gitleaks-history
        Languages  []string            // only the code rules for these; nil = all
        Rules      []string            // only the code rules with these ids; nil = all
        NoTestFlows bool               // do not find out which flows start in tests
        Exclude    []string            // globs relative to target
        Jobs       int                 // 0 = DefaultJobs()
      }
      type Result struct { Run model.ScannerRun; Findings []model.Finding; Packages []model.Package }
      type Coverage struct { Unreadable, Unlocked []string; Excluded int }
      func Cover(ctx, Options) (Coverage, error)           // what no scanner could look at
      func UpdateOSV(ctx, target string) error             // databases for --offline
      func Run(ctx, Options) []Result                      // all applicable scanners, concurrently
      func SBOM(ctx, target, targetType, format string, w io.Writer) error // syft; cyclonedx-json | spdx-json

    package engine
      type Config struct { scanner.Options; Project, Environment, Branch, Commit, SourceRepo, ToolVersion string; Policy *policy.Policy; DeepReach bool }
      func Scan(ctx, Config) (*model.Report, error)        // run, merge, enrich, score, apply policy, sort by score desc
      func Merge([]model.Finding) []model.Finding          // dedup + fingerprints
      func Diff(base, head *model.Report) (added, fixed []model.Finding)

    package intel
      func Enrich(ctx, []model.Finding) error              // sets EPSS, KEV in place; cached 24h; error = could not enrich (a warning)
    package reach
      func Analyze(ctx, target string, pkgs []model.Package, fs []model.Finding, deep bool) error // sets Reachability and Uses in place
    package policy
      type Policy; func Load(dir string) (*Policy, error)  // .wardori.yml, missing file = defaults, unknown keys = error
      func Default() *Policy
      func (*Policy) Apply(fs []model.Finding, pkgs []model.Package, now time.Time) []model.Finding // ignores + license findings
      func (*Policy) Violations([]model.Finding) []model.Finding // those that must fail the build
      fields: FailOn Severity, FailOnFixableOnly bool, Ignore []IgnoreRule, Licenses{Deny,Allow []string}, Exclude []string, Scanners []string (opt-ins)
    package report
      func Write(w io.Writer, format string, r *model.Report, opt Options) error // table json sarif html markdown; Options{Color, Verbose bool; Limit, Known int}
    package fix
      type Upgrade struct { Ecosystem, Name, From, To, File string; Direct, Major bool; Fixes []string }
      type Plan struct { Upgrades []Upgrade; Manual []Upgrade }   // Manual = no automatic edit available
      func BuildPlan(r *model.Report, allowMajor bool) Plan
      func Apply(ctx, dir string, p Plan) (changedFiles []string, err error)
    package forge  // GitHub and GitLab
      type Repo struct { Provider, Host, Owner, Name string }
      func ParseRemote(url string) (Repo, error)
      type Client; func New(repo Repo, token string) (*Client, error)
      func (*Client) CreatePR(ctx, PR{Title, Body, Head, Base string}) (url string, err error)
      func (*Client) UpsertComment(ctx, prNumber int, marker, body string) error
      func OpenFixPR(ctx, dir, base, token string, p fix.Plan, body string) (url string, err error)
    package rules
      func Materialize(dir string) (path string, err error) // writes embedded opengrep YAML rules to dir
    package server
      type Config struct { DatabaseURL, Addr, PublicURL, GitToken, GitTokenHost, GitTokenOrg, GitHubWebhookSecret, SlackWebhook, SecretKey string; TrustedProxies []string; SecureCookies bool; Scan func(ctx, dir string, p ScanRequest) (*model.Report, error); Logger *slog.Logger }
      type ScanRequest struct { Project, Branch, Commit, SourceRepo string }
      func Run(ctx, Config) error                          // migrate, serve, worker; graceful shutdown
      func CreateUser(ctx, databaseURL, org, email, password, role string) error // creates org if missing

## Priority score (engine)

    base = CVSS*70, or critical 680 / high 540 / medium 350 / low 150 / unknown 200
    +150 KEV, +150*EPSS, +50 fix available, +100 called, +40 imported, +300 leaked key that still works
    then x0.5 not_called, x0.7 not_imported, x0.6 dev dependency, x0.5 test code; clamp 0..1000

## REST API

JSON, camelCase. Errors: `{"error":"message"}`. Browser auth: HttpOnly SameSite=Lax
session cookie, and every non-GET browser request needs header `X-Wardori: 1`.
CLI auth: `Authorization: Bearer wdr_...` (only hash stored). Everything is
scoped to the caller's organisation; other organisations' ids give 404.
Roles: viewer (read), developer (+start a scan), member (+triage, scan, projects), admin (+users, tokens, audit).

    POST   /api/login {email,password} -> User        POST /api/logout
    GET    /api/me -> User{id,email,role,org}
    GET    /api/overview -> {projects, open:{critical,high,medium,low,unknown}, byKind:{sca:n,...},
                             kev, fixable, fixedLast30d, mttrDays|null,
                             trend:[{date:"2026-01-02",critical,high,medium,low}] (30 days), topProjects:[Project]}
    GET    /api/projects -> [Project{id,name,targetType,repoUrl,branch,lastScanAt|null,lastScanStatus,open:{critical,..},score}]
    POST   /api/projects {name,repoUrl,branch} -> Project     GET|DELETE /api/projects/{id}
    POST   /api/projects/{id}/scan -> 202 {scanId}            (409 if no repoUrl)
    GET    /api/projects/{id}/scans -> [Scan{id,status:queued|running|done|failed,trigger,branch,commit,error,createdAt,finishedAt|null,counts:{critical,..},scanners:[ScannerRun]}]
    GET    /api/projects/{id}/packages?q=&limit=&offset= -> {total,items:[Package]}
    GET    /api/findings?project=&status=open|fixed|ignored&severity=a,b&kind=a,b&reach=&kev=1&key=active|refused&fixable=1&q=&sort=score|severity|newest&limit=50&offset=0
                   -> {total, items:[Issue]}
             Issue = model.Finding + {id,projectId,projectName,status,firstSeen,lastSeen,fixedAt|null,ignoreUntil|null}
    GET    /api/findings/{id} -> Issue + {history:[{at,actor,action,note}]}
    PATCH  /api/findings/{id} {status:"ignored"|"open", reason, until|null} -> Issue   (reason required to ignore)
    POST   /api/ingest  (Bearer) model.Report -> {projectId,scanId,new,fixed,open,url}
    GET    /api/tokens -> [{id,name,prefix,createdAt,lastUsedAt|null}]  POST {name} -> {...,token}  DELETE /api/tokens/{id}
    GET    /api/users  POST {email,password,role}  DELETE /api/users/{id}
    GET    /api/audit?limit=&offset= -> {total,items:[{at,actor,action,target,detail}]}
    POST   /api/webhooks/github (HMAC X-Hub-Signature-256) push -> queue scan
    GET    /healthz
