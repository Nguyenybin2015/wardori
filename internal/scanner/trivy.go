package scanner

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

// Empty --config and --ignorefile stop trivy from loading files by default name.
var trivyCommon = []string{"--config=", "--ignorefile=", "--skip-version-check", "--disable-telemetry", "--timeout=1h", "--format=json"}

var trivyState struct {
	sync.Mutex
	db, checks time.Time // last refresh by this process
}

const refreshInterval = 10 * time.Minute

// refresh lets one scan at a time update a database, so that concurrent scans
// do not download it twice or read a half-written one.
func refresh(last *time.Time, update func() error) error {
	trivyState.Lock()
	defer trivyState.Unlock()
	if time.Since(*last) < refreshInterval {
		return nil
	}
	if err := update(); err != nil {
		return err
	}
	*last = time.Now()
	return nil
}

func (j *job) trivyVulnDB(ctx context.Context) error {
	if j.opts.Offline {
		return nil // --skip-db-update fails when there is no database
	}
	return refresh(&trivyState.db, func() error {
		out, err := j.exec(ctx, nil, "filesystem", "--config=", "--download-db-only", "--no-progress", "--skip-version-check", "--disable-telemetry")
		if err != nil {
			return err
		}
		if out.code != 0 {
			return j.fail(out, "update vulnerability database")
		}
		return nil
	})
}

// mavenProblem matches the failure of the repositories that a pom.xml names,
// for example their rate limit.
var mavenProblem = regexp.MustCompile(`(?i)\bmaven repositor(?:y|ies)\b`)

const mavenNote = "Maven repositories could not be used, so Java dependencies were read from local files only; results may be incomplete"

func (j *job) trivyVulns(ctx context.Context, command string, args ...string) (*trivyReport, error) {
	if err := j.trivyVulnDB(ctx); err != nil {
		return nil, err
	}
	report := j.path("trivy.json")
	args = slices.Concat([]string{command}, trivyCommon, []string{
		"--no-progress", "--cache-backend=memory", "--scanners=vuln", "--list-all-pkgs",
		"--skip-db-update", "--parallel=" + strconv.Itoa(j.opts.Jobs), "--output=" + report,
	}, args)
	// Resolving a pom.xml contacts the Maven repositories it names.
	if j.opts.Offline || j.opts.Untrusted {
		args = append(args, "--offline-scan")
	}
	if j.opts.Offline {
		args = append(args, "--skip-java-db-update")
	}
	out, err := j.exec(ctx, nil, append(args, "--", j.opts.Target)...)
	if err != nil {
		return nil, err
	}
	if out.code != 0 && !slices.Contains(args, "--offline-scan") && mavenProblem.MatchString(out.stderr) {
		// What the first run wrote must not pass for the result of the second.
		if err := os.Remove(report); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if out, err = j.exec(ctx, nil, append(args, "--offline-scan", "--", j.opts.Target)...); err != nil {
			return nil, err
		}
		if out.code == 0 {
			j.note = mavenNote
		}
	}
	if out.code != 0 {
		if j.opts.Offline && strings.Contains(out.stderr, "cannot be specified on the first run") {
			return nil, errors.New("offline: no trivy vulnerability database on this machine; run one scan online first")
		}
		return nil, j.failExit(out)
	}
	var r trivyReport
	if err := decode(report, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func runTrivyFS(ctx context.Context, j *job) error {
	r, err := j.trivyVulns(ctx, "filesystem", append(j.trivySkips(j.opts.Exclude), "--include-dev-deps")...)
	if err != nil {
		return err
	}
	j.parseTrivyVulns(r, model.KindSCA)
	return nil
}

func runTrivyImage(ctx context.Context, j *job) error {
	args := []string{}
	if j.opts.Offline {
		args = append(args, "--image-src=docker,containerd,podman")
	}
	r, err := j.trivyVulns(ctx, "image", args...)
	if err != nil {
		return err
	}
	j.parseTrivyVulns(r, model.KindContainer)
	return nil
}

// trivySkips passes excludes on where trivy's glob syntax agrees with ours. The
// rest is only filtered from the results.
func (j *job) trivySkips(patterns []string) []string {
	var args []string
	for _, p := range patterns {
		if strings.ContainsAny(p, `,"{}[]\`) {
			continue
		}
		if dir, ok := dirGlob(p); ok {
			args = append(args, "--skip-dirs="+dir)
		} else if norm := policy.NormalizeGlob(p); norm != "" && norm != "**" && norm != "." {
			args = append(args, "--skip-files="+norm)
		}
	}
	return args
}

type trivyReport struct {
	Results []struct {
		Target            string
		Class             string
		Type              string
		Packages          []trivyPackage
		Vulnerabilities   []trivyVuln
		Misconfigurations []trivyMisconf
	}
	Metadata struct {
		OS struct{ Family, Name string }
	}
}

type trivyIdentifier struct{ PURL, UID string }

type trivyPackage struct {
	ID, Name, Version, Relationship, FilePath string
	Identifier                                trivyIdentifier
	Dev                                       bool
	Licenses, DependsOn                       []string
	Locations                                 []struct{ StartLine, EndLine int }
}

type trivyVuln struct {
	VulnerabilityID, PkgName, PkgPath, InstalledVersion, FixedVersion string
	VendorIDs, CweIDs, References                                     []string
	PkgIdentifier                                                     trivyIdentifier
	Title, Description, Severity, SeveritySource, PrimaryURL          string
	CVSS                                                              map[string]struct{ V2Score, V3Score, V40Score float64 }
}

type trivyMisconf struct {
	ID, Title, Description, Message, Resolution, Severity, PrimaryURL, Status string
	References                                                                []string
	CauseMetadata                                                             struct {
		Resource           string
		StartLine, EndLine int
		Code               struct {
			Lines []struct {
				Content string
				IsCause bool
			}
		}
	}
}

func (j *job) parseTrivyVulns(r *trivyReport, kind model.Kind) {
	for _, res := range r.Results {
		osPkgs := res.Class == "os-pkgs"
		paths := dependencyPaths(res.Packages)
		type entry struct {
			pkg  model.Package
			line int
		}
		byUID := map[string]entry{}
		for _, p := range res.Packages {
			if p.Relationship == "root" || p.Relationship == "workspace" {
				continue
			}
			eco := Ecosystem(res.Type)
			if p.Identifier.PURL != "" {
				eco = Ecosystem(purlType(p.Identifier.PURL))
			}
			e := entry{pkg: model.Package{
				Name: p.Name, Version: displayVersion(eco, p.Version), Ecosystem: eco,
				Direct: p.Relationship == "direct", Dev: p.Dev, Licenses: uniq(p.Licenses), Path: paths[p.ID],
			}}
			// The target of OS packages names the image and release, which changes.
			if !osPkgs {
				e.pkg.File = j.rel(res.Target)
				if p.FilePath != "" {
					e.pkg.File = j.rel(p.FilePath)
				}
			}
			if len(p.Locations) > 0 {
				e.line = p.Locations[0].StartLine
			}
			byUID[p.Identifier.UID] = e
			j.packages = append(j.packages, e.pkg)
		}
		for _, v := range res.Vulnerabilities {
			e, ok := byUID[v.PkgIdentifier.UID]
			if !ok {
				eco := Ecosystem(purlType(v.PkgIdentifier.PURL))
				e.pkg = model.Package{Name: v.PkgName, Version: displayVersion(eco, v.InstalledVersion), Ecosystem: eco}
				if !osPkgs {
					e.pkg.File = j.rel(res.Target)
				}
			}
			pkg := e.pkg
			pkg.FixedVersion = fixedVersion(pkg.Ecosystem, v.InstalledVersion, strings.Split(v.FixedVersion, ","))
			f := model.Finding{
				Kind: kind, RuleID: v.VulnerabilityID, Title: v.Title, Description: v.Description,
				Severity: severity(v.Severity), CVSS: v.cvss(), CWE: v.CweIDs,
				References: append([]string{v.PrimaryURL}, v.References...),
				Package:    &pkg, Location: model.Location{File: pkg.File, StartLine: e.line},
			}
			if osPkgs {
				f.Location.Resource = strings.TrimSpace(r.Metadata.OS.Family + " " + r.Metadata.OS.Name)
			} else {
				// Distribution advisories cover many CVEs and are not aliases.
				f.Aliases = v.VendorIDs
			}
			j.findings = append(j.findings, f)
		}
	}
}

// cvss prefers the source that set the severity, then NVD, GHSA and Red Hat.
func (v *trivyVuln) cvss() float64 {
	for _, src := range []string{v.SeveritySource, "nvd", "ghsa", "redhat"} {
		if s := v.CVSS[src]; s.V3Score > 0 {
			return s.V3Score
		} else if s.V40Score > 0 {
			return s.V40Score
		}
	}
	best := 0.0
	for _, s := range v.CVSS {
		best = max(best, s.V3Score, s.V40Score)
	}
	if best == 0 {
		for _, s := range v.CVSS {
			best = max(best, s.V2Score)
		}
	}
	return best
}

// dependencyPaths finds the shortest way from a direct dependency to every
// package, breadth first.
func dependencyPaths(pkgs []trivyPackage) map[string][]string {
	byID := make(map[string]*trivyPackage, len(pkgs))
	paths := make(map[string][]string, len(pkgs))
	var queue []string
	for i := range pkgs {
		p := &pkgs[i]
		byID[p.ID] = p
		if p.Relationship == "direct" && p.ID != "" && paths[p.ID] == nil {
			paths[p.ID] = []string{p.Name + "@" + p.Version}
			queue = append(queue, p.ID)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, dep := range byID[id].DependsOn {
			p := byID[dep]
			if p == nil || paths[dep] != nil {
				continue
			}
			paths[dep] = append(slices.Clone(paths[id]), p.Name+"@"+p.Version)
			queue = append(queue, dep)
		}
	}
	return paths
}

// noNetwork keeps trivy from fetching Terraform modules. Their URLs come from
// the scanned repo, so a server must not follow them.
var noNetwork = []string{
	"GIT_ALLOW_PROTOCOL=none", "GIT_TERMINAL_PROMPT=0",
	"HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1", "ALL_PROXY=http://127.0.0.1:1", "NO_PROXY=",
	"http_proxy=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1", "all_proxy=http://127.0.0.1:1", "no_proxy=",
}

var trivyParseError = regexp.MustCompile(`(?m)ERROR.*(?:Error parsing file|Failed to parse file).*?file_path="([^"]*)"`)

func runTrivyConfig(ctx context.Context, j *job) error {
	report := j.path("trivy.json")
	common := slices.Concat([]string{"config"}, trivyCommon, []string{"--output=" + report})
	if !j.opts.Offline {
		// Scanning an empty directory only refreshes the checks bundle.
		err := refresh(&trivyState.checks, func() error {
			out, err := j.exec(ctx, nil, append(slices.Clone(common), "--", j.path("cwd"))...)
			if err == nil && out.code != 0 {
				err = j.fail(out, "update misconfiguration checks")
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	args := append(common, "--skip-check-update")
	args = append(args, j.trivySkips(slices.Concat(thirdPartyDirs(j.opts.Target), j.opts.Exclude))...)
	out, err := j.exec(ctx, noNetwork, append(args, "--", j.opts.Target)...)
	if err != nil {
		return err
	}
	if out.code != 0 {
		return j.failExit(out)
	}
	var r trivyReport
	if err := decode(report, &r); err != nil {
		return err
	}
	j.parseTrivyConfig(&r)
	var broken []string
	for _, m := range trivyParseError.FindAllStringSubmatch(ansi.ReplaceAllString(out.stderr, ""), -1) {
		broken = append(broken, m[1])
	}
	j.noteUnparsed(uniq(broken))
	return nil
}

func (j *job) parseTrivyConfig(r *trivyReport) {
	for _, res := range r.Results {
		for _, m := range res.Misconfigurations {
			if m.Status != "FAIL" {
				continue
			}
			var code []string
			for _, l := range m.CauseMetadata.Code.Lines {
				if l.IsCause {
					code = append(code, l.Content)
				}
			}
			desc := strings.TrimSpace(m.Description)
			if msg := strings.TrimSpace(m.Message); msg != "" && msg != desc {
				desc = msg + "\n\n" + desc
			}
			j.findings = append(j.findings, model.Finding{
				Kind: model.KindIaC, RuleID: m.ID, Title: m.Title, Description: redact(desc), Remediation: m.Resolution,
				Severity: severity(m.Severity), References: append([]string{m.PrimaryURL}, m.References...),
				Location: model.Location{
					File: j.rel(res.Target), StartLine: m.CauseMetadata.StartLine, EndLine: m.CauseMetadata.EndLine,
					Snippet: snippet(redact(strings.Join(code, "\n"))), Resource: m.CauseMetadata.Resource,
				},
			})
		}
	}
}

// noteUnparsed records files a scanner had to skip, or skip in part.
func (j *job) noteUnparsed(files []string) {
	if len(files) == 0 {
		return
	}
	shown := files[:min(3, len(files))]
	j.note = fmt.Sprintf("%d file(s) not fully analysed: %s", len(files), strings.Join(shown, ", "))
	if len(files) > len(shown) {
		j.note += ", …"
	}
}
