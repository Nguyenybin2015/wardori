package reach

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
)

const govulncheckTimeout = 10 * time.Minute

// vulnResult is what one govulncheck run says about one module directory.
type vulnResult struct {
	symbolLevel bool
	ids         map[string][]string        // OSV id -> itself and its aliases
	called      map[string]map[string]bool // OSV id -> module -> a vulnerable symbol is called
}

// runGovulncheck analyses each Go module that has findings.
func runGovulncheck(ctx context.Context, t *tree, modules map[string]*goModule, fs []*model.Finding) error {
	bin, err := exec.LookPath("govulncheck")
	if err != nil {
		return fmt.Errorf("deep reachability needs govulncheck: %w", err)
	}
	perDir := map[string][]*model.Finding{}
	for _, f := range fs {
		if base := path.Base(f.Package.File); base == "go.mod" || base == "go.sum" {
			perDir[path.Dir(f.Package.File)] = append(perDir[path.Dir(f.Package.File)], f)
		}
	}
	var errs []error
	for dir, findings := range perDir {
		m := modules[dir]
		if m == nil {
			continue
		}
		res, err := govulncheck(ctx, bin, filepath.Join(t.dir, filepath.FromSlash(dir)))
		if err != nil {
			errs = append(errs, fmt.Errorf("govulncheck in %s: %w", dir, err))
			continue
		}
		// The scan ran with CGO_ENABLED=0, so code behind cgo — in this
		// module or in a dependency — is invisible to it. Only trust the
		// absence of a call when no such code can exist. Dependencies are
		// checked after the run, when the modules it loaded are in the cache.
		trustAbsence := !m.cgoRisk && !depsCgoRisk(t, m)
		for _, f := range findings {
			res.apply(f, trustAbsence)
		}
		spreadCalled(findings)
	}
	return errors.Join(errs...)
}

func (r *vulnResult) apply(f *model.Finding, trustAbsence bool) {
	matched, called := false, false
	for id, names := range r.ids {
		if !slices.ContainsFunc(names, func(n string) bool {
			return strings.EqualFold(n, f.RuleID) || slices.ContainsFunc(f.Aliases, func(a string) bool { return strings.EqualFold(a, n) })
		}) {
			continue
		}
		// Without an entry for this module govulncheck considers its version
		// unaffected, which contradicts the scanner: leave the finding alone.
		if c, ok := r.called[id][f.Package.Name]; ok {
			matched, called = true, called || c
		}
	}
	switch {
	case called:
		f.Reachability = model.ReachCalled
	case matched && r.symbolLevel && trustAbsence:
		f.Reachability = model.ReachNotCalled
	}
}

// spreadCalled marks the findings that an advisory of a called one names as
// related, in the same module. The Go database tracks the flaw in Go under its
// own CVE and only relates it to the one for the protocol: CVE-2023-44487, known
// to be exploited, is CVE-2023-39325 there. The opposite proves nothing.
func spreadCalled(fs []*model.Finding) {
	var called []*model.Finding
	for _, f := range fs {
		if f.Reachability == model.ReachCalled {
			called = append(called, f)
		}
	}
	for _, f := range fs {
		if slices.ContainsFunc(called, func(c *model.Finding) bool {
			return c.Package.Name == f.Package.Name && slices.ContainsFunc(c.Related, func(id string) bool {
				return id == f.RuleID || slices.Contains(f.Aliases, id)
			})
		}) {
			f.Reachability = model.ReachCalled
		}
	}
}

var govulncheckAllowedEnv = []string{
	"PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
	"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "HOMEDRIVE", "HOMEPATH", "SYSTEMDRIVE",
	"TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
	"GOROOT", "GOPATH", "GOMODCACHE", "GOCACHE", "GOENV", "GOPROXY", "GOPRIVATE",
	"GONOPROXY", "GONOSUMDB", "GOSUMDB", "GOINSECURE",
}

func govulncheckEnv(all []string) []string {
	var env []string
	for _, kv := range all {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(govulncheckAllowedEnv, strings.ToUpper(name)) {
			env = append(env, kv)
		}
	}
	return append(env,
		"GOFLAGS=-buildvcs=false",
		"CGO_ENABLED=0",
		"GOTOOLCHAIN=local",
		"GOWORK=off",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=none",
	)
}

var (
	ansiRE    = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	controlRE = regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x7f]`)
)

func cleanGovulncheckStderr(raw, dir string) string {
	s := controlRE.ReplaceAllString(ansiRE.ReplaceAllString(raw, ""), " ")
	if dir != "" {
		s = strings.ReplaceAll(s, dir, "<target>")
		if slash := filepath.ToSlash(dir); slash != dir {
			s = strings.ReplaceAll(s, slash, "<target>")
		}
	}
	return scanner.Redact(strings.TrimSpace(s))
}

func govulncheck(ctx context.Context, bin, dir string) (*vulnResult, error) {
	ctx, cancel := context.WithTimeout(ctx, govulncheckTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-json", "./...")
	cmd.Dir = dir // the go command finds the module through the working directory
	// Keep only an allowlisted environment, disable cgo/toolchain/workspace
	// expansion, and skip VCS stamping so git is never invoked on untrusted repos.
	cmd.Env = govulncheckEnv(os.Environ())
	cmd.WaitDelay = 5 * time.Second
	stderr := &tail{max: 2000}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	res, parseErr := parseGovulncheck(stdout)
	if parseErr != nil {
		cancel()
	}
	if err := cmd.Wait(); err != nil && parseErr == nil {
		return nil, fmt.Errorf("%w: %s", err, cleanGovulncheckStderr(string(stderr.data), dir))
	}
	return res, parseErr
}

func parseGovulncheck(r io.Reader) (*vulnResult, error) {
	res := &vulnResult{
		ids:    map[string][]string{},
		called: map[string]map[string]bool{},
	}
	dec := json.NewDecoder(r)
	for {
		var msg struct {
			Config *struct {
				ScanLevel string `json:"scan_level"`
				ScanMode  string `json:"scan_mode"`
			} `json:"config"`
			OSV *struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
			} `json:"osv"`
			Finding *struct {
				OSV   string `json:"osv"`
				Trace []struct {
					Module   string `json:"module"`
					Function string `json:"function"`
				} `json:"trace"`
			} `json:"finding"`
		}
		if err := dec.Decode(&msg); errors.Is(err, io.EOF) {
			return res, nil
		} else if err != nil {
			return nil, fmt.Errorf("invalid output: %w", err)
		}
		if c := msg.Config; c != nil {
			res.symbolLevel = c.ScanLevel == "symbol" && (c.ScanMode == "" || c.ScanMode == "source")
		}
		if o := msg.OSV; o != nil {
			res.ids[o.ID] = append([]string{o.ID}, o.Aliases...)
		}
		// The first frame is the vulnerable symbol. It has a function only when
		// a call path from first-party code was found.
		if f := msg.Finding; f != nil && len(f.Trace) > 0 {
			if res.called[f.OSV] == nil {
				res.called[f.OSV] = map[string]bool{}
			}
			mod := f.Trace[0].Module
			res.called[f.OSV][mod] = res.called[f.OSV][mod] || f.Trace[0].Function != ""
		}
	}
}

// tail keeps the last max bytes written to it.
type tail struct {
	data []byte
	max  int
}

func (t *tail) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	if n := len(t.data) - t.max; n > 0 {
		t.data = append(t.data[:0], t.data[n:]...)
	}
	return len(p), nil
}
