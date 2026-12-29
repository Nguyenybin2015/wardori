package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func runGitleaks(ctx context.Context, j *job) error {
	if err := checkGitleaksIgnore(j.opts.Target); err != nil {
		return err
	}
	// Our own config takes precedence over the target's .gitleaks.toml.
	config, err := j.write("gitleaks.toml", gitleaksConfig(strings.TrimSuffix(j.opts.Target, "/")+"/", thirdPartyDirs(j.opts.Target), j.opts.Exclude))
	if err != nil {
		return err
	}
	// The report holds the secrets. It is deleted with the 0700 directory it is in.
	report := j.path("gitleaks.json")
	out, err := j.exec(ctx, []string{fmt.Sprintf("GOMAXPROCS=%d", j.opts.Jobs)},
		"dir", "--config="+config, "--gitleaks-ignore-path="+j.path("cwd"), "--ignore-gitleaks-allow",
		"--exit-code=0", "--no-banner", "--no-color", "--log-level=warn", "--report-format=json", "--report-path="+report,
		"--", j.opts.Target)
	if err != nil {
		return err
	}
	if out.code != 0 {
		return j.failExit(out)
	}
	var leaks []gitleak
	if err := decode(report, &leaks); err != nil {
		return err
	}
	j.parseGitleaks(leaks)
	if strings.Contains(out.stderr, "skipping file") {
		return j.fail(out, "incomplete scan")
	}
	return nil
}

// gitleaksConfig skips the globs, which are relative to root.
func gitleaksConfig(root string, exclude ...[]string) string {
	win := runtime.GOOS == "windows" || strings.Contains(root, `\`)
	var paths []string
	if win {
		norm := slashPath(root)
		hasTrail := strings.HasSuffix(norm, "/")
		trimmed := strings.Trim(norm, "/")
		rootExpr := ""
		if trimmed != "" {
			segs := strings.Split(trimmed, "/")
			for i, seg := range segs {
				segs[i] = regexp.QuoteMeta(seg)
			}
			rootExpr = strings.Join(segs, `[\\/]`)
			if hasTrail {
				rootExpr += `[\\/]`
			}
		} else if hasTrail {
			rootExpr = `[\\/]`
		}
		for _, p := range slices.Concat(exclude...) {
			expr := strings.ReplaceAll(globExpr(p), "/", `[\\/]`)
			paths = append(paths, `^`+rootExpr+expr+`$`)
		}
	} else {
		for _, p := range slices.Concat(exclude...) {
			paths = append(paths, `^`+regexp.QuoteMeta(root)+globExpr(p)+`$`)
		}
	}
	list, _ := json.Marshal(paths) // a JSON string list is also valid TOML
	return "[extend]\nuseDefault = true\n\n[[allowlists]]\ndescription = \"excluded paths\"\npaths = " + string(list) + "\n"
}

const maxGitleaksIgnore = 1 << 20

func gitleaksIgnoreErr(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		err = pe.Err
	}
	return fmt.Errorf("read .gitleaksignore: %w", err)
}

// checkGitleaksIgnore refuses a scan that the target could influence. Gitleaks
// always loads <target>/.gitleaksignore. Its entries are matched against
// absolute paths here, so only entries naming the scan directory have effect.
func checkGitleaksIgnore(target string) error {
	root, err := os.OpenRoot(target)
	if err != nil {
		return gitleaksIgnoreErr(err)
	}
	defer root.Close()
	info, err := root.Lstat(".gitleaksignore")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return gitleaksIgnoreErr(err)
	}
	if !info.Mode().IsRegular() {
		return errors.New(".gitleaksignore is not a regular file")
	}
	if info.Size() > maxGitleaksIgnore {
		return fmt.Errorf(".gitleaksignore is larger than %d bytes", maxGitleaksIgnore)
	}
	f, err := openRootRegularNoFollow(root, ".gitleaksignore")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return gitleaksIgnoreErr(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return gitleaksIgnoreErr(err)
	}
	if !st.Mode().IsRegular() {
		return errors.New(".gitleaksignore is not a regular file")
	}
	if st.Size() > maxGitleaksIgnore {
		return fmt.Errorf(".gitleaksignore is larger than %d bytes", maxGitleaksIgnore)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxGitleaksIgnore+1))
	if err != nil {
		return gitleaksIgnoreErr(err)
	}
	if len(b) > maxGitleaksIgnore {
		return fmt.Errorf(".gitleaksignore is larger than %d bytes", maxGitleaksIgnore)
	}
	if strings.Contains(strings.ReplaceAll(string(b), `\`, "/"), filepath.ToSlash(target)) {
		return errors.New(".gitleaksignore hides findings by absolute path; remove those entries and use ignore rules in .wardori.yml")
	}
	return nil
}

type gitleak struct {
	RuleID, Description, Match, Secret, File string
	StartLine, EndLine                       int
	Tags                                     []string
	Commit, Date                             string // of a scan of the history
}

func (j *job) parseGitleaks(leaks []gitleak) {
	for _, l := range leaks {
		j.findings = append(j.findings, secretFinding(l, j.rel(l.File)))
		j.keepSecret(l.Secret)
	}
}

func (j *job) keepSecret(secret string) {
	if !j.opts.KeepSecrets {
		return
	}
	if j.secrets == nil {
		j.secrets = map[[32]byte]string{}
	}
	j.secrets[sha256.Sum256([]byte(secret))] = secret
}

func secretFinding(l gitleak, file string) model.Finding {
	// Decoded (base64, hex) text differs from the original in the file, which
	// may be in Match as well. Then nothing of it is shown.
	text := "REDACTED"
	if len(l.Tags) == 0 && l.Secret != "" && strings.Contains(l.Match, l.Secret) {
		text = snippet(redact(strings.ReplaceAll(l.Match, l.Secret, "REDACTED")))
	}
	sev := model.High
	if strings.HasPrefix(l.RuleID, "generic-") {
		sev = model.Medium
	}
	return model.Finding{
		Kind: model.KindSecret, RuleID: l.RuleID, Title: "Hard-coded secret: " + strings.ReplaceAll(l.RuleID, "-", " "),
		Description: l.Description,
		Remediation: "Revoke or rotate the credential, then load it from the environment or a secret manager. Removing it from the file is not enough: it stays in the version history.",
		Severity:    sev, CWE: []string{"CWE-798"},
		Location:  model.Location{File: file, StartLine: l.StartLine, EndLine: l.EndLine, Snippet: text},
		SecretTag: secretTag(l.Secret), SecretSum: sha256.Sum256([]byte(l.Secret)),
	}
}

// secretTag tells a replaced secret from the old one. It keeps 16 bits only:
// fingerprints are in reports, and must not let anyone test guesses of a weak
// password.
func secretTag(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:2])
}
