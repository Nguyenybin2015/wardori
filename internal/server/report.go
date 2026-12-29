package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	maxFindings  = 100_000
	maxPackages  = 200_000
	maxScanners  = 100
	maxElement   = 1 << 20   // JSON of one finding, package or other field
	maxListItems = 3_000_000 // strings in all lists of a report together
	maxText      = 64 << 10
)

func badReport(format string, args ...any) error {
	return fail(http.StatusBadRequest, "invalid report: "+format, args...)
}

// elementReader fails when a single JSON value needs more than maxElement bytes.
type elementReader struct {
	r    io.Reader
	left int
}

var errElement = badReport("a finding, package or field is larger than %d MB", maxElement>>20)

func (e *elementReader) Read(p []byte) (int, error) {
	if e.left <= 0 {
		return 0, errElement
	}
	n, err := e.r.Read(p[:min(len(p), e.left)])
	e.left -= n
	return n, err
}

// reportDecoder reads a report piece by piece. A short text can describe
// something huge, so every limit applies before the next piece is read.
type reportDecoder struct {
	in    *elementReader
	dec   *json.Decoder
	raw   json.RawMessage
	check reportCheck
}

func decodeReport(r io.Reader) (*model.Report, error) {
	in := &elementReader{r: r}
	d := &reportDecoder{in: in, dec: json.NewDecoder(in)}
	rep := &model.Report{}
	err := d.report(rep)
	var ae *apiError
	if err != nil && !errors.As(err, &ae) {
		err = badReport("invalid JSON or wrong field type")
	}
	if err == nil {
		err = checkHeader(rep)
	}
	return rep, err
}

func (d *reportDecoder) token() (json.Token, error) {
	d.in.left = maxElement
	return d.dec.Token()
}

// value reads the next value into v.
func (d *reportDecoder) value(v any) error {
	d.in.left = maxElement
	if err := d.dec.Decode(&d.raw); err != nil {
		return err
	}
	return unmarshal(d.raw, v)
}

func (d *reportDecoder) report(rep *model.Report) error {
	if t, err := d.token(); err != nil {
		return err
	} else if t != json.Delim('{') {
		return badReport("it is not an object")
	}
	seen := map[string]bool{}
	for {
		t, err := d.token()
		if err != nil {
			return err
		}
		if t == json.Delim('}') {
			break
		}
		// encoding/json ignores case. So must this, or "Findings" would look like a report without any.
		key := strings.ToLower(t.(string))
		if seen[key] || len(seen) > 100 {
			return badReport("repeated or too many fields")
		}
		seen[key] = true
		switch key {
		case "findings":
			rep.Findings, err = elements(d, maxFindings, key, d.check.finding)
		case "packages":
			rep.Packages, err = elements(d, maxPackages, key, d.check.pkg)
		case "scanners":
			rep.Scanners, err = elements(d, maxScanners, key, d.check.scanner)
		default:
			var v json.RawMessage
			if err = d.value(&v); err == nil {
				field, _ := json.Marshal(map[string]json.RawMessage{key: v})
				err = json.Unmarshal(field, rep)
			}
		}
		if err != nil {
			return err
		}
	}
	if _, err := d.token(); err != io.EOF {
		return badReport("unexpected data after the report")
	}
	return nil
}

// elements reads an array, dropping the elements that keep rejects without an error.
func elements[T any](d *reportDecoder, limit int, name string, keep func(int, *T) (bool, error)) ([]T, error) {
	t, err := d.token()
	if err != nil || t == nil { // null
		return nil, err
	}
	if t != json.Delim('[') {
		return nil, badReport("%s is not a list", name)
	}
	var out []T
	for i := 0; ; i++ {
		d.in.left = maxElement
		if !d.dec.More() {
			_, err := d.token()
			return out, err
		}
		if i == limit {
			return nil, badReport("more than %d %s", limit, name)
		}
		var v T
		if err := d.value(&v); err != nil {
			return nil, err
		}
		if ok, err := keep(i, &v); err != nil {
			return nil, err
		} else if ok {
			out = append(out, v)
		}
	}
}

// checkReport applies to a report from the engine what decodeReport applies to one from outside.
func checkReport(r *model.Report) error {
	if len(r.Scanners) > maxScanners || len(r.Findings) > maxFindings || len(r.Packages) > maxPackages {
		return badReport("too many scanners, findings or packages")
	}
	var c reportCheck
	for i := range r.Scanners {
		if _, err := c.scanner(i, &r.Scanners[i]); err != nil {
			return err
		}
	}
	for i := range r.Packages {
		if _, err := c.pkg(i, &r.Packages[i]); err != nil {
			return err
		}
	}
	unique := r.Findings[:0]
	for i := range r.Findings {
		ok, err := c.finding(i, &r.Findings[i])
		if err != nil {
			return err
		}
		if ok {
			unique = append(unique, r.Findings[i])
		}
	}
	r.Findings = unique
	return checkHeader(r)
}

func checkHeader(r *model.Report) (err error) {
	if r.Project, err = cleanName("project", r.Project); err != nil {
		return err
	}
	switch {
	case r.SchemaVersion != 1:
		return badReport("unsupported schemaVersion %d", r.SchemaVersion)
	case r.TargetType != "directory" && r.TargetType != "image":
		return badReport("targetType must be directory or image")
	case len(r.Environment) > 100:
		return badReport("environment is too long")
	case r.StartedAt.IsZero():
		return badReport("startedAt is missing")
	case r.StartedAt.After(time.Now().Add(10 * time.Minute)):
		return badReport("startedAt is in the future; check the clock of the machine that ran the scan")
	case len(r.Branch) > 255 || len(r.Commit) > 100:
		return badReport("branch or commit is too long")
	case !validBranch(r.Branch):
		return badReport("invalid branch name")
	}
	if r.Scanners == nil {
		r.Scanners = []model.ScannerRun{} // stored as JSON, where nil would be null
	}
	if r.Notes == nil {
		r.Notes = []string{}
	} else {
		var nc reportCheck
		nc.cutList(&r.Notes, 50)
	}
	return nil
}

// reportCheck validates the elements of one report and trims oversized free
// text. Identifiers are rejected instead, since cutting them would change their meaning.
type reportCheck struct {
	items int
	seen  map[string]bool // fingerprints
}

func (c *reportCheck) scanner(i int, s *model.ScannerRun) (bool, error) {
	if s.Status != "ok" && s.Status != "error" && s.Status != "skipped" {
		return false, badReport("scanner %d has an unknown status", i)
	}
	if s.Name == "" || len(s.Name) > 100 || len(s.Version) > 200 {
		return false, badReport("scanner %d has an invalid name or version", i)
	}
	if len(s.Kinds) > len(kinds) {
		return false, badReport("scanner %d has too many kinds", i)
	}
	for _, k := range s.Kinds {
		if !kinds[string(k)] {
			return false, badReport("scanner %d has an unknown kind", i)
		}
	}
	cut(&s.Error, 2000)
	return true, nil
}

func (c *reportCheck) pkg(i int, p *model.Package) (bool, error) {
	if !c.validPackage(p) {
		return false, badReport("package %d has a missing or oversized field", i)
	}
	return true, c.checkItems()
}

func (c *reportCheck) validPackage(p *model.Package) bool {
	c.cutList(&p.Licenses, 100)
	c.cutList(&p.Path, 200)
	return p.Name != "" && len(p.Name) <= 1000 && len(p.Version) <= 500 && len(p.Ecosystem) <= 100 &&
		len(p.FixedVersion) <= 500 && len(p.File) <= 4096
}

func validKeyCheck(f *model.Finding) bool {
	k := f.KeyCheck
	return f.Kind == model.KindSecret && (k.Status == keycheck.Active || k.Status == keycheck.Refused) &&
		len(k.Host) <= 100 && hostPattern.MatchString(k.Host)
}

func validUses(uses []model.Use) bool {
	return len(uses) <= 10 && !slices.ContainsFunc(uses, func(u model.Use) bool {
		return utf8.RuneCountInString(u.Name) > 300 || len(u.File) > 4096 || u.Line < 0
	})
}

// finding returns false for a repeated fingerprint.
func (c *reportCheck) finding(i int, f *model.Finding) (bool, error) {
	if f.Reachability == "" {
		f.Reachability = model.ReachUnknown
	}
	switch {
	case f.Fingerprint == "" || len(f.Fingerprint) > 200:
		return false, badReport("finding %d has a missing or oversized fingerprint", i)
	case !kinds[string(f.Kind)]:
		return false, badReport("finding %d has an unknown kind", i)
	case !severities[string(f.Severity)]:
		return false, badReport("finding %d has an unknown severity", i)
	case !reaches[string(f.Reachability)]:
		return false, badReport("finding %d has an unknown reachability", i)
	case !(f.CVSS >= 0 && f.CVSS <= 10) || !(f.EPSS >= 0 && f.EPSS <= 1) || f.Score < 0 || f.Score > 1000:
		return false, badReport("finding %d has a cvss, epss or score out of range", i)
	case f.RuleID == "" || len(f.RuleID) > 500 || len(f.Location.File) > 4096 || len(f.Location.Resource) > 2000:
		return false, badReport("finding %d has a missing or oversized ruleId or location", i)
	case f.KeyCheck != nil && !validKeyCheck(f):
		return false, badReport("finding %d has an invalid keyCheck", i)
	case !validUses(f.Uses):
		return false, badReport("finding %d has invalid uses", i)
	case f.Package != nil && !c.validPackage(f.Package):
		return false, badReport("finding %d has an invalid package", i)
	}
	cut(&f.Title, 1000)
	cut(&f.Description, maxText)
	cut(&f.Remediation, maxText)
	cut(&f.Location.Snippet, 16<<10)
	cut(&f.IgnoreReason, 4000)
	f.References = webLinks(f.References)
	for _, l := range []*[]string{&f.Aliases, &f.CWE, &f.References, &f.Sources} {
		c.cutList(l, 100)
	}
	if c.seen[f.Fingerprint] {
		return false, nil
	}
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	c.seen[f.Fingerprint] = true
	return true, c.checkItems()
}

func (c *reportCheck) checkItems() error {
	if c.items > maxListItems {
		return badReport("too many aliases, references, licenses or path entries")
	}
	return nil
}

// webLinks drops links that would be dangerous or useless in a browser, such as javascript: URLs.
func webLinks(refs []string) []string {
	var out []string
	for _, ref := range refs[:min(len(refs), 1000)] {
		u, err := url.Parse(strings.TrimSpace(ref))
		if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && len(ref) <= 2000 {
			out = append(out, u.String())
		}
	}
	return out
}

func cut(s *string, n int) {
	if len(*s) <= n {
		return
	}
	for !utf8.RuneStart((*s)[n]) {
		n--
	}
	*s = strings.Clone((*s)[:n]) // or the whole text would stay in memory
}

func (c *reportCheck) cutList(l *[]string, n int) {
	if len(*l) > n {
		*l = slices.Clone((*l)[:n])
	}
	for i := range *l {
		cut(&(*l)[i], 2000)
	}
	c.items += len(*l)
}
