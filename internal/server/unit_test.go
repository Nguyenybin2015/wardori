package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unsafe"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestParseRepoURL(t *testing.T) {
	for _, ok := range []string{
		"https://github.com/acme/app", "https://GitHub.com/acme/app.git", "https://git.example.com:8443/a/b/c", "https://8.8.8.8/x",
	} {
		if _, err := parseRepoURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "http://github.com/a/b", "ssh://git@github.com/a/b", "git@github.com:a/b", "file:///etc/passwd", "ext::sh -c id",
		"--upload-pack=id", "https://user:pw@github.com/a/b", "https://token@github.com/a/b", "https://github.com", "https://github.com/",
		"https:///a/b", "https://github.com/a?x=1", "https://github.com/a#x", "https://github.com/a b", "https://github.com/a\nb", "https://-host/a",
		"https://github.com/a%0ab", `https://github.com\@evil/a`, "https://localhost/a", "https://127.0.0.1/a", "https://10.0.0.1/a",
		"https://169.254.169.254/latest", "https://[::1]/a", "https://[::ffff:127.0.0.1]/a", "https://[fe80::1%25eth0]/a", "https://[fd00::1]/a",
		"https://100.100.100.200/a", "https://0.0.0.0/a", "https://[64:ff9b::7f00:1]/a",
	} {
		if u, err := parseRepoURL(bad); err == nil {
			t.Errorf("%q accepted as %s", bad, u)
		}
	}
	t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "1")
	if _, err := parseRepoURL("https://10.0.0.1/a"); err != nil {
		t.Error(err)
	}
}

func TestResolvePublic(t *testing.T) {
	if _, err := resolvePublic(t.Context(), "localhost"); err == nil {
		t.Error("localhost must be rejected")
	}
	for ip, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700:4700::1111": true, "192.168.1.1": false, "172.16.0.1": false, "224.0.0.1": false,
		"255.255.255.255": false, "168.63.129.16": false, "192.88.99.1": false, "::ffff:0:7f00:1": false, "3fff::1": false, "5f00::1": false, "::": false, "::127.0.0.1": false, "2002:7f00:1::": false, "ff02::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(ip)); got != want {
			t.Errorf("publicAddr(%s) = %v", ip, got)
		}
	}
}

func TestRepoKey(t *testing.T) {
	want := "github.com/acme/app"
	for _, raw := range []string{"https://github.com/acme/app", "https://GitHub.com/Acme/App.git", "https://github.com:443/acme/app/"} {
		u, err := parseRepoURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := repoKey(u); got != want {
			t.Errorf("repoKey(%s) = %s", raw, got)
		}
	}
}

func TestValidBranch(t *testing.T) {
	for b, want := range map[string]bool{"": true, "main": true, "feat/x-1": true, "-x": false, "--upload-pack=x": false, "a..b": false, "a b": false, "a.lock": false, "/a": false} {
		if validBranch(b) != want {
			t.Errorf("validBranch(%q) != %v", b, want)
		}
	}
}

func TestGitEnvToken(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "1")
	s := &server{cfg: Config{GitToken: "sekrit", GitTokenHost: "github.com", GitTokenOrg: "acme"}}
	for raw, want := range map[string]bool{
		"https://github.com/a/b": true, "https://github.com.evil.com/a/b": false, "https://sub.github.com/a/b": false, "https://github.com:8443/a/b": false,
	} {
		u, _ := parseRepoURL(raw)
		env, err := s.gitEnv(t.Context(), u, "acme", "/tmp")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(env, "\n"), "extraHeader"); got != want {
			t.Errorf("%s: token sent = %v", raw, got)
		}
	}
	u, _ := parseRepoURL("https://github.com/a/b")
	env, err := s.gitEnv(t.Context(), u, "other", "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(env, "\n"), "extraHeader") {
		t.Error("token sent for a project of another organisation")
	}
}

func TestNUL(t *testing.T) {
	if indexNUL([]byte(`{"a":"x\\u0000"}`)) >= 0 {
		t.Error("escaped backslash mistaken for NUL")
	}
	if indexNUL([]byte(`{"a":"\\\u0000"}`)) < 0 || indexNUL([]byte(`{"a":"\n\u0000"}`)) < 0 {
		t.Error("NUL not found")
	}
	if got := string(stripNUL([]byte(`"a\u0000b\\u0000\u0000"`))); got != `"ab\\u0000"` {
		t.Error(got)
	}
	indexNUL([]byte(`\`)) // must not panic
}

func TestCheckReport(t *testing.T) {
	r := testReport(finding("a"), finding("a"))
	r.Findings[0].References = []string{"javascript:alert(1)", "https://ok.example/x", "data:text/html,x", "//x"}
	r.Findings[0].Title = strings.Repeat("é", 1000)
	if err := checkReport(r); err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || len(r.Findings[0].References) != 1 || r.Findings[0].Title != strings.Repeat("é", 500) {
		t.Errorf("not normalised: %+v", r.Findings)
	}
	for name, change := range map[string]func(*model.Report){
		"kind":        func(r *model.Report) { r.Findings[0].Kind = "x" },
		"severity":    func(r *model.Report) { r.Findings[0].Severity = "" },
		"reach":       func(r *model.Report) { r.Findings[0].Reachability = "x" },
		"score":       func(r *model.Report) { r.Findings[0].Score = 1001 },
		"cvss":        func(r *model.Report) { r.Findings[0].CVSS = -1 },
		"fingerprint": func(r *model.Report) { r.Findings[0].Fingerprint = "" },
		"schema":      func(r *model.Report) { r.SchemaVersion = 2 },
		"project":     func(r *model.Report) { r.Project = " " },
		"target":      func(r *model.Report) { r.TargetType = "x" },
		"status":      func(r *model.Report) { r.Scanners[0].Status = "fine" },
		"scankind":    func(r *model.Report) { r.Scanners[0].Kinds = []model.Kind{"x"} },
		"future":      func(r *model.Report) { r.StartedAt = time.Now().Add(time.Hour) },
		"no start":    func(r *model.Report) { r.StartedAt = time.Time{} },
	} {
		r := testReport(finding("a"))
		change(r)
		if checkReport(r) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSPA(t *testing.T) {
	get := func(files fstest.MapFS, method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		serveSPA(files)(w, httptest.NewRequest(method, path, nil))
		return w
	}
	files := fstest.MapFS{"index.html": {Data: []byte("INDEX")}, "assets/a.js": {Data: []byte("JS")}, ".gitkeep": {Data: []byte("KEEP")}}
	for path, want := range map[string]string{"/": "INDEX", "/projects/1": "INDEX", "/assets/a.js": "JS", "/.gitkeep": "INDEX", "/index.html": "INDEX"} {
		if w := get(files, "GET", path); w.Code != 200 || w.Body.String() != want {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if w := get(files, "GET", "/assets/missing.js"); w.Code != 404 {
		t.Error(w.Code)
	}
	if w := get(files, "POST", "/"); w.Code != 405 {
		t.Error(w.Code)
	}
	if w := get(fstest.MapFS{}, "GET", "/"); w.Code != 503 || !strings.Contains(w.Body.String(), "no dashboard") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestOrigin(t *testing.T) {
	var log bytes.Buffer
	proxies, err := parseProxies([]string{"10.0.0.0/8", " 192.0.2.7", "", "2001:db8:f::/48"})
	if err != nil {
		t.Fatal(err)
	}
	trusting := &server{proxies: proxies, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	plain := &server{log: slog.New(slog.NewTextHandler(&log, nil))}
	for _, tc := range []struct {
		s         *server
		peer, xff string
		want      origin
	}{
		{plain, "9.9.9.9:1", "1.2.3.4", origin{"9.9.9.9", false}},
		{plain, "10.1.1.1:1", "1.2.3.4", origin{"10.1.1.1", true}}, // private, but nobody said it is a proxy
		{plain, "127.0.0.1:1", "", origin{"127.0.0.1", true}},
		{plain, "[2001:db8::1]:1", "", origin{"2001:db8::/64", false}},
		{trusting, "10.1.1.1:1", "6.6.6.6, 1.2.3.4", origin{"1.2.3.4", false}},
		{trusting, "10.1.1.1:1", "6.6.6.6, 1.2.3.4, 10.9.9.9, 192.0.2.7", origin{"1.2.3.4", false}},
		{trusting, "10.1.1.1:1", "garbage", origin{"10.1.1.1", false}},
		{trusting, "10.1.1.1:1", "", origin{"10.1.1.1", false}},
		{trusting, "9.9.9.9:1", "1.2.3.4", origin{"9.9.9.9", false}},
		{trusting, "127.0.0.1:1", "1.2.3.4", origin{"127.0.0.1", true}},
	} {
		r := &http.Request{RemoteAddr: tc.peer, Header: http.Header{}}
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := tc.s.origin(r); got != tc.want {
			t.Errorf("%s %q: %+v, want %+v", tc.peer, tc.xff, got, tc.want)
		}
	}
	if n := strings.Count(log.String(), "WARDORI_TRUSTED_PROXIES"); n != 1 {
		t.Errorf("%d warnings: %s", n, &log)
	}
	for _, bad := range []string{"x", "10.0.0.0/33", "::ffff:10.0.0.0/104"} {
		if _, err := parseProxies([]string{bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestLimiterSize(t *testing.T) {
	l := newLimiter(time.Hour)
	for i := range maxLimiterKeys + 5000 {
		l.allow(strconv.Itoa(i), 5)
	}
	if len(l.m) > maxLimiterKeys {
		t.Errorf("%d keys", len(l.m))
	}
}

// repeat is an endless JSON list, cut off at a size.
func repeat(head, item, tail string, size int) io.Reader {
	n := (size - len(head) - len(tail)) / len(item)
	return io.MultiReader(strings.NewReader(head), io.LimitReader(&loop{s: item}, int64(n*len(item)-1)), strings.NewReader(tail))
}

type loop struct {
	s string
	i int
}

func (l *loop) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c := copy(p[n:], l.s[l.i:])
		n, l.i = n+c, (l.i+c)%len(l.s)
	}
	return n, nil
}

// peakHeap samples the heap while f runs. Not for parallel tests.
func peakHeap(f func()) uint64 {
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	stop, done := make(chan bool), make(chan uint64)
	go func() {
		var peak uint64
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
			select {
			case <-stop:
				done <- peak
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
	f()
	stop <- true
	peak := <-done
	return peak - min(peak, before.HeapAlloc)
}

func TestReportMemory(t *testing.T) {
	const head = `{"schemaVersion":1,"project":"p","targetType":"directory","startedAt":"2026-01-01T00:00:00Z",`
	const finding = `{"fingerprint":"a","kind":"sca","ruleId":"x","severity":"low"`
	mb := 1 << 20
	// The most memory a finding can take per byte: all different, and with as many lists as allowed.
	var fat strings.Builder
	fat.WriteString(head + `"findings":[`)
	for i := range 20_000 {
		fmt.Fprintf(&fat, `{"fingerprint":"%d","kind":"sca","ruleId":"x","severity":"low","package":{"name":"a"},"aliases":["a"%s]},`, i, strings.Repeat(`,"b"`, 40))
	}
	for name, tc := range map[string]struct {
		body io.Reader
		max  int // MB
	}{
		"distinct findings": {strings.NewReader(strings.TrimSuffix(fat.String(), ",") + "]}"), 250},
		"empty findings":    {repeat(head+`"findings":[`, "{},", "]}", 4*mb), 10},
		"small findings":    {repeat(head+`"findings":[`, finding+"},", "]}", maxIngestBody), 150},
		"small packages":    {repeat(head+`"packages":[`, `{"name":"a"},`, "]}", maxIngestBody), 150},
		"scanners":          {repeat(head+`"scanners":[`, `{"name":"a","status":"ok"},`, "]}", 4*mb), 10},
		"aliases":           {repeat(head+`"findings":[`+finding+`,"aliases":[`, `"",`, "]}]}", maxIngestBody), 20},
		"many aliases":      {repeat(head+`"findings":[`, finding+`,"aliases":[`+strings.Repeat(`"",`, 5000)+`""]},`, "]}", 4*mb), 50},
		"licenses":          {repeat(head+`"packages":[`, `{"name":"a","licenses":[`+strings.Repeat(`"",`, 200)+`""]},`, "]}", 4*mb), 250},
		"unknown field":     {repeat(head+`"x":[`, `{},`, "]}", maxIngestBody), 20},
		"white space":       {repeat(head+`"x":1`, " ", "}", maxIngestBody), 20},
		"kinds":             {repeat(head+`"scanners":[{"name":"a","status":"ok","kinds":[`, `"sca",`, "]}]}", maxIngestBody), 40},
		"deep":              {repeat(head+`"x":`, "[", "}", maxIngestBody), 20},
	} {
		used := peakHeap(func() {
			if _, err := decodeReport(tc.body); err == nil && !slices.Contains([]string{"many aliases", "distinct findings", "licenses"}, name) {
				t.Errorf("%s: accepted", name)
			}
		})
		if used > uint64(tc.max*mb) {
			t.Errorf("%s: %d MB", name, used>>20)
		}
	}
}

func TestDecodeReport(t *testing.T) {
	r := testReport(finding("a"), finding("b"), finding("a"))
	b, _ := json.Marshal(r)
	got, err := decodeReport(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkReport(r); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(r)
	have, _ := json.Marshal(got)
	if string(have) != string(want) || len(got.Findings) != 2 {
		t.Errorf("\n%s\n%s", have, want)
	}
	upper := strings.Replace(string(b), `"findings"`, `"Findings"`, 1)
	if got, err := decodeReport(strings.NewReader(upper)); err != nil || len(got.Findings) != 2 {
		t.Errorf("other case: %v", err)
	}
	if _, err := decodeReport(strings.NewReader(strings.Replace(string(b), `"packages":[{`, `"packages":null,"y":[{`, 1))); err != nil {
		t.Error(err)
	}
	for name, bad := range map[string]string{
		"twice": strings.Replace(string(b), `{"schemaVersion"`, `{"FINDINGS":[],"schemaVersion"`, 1), "trailing": string(b) + "{}", "cut": string(b[:len(b)-1]),
		"list": "[]", "string": `{"findings":"x"}`, "object": `{"findings":{}}`, "null": "null", "empty": "", "type": `{"project":5}`, "null finding": `{"findings":[null]}`,
		"mismatch": `{"findings":[}`, "NUL": strings.Replace(string(b), "Bug a", `Bug \u0000`, 1),
	} {
		_, err := decodeReport(strings.NewReader(bad))
		var ae *apiError
		if !errors.As(err, &ae) || ae.code != 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNormEmail(t *testing.T) {
	// Kelvin sign and dotted capital I become k and i in lower case.
	for in, want := range map[string]string{" Mike@Example.com ": "mike@example.com", "mi\u212ae@example.com": "", "m\u0130ke@example.com": "", "mike@example.com\u00a0": ""} {
		if got := normEmail(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// A shortened value must not keep the memory of the original.
func TestCutCopies(t *testing.T) {
	text := strings.Repeat("x", 100)
	short := text
	cut(&short, 10)
	if len(short) != 10 || unsafe.StringData(short) == unsafe.StringData(text) {
		t.Errorf("text: length %d, or still part of the original", len(short))
	}
	list := make([]string, 100)
	few := list
	new(reportCheck).cutList(&few, 10)
	if len(few) != 10 || &few[0] == &list[0] {
		t.Errorf("list: length %d, or still part of the original", len(few))
	}
}
