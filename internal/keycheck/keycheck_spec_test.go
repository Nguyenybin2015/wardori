package keycheck

// No test here contacts a provider: every client has a transport of its own.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type provider struct {
	rule, method, url string            // KEY in the address stands for the key
	headers           map[string]string // KEY as well
}

func bearer(more ...string) map[string]string {
	h := map[string]string{"Authorization": "Bearer KEY"}
	for i := 0; i < len(more); i += 2 {
		h[more[i]] = more[i+1]
	}
	return h
}

const slackURL = "https://slack.com/api/auth.test"

var providers = []provider{
	{"github-pat", "GET", "https://api.github.com/user", bearer()},
	{"github-fine-grained-pat", "GET", "https://api.github.com/user", bearer()},
	{"github-oauth", "GET", "https://api.github.com/user", bearer()},
	{"github-app-token", "GET", "https://api.github.com/installation/repositories?per_page=1", bearer()},
	{"gitlab-pat", "GET", "https://gitlab.com/api/v4/personal_access_tokens/self", map[string]string{"PRIVATE-TOKEN": "KEY"}},
	{"gitlab-pat-routable", "GET", "https://gitlab.com/api/v4/personal_access_tokens/self", map[string]string{"PRIVATE-TOKEN": "KEY"}},
	{"slack-bot-token", "POST", slackURL, bearer()},
	{"slack-user-token", "POST", slackURL, bearer()},
	{"slack-legacy-token", "POST", slackURL, bearer()},
	{"slack-legacy-bot-token", "POST", slackURL, bearer()},
	{"stripe-access-token", "GET", "https://api.stripe.com/v1/balance", bearer()},
	{"npm-access-token", "GET", "https://registry.npmjs.org/-/whoami", bearer()},
	{"openai-api-key", "GET", "https://api.openai.com/v1/models", bearer()},
	{"anthropic-api-key", "GET", "https://api.anthropic.com/v1/models", map[string]string{"x-api-key": "KEY", "anthropic-version": "2023-06-01"}},
	{"sendgrid-api-token", "GET", "https://api.sendgrid.com/v3/scopes", bearer()},
	{"huggingface-access-token", "GET", "https://huggingface.co/api/whoami-v2", bearer()},
	{"digitalocean-pat", "GET", "https://api.digitalocean.com/v2/account", bearer()},
	{"digitalocean-access-token", "GET", "https://api.digitalocean.com/v2/account", bearer()},
	{"postman-api-token", "GET", "https://api.getpostman.com/me", map[string]string{"X-Api-Key": "KEY"}},
	{"notion-api-token", "GET", "https://api.notion.com/v1/users/me", bearer("Notion-Version", "2022-06-28")},
	{"telegram-bot-api-token", "GET", "https://api.telegram.org/botKEY/getMe", nil},
}

func (p provider) slack() bool { return p.url == slackURL }

func (p provider) newKey() string {
	if strings.HasPrefix(p.rule, "telegram-") {
		return "12345:_-" + rand.Text()
	}
	return "k_" + rand.Text()
}

// network answers requests without sending them, and keeps them.
type network struct {
	mu     sync.Mutex
	sent   []*http.Request
	bodies []string
	answer func(*http.Request) (*http.Response, error)
}

func (n *network) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		r.Body.Close()
	}
	n.mu.Lock()
	n.sent, n.bodies = append(n.sent, r), append(n.bodies, string(body))
	n.mu.Unlock()
	return n.answer(r)
}

func (n *network) client() *http.Client { return &http.Client{Transport: n} }

func reply(r *http.Request, status int, body string, headers ...string) *http.Response {
	h := http.Header{}
	for i := 0; i < len(headers); i += 2 {
		h.Set(headers[i], headers[i+1])
	}
	return &http.Response{StatusCode: status, Status: fmt.Sprint(status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: h,
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}
}

func always(status int, body string, headers ...string) *network {
	return &network{answer: func(r *http.Request) (*http.Response, error) { return reply(r, status, body, headers...), nil }}
}

// checkOne checks a single key and returns its status and host.
func checkOne(t *testing.T, n *network, k Key) (Result, int) {
	t.Helper()
	got, failed := Check(t.Context(), n.client(), []Key{k})
	if len(got) != 1 {
		t.Fatalf("%s: %d results, want 1", k.Rule, len(got))
	}
	return got[0], failed
}

func want(t *testing.T, what string, got Result, failed int, status string) {
	t.Helper()
	wantFailed := 0
	if status == "" {
		wantFailed = 1
	}
	if got.Status != status || failed != wantFailed {
		t.Errorf("%s: status %q and %d failed, want %q and %d", what, got.Status, failed, status, wantFailed)
	}
}

func githubKeys(n int) (keys []Key) {
	for range n {
		keys = append(keys, Key{"github-pat", providers[0].newKey()})
	}
	return keys
}

func TestK2RedirectsAreNotFollowed(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, to := range []string{"https://api.github.com/other", "https://evil.example/"} {
			n := always(status, "", "Location", to)
			c := n.client()
			c.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
			got, failed := Check(t.Context(), c, githubKeys(1))
			if len(got) != 1 || len(n.sent) != 1 {
				t.Fatalf("%d to %s: %d results and %d requests, want 1 and 1", status, to, len(got), len(n.sent))
			}
			want(t, fmt.Sprintf("%d to %s", status, to), got[0], failed, "")
		}
	}
}

func TestK3KeysAreNotLogged(t *testing.T) {
	var out bytes.Buffer
	old, writer := slog.Default(), log.Writer()
	defer func() { slog.SetDefault(old); log.SetOutput(writer) }()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.SetOutput(&out)
	for _, p := range providers {
		key := p.newKey()
		n := &network{answer: func(r *http.Request) (*http.Response, error) { return nil, errors.New("no route to " + r.URL.String()) }}
		got, failed := checkOne(t, n, Key{p.rule, key})
		want(t, p.rule, got, failed, "")
		if s := fmt.Sprintf("%+v", got) + out.String(); strings.Contains(s, key) {
			t.Errorf("%s: the key is in the result or in the log", p.rule)
		}
	}
}

func TestK4OrderAndRepeatedKeys(t *testing.T) {
	good, bad, unknown := providers[0].newKey(), providers[0].newKey(), providers[0].newKey()
	n := &network{answer: func(r *http.Request) (*http.Response, error) {
		switch r.Header.Get("Authorization") + r.Header.Get("PRIVATE-TOKEN") {
		case "Bearer " + good:
			return reply(r, 200, "{}"), nil
		case "Bearer " + bad, good: // GitLab refuses the key that GitHub accepts
			return reply(r, 401, "{}"), nil
		}
		return reply(r, 500, ""), nil
	}}
	got, failed := Check(t.Context(), n.client(), []Key{
		{"github-pat", bad}, {"github-pat", good}, {"generic-api-key", good}, {"github-pat", unknown},
		{"gitlab-pat", good}, {"github-pat", bad}, {"github-pat", good}, {"github-pat", unknown},
	})
	var statuses []string
	for _, r := range got {
		statuses = append(statuses, r.Status)
	}
	if w := []string{Refused, Active, "", "", Refused, Refused, Active, ""}; !slices.Equal(statuses, w) {
		t.Errorf("statuses %q, want %q", statuses, w)
	}
	if len(n.sent) != 4 {
		t.Errorf("%d requests, want one for each of the 4 different keys", len(n.sent))
	}
	if failed != 1 {
		t.Errorf("%d failed, want 1: a repeated key counts once", failed)
	}
}

func TestK4NothingToCheck(t *testing.T) {
	if got, failed := Check(t.Context(), nil, nil); len(got) != 0 || failed != 0 {
		t.Errorf("no keys: %v, %d failed", got, failed)
	}
	got, failed := Check(t.Context(), nil, []Key{{"generic-api-key", rand.Text()}})
	if len(got) != 1 || got[0].Status != "" || failed != 0 {
		t.Errorf("a key without a provider: %v, %d failed, want no status and none failed", got, failed)
	}
}

func TestK4AtMostFourAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var now, most int
		n := &network{answer: func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			now++
			most = max(most, now)
			mu.Unlock()
			time.Sleep(time.Second)
			mu.Lock()
			now--
			mu.Unlock()
			return reply(r, 200, "{}"), nil
		}}
		if _, failed := Check(t.Context(), n.client(), githubKeys(20)); failed != 0 || len(n.sent) != 20 {
			t.Errorf("%d requests, %d failed, want 20 and 0", len(n.sent), failed)
		}
		if most > 4 {
			t.Errorf("%d requests at once, want at most 4", most)
		}
	})
}

func TestK4TenSecondsForEachKey(t *testing.T) {
	for _, tc := range []struct {
		after time.Duration
		want  string
	}{{9900 * time.Millisecond, Active}, {10100 * time.Millisecond, ""}} {
		synctest.Test(t, func(t *testing.T) {
			n := &network{answer: func(r *http.Request) (*http.Response, error) {
				select {
				case <-time.After(tc.after):
					return reply(r, 200, "{}"), nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}}
			got, failed := checkOne(t, n, githubKeys(1)[0])
			want(t, fmt.Sprintf("answer after %v", tc.after), got, failed, tc.want)
		})
	}
}

func TestK4AtMost200Keys(t *testing.T) {
	for _, tc := range []struct{ keys, failed int }{{200, 0}, {201, 1}, {205, 5}} {
		n := always(200, "{}")
		keys := githubKeys(tc.keys)
		got, failed := Check(t.Context(), n.client(), append(keys, keys[0])) // the repeated key does not count
		active := 0
		for _, r := range got {
			if r.Status == Active {
				active++
			}
		}
		if len(got) != tc.keys+1 || len(n.sent) != 200 || failed != tc.failed || active < 200 {
			t.Errorf("%d keys: %d results, %d active, %d requests, %d failed, want %d failed", tc.keys, len(got), active, len(n.sent), failed, tc.failed)
		}
	}
}

func TestK5Requests(t *testing.T) {
	for _, p := range providers {
		if !Supported(p.rule) {
			t.Errorf("Supported(%q) = false", p.rule)
		}
		key, n := p.newKey(), always(200, `{"ok":true}`)
		got, failed := checkOne(t, n, Key{p.rule, key})
		want(t, p.rule, got, failed, Active)
		if len(n.sent) != 1 {
			t.Errorf("%s: %d requests, want 1", p.rule, len(n.sent))
			continue
		}
		r := n.sent[0]
		if url := strings.Replace(p.url, "KEY", key, 1); r.Method != p.method || r.URL.String() != url {
			t.Errorf("%s: %s %s, want %s %s", p.rule, r.Method, r.URL, p.method, url)
		}
		if got.Host != r.URL.Host || r.Host != "" && r.Host != r.URL.Host {
			t.Errorf("%s: host %q in the result and %q in the request, want %s", p.rule, got.Host, r.Host, r.URL.Host)
		}
		if n.bodies[0] != "" {
			t.Errorf("%s: body %q, want none", p.rule, n.bodies[0])
		}
		for name, v := range p.headers {
			if h := r.Header.Get(name); h != strings.Replace(v, "KEY", key, 1) {
				t.Errorf("%s: header %s is %q, want %q", p.rule, name, h, v)
			}
			r.Header.Del(name)
		}
		if strings.Contains(fmt.Sprint(r.Header), key) {
			t.Errorf("%s: the key is in another header too: %v", p.rule, r.Header)
		}
	}
}

func TestK5SlackAnswers(t *testing.T) {
	for body, status := range map[string]string{
		`{"ok":true}`:                             Active,
		`{"ok":false,"error":"invalid_auth"}`:     Refused,
		`{"ok":false,"error":"account_inactive"}`: Refused,
		`{"ok":false,"error":"token_revoked"}`:    Refused,
		`{"ok":false,"error":"token_expired"}`:    Refused,
		`{"ok":false,"error":"not_authed"}`:       Refused,
		`{"ok":false,"error":"ratelimited"}`:      "",
		`{"ok":false}`:                            "",
		`{}`:                                      "",
		``:                                        "",
		`<html>ok</html>`:                         "",
	} {
		for _, p := range providers {
			if p.slack() {
				got, failed := checkOne(t, always(200, body), Key{p.rule, p.newKey()})
				want(t, p.rule+" "+body, got, failed, status)
			}
		}
	}
}

func TestK5RulesWithoutProvider(t *testing.T) {
	for _, rule := range []string{"", "generic-api-key", "aws-access-token", "private-key", "github"} {
		if Supported(rule) {
			t.Errorf("Supported(%q) = true", rule)
		}
		n := always(200, `{"ok":true}`)
		got, failed := checkOne(t, n, Key{rule, rand.Text()})
		if got.Status != "" || failed != 0 || len(n.sent) != 0 {
			t.Errorf("%q: status %q, %d failed, %d requests, want none", rule, got.Status, failed, len(n.sent))
		}
	}
}

func TestK6StatusCodes(t *testing.T) {
	limited := []string{"stripe-access-token", "openai-api-key", "gitlab-pat", "gitlab-pat-routable"} // 403: real, without the permission
	for _, p := range providers {
		for _, code := range []int{200, 201, 204, 400, 401, 403, 404, 429, 500, 503} {
			if code == 401 && p.slack() {
				continue // Slack says so in the body
			}
			status := map[int]string{200: Active, 401: Refused}[code]
			if code == 403 && slices.Contains(limited, p.rule) {
				status = Active
			}
			n := always(code, `{"ok":true}`)
			got, failed := checkOne(t, n, Key{p.rule, p.newKey()})
			want(t, fmt.Sprintf("%s: %d", p.rule, code), got, failed, status)
			if len(n.sent) != 1 {
				t.Errorf("%s: %d requests for status %d, want 1", p.rule, len(n.sent), code)
			}
		}
	}
}

func TestK6NetworkError(t *testing.T) {
	n := &network{answer: func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded }}
	got, failed := checkOne(t, n, githubKeys(1)[0])
	want(t, "network error", got, failed, "")
}

func TestK6KeysThatCannotBeSent(t *testing.T) {
	for _, p := range providers {
		bad := []string{" ", "\t", "\n", "\r\nX-Other: 1", "\x00", "\x1b", "\x7f"}
		if strings.HasPrefix(p.rule, "telegram-") {
			bad = append(bad, "/", "?", "#", "%", "/../")
		}
		for _, s := range bad {
			n := always(200, `{"ok":true}`)
			got, failed := checkOne(t, n, Key{p.rule, p.newKey() + s + rand.Text()})
			want(t, fmt.Sprintf("%s with %q", p.rule, s), got, failed, "")
			if len(n.sent) != 0 {
				t.Errorf("%s: a key with %q was sent", p.rule, s)
			}
		}
	}
}
