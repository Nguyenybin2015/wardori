// Package keycheck asks the service that issued a leaked key whether the key
// still works. A key goes to its own issuer only, at an address that is fixed
// here, and only to read something. Nothing is changed there.
package keycheck

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	Active  = "active"  // the issuer accepted the key
	Refused = "refused" // the issuer does not know it, or not any more
)

const (
	timeout     = 10 * time.Second // of one key
	parallel    = 4
	maxKeys     = 200
	maxResponse = 1 << 20
)

type Key struct{ Rule, Secret string }

// Result has an empty Status when nobody can tell.
type Result struct{ Status, Host string }

type issuer struct {
	host, path string // the path can contain {key}
	header     string // "" = Authorization: Bearer
	extra      [2]string
	// scoped: 403 is an answer to a real key that may not read this.
	scoped bool
	slack  bool
}

var issuers = func() map[string]issuer {
	github := issuer{host: "api.github.com", path: "/user"}
	gitlab := issuer{host: "gitlab.com", path: "/api/v4/personal_access_tokens/self", header: "PRIVATE-TOKEN", scoped: true}
	slack := issuer{host: "slack.com", path: "/api/auth.test", slack: true}
	digitalOcean := issuer{host: "api.digitalocean.com", path: "/v2/account"}
	return map[string]issuer{ // by rule of Gitleaks
		"github-pat": github, "github-fine-grained-pat": github, "github-oauth": github,
		"github-app-token": {host: "api.github.com", path: "/installation/repositories?per_page=1"},
		"gitlab-pat":       gitlab, "gitlab-pat-routable": gitlab,
		"slack-bot-token": slack, "slack-user-token": slack, "slack-legacy-token": slack, "slack-legacy-bot-token": slack,
		"stripe-access-token":      {host: "api.stripe.com", path: "/v1/balance", scoped: true},
		"npm-access-token":         {host: "registry.npmjs.org", path: "/-/whoami"},
		"openai-api-key":           {host: "api.openai.com", path: "/v1/models", scoped: true},
		"anthropic-api-key":        {host: "api.anthropic.com", path: "/v1/models", header: "x-api-key", extra: [2]string{"anthropic-version", "2023-06-01"}},
		"sendgrid-api-token":       {host: "api.sendgrid.com", path: "/v3/scopes"},
		"huggingface-access-token": {host: "huggingface.co", path: "/api/whoami-v2"},
		"digitalocean-pat":         digitalOcean, "digitalocean-access-token": digitalOcean,
		"postman-api-token":      {host: "api.getpostman.com", path: "/me", header: "X-Api-Key"},
		"notion-api-token":       {host: "api.notion.com", path: "/v1/users/me", extra: [2]string{"Notion-Version", "2022-06-28"}},
		"telegram-bot-api-token": {host: "api.telegram.org", path: "/bot{key}/getMe"},
	}
}()

// Supported reports whether Check can ask about keys that this rule finds.
func Supported(rule string) bool { _, ok := issuers[rule]; return ok }

// Check asks about every key, and about equal ones once. The results are in
// the order of keys. failed counts the keys that got no clear answer; why is
// not told, because an error could contain the key. A nil client is a default.
func Check(ctx context.Context, client *http.Client, keys []Key) (results []Result, failed int) {
	var c http.Client
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Jar = nil

	results = make([]Result, len(keys))
	places := map[Key][]int{}
	var order []Key
	for i, k := range keys {
		if !Supported(k.Rule) {
			continue
		}
		if places[k] == nil {
			order = append(order, k)
		}
		places[k] = append(places[k], i)
	}
	failed = max(0, len(order)-maxKeys)
	order = order[:min(len(order), maxKeys)]

	var wg sync.WaitGroup
	answers := make([]string, len(order))
	slots := make(chan struct{}, parallel)
	for i, k := range order {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			answers[i] = ask(ctx, &c, k)
		})
	}
	wg.Wait()
	for i, k := range order {
		if answers[i] == "" {
			failed++
			continue
		}
		for _, at := range places[k] {
			results[at] = Result{answers[i], issuers[k.Rule].host}
		}
	}
	return results, failed
}

func ask(ctx context.Context, client *http.Client, k Key) string {
	by := issuers[k.Rule]
	if k.Rule == "github-app-token" && strings.HasPrefix(k.Secret, "ghu_") {
		by = issuers["github-oauth"] // of a user, not of an installation
	}
	inPath := strings.Contains(by.path, "{key}")
	if k.Secret == "" || strings.ContainsFunc(k.Secret, func(r rune) bool {
		return r <= ' ' || r > '~' || inPath && strings.ContainsRune(`/?#%\`, r)
	}) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	method := http.MethodGet
	if by.slack {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+by.host+strings.Replace(by.path, "{key}", k.Secret, 1), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "wardori")
	switch {
	case inPath:
	case by.header != "":
		req.Header.Set(by.header, k.Secret)
	default:
		req.Header.Set("Authorization", "Bearer "+k.Secret)
	}
	if by.extra[0] != "" {
		req.Header.Set(by.extra[0], by.extra[1])
	}
	res, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized:
		return Refused
	case res.StatusCode == http.StatusForbidden && by.scoped && !blocked(res.Body):
		return Active
	case res.StatusCode != http.StatusOK:
		return ""
	case by.slack:
		return slackAnswer(res.Body)
	}
	return Active
}

// blocked reports whether a 403 is about the address or the country of the
// caller: then the issuer may not have looked at the key.
func blocked(body io.Reader) bool {
	b, err := io.ReadAll(io.LimitReader(body, maxResponse))
	text := strings.ToLower(strings.TrimSpace(string(b)))
	return err != nil || strings.HasPrefix(text, "<") || strings.Contains(text, "country") || strings.Contains(text, "ip address") ||
		strings.Contains(text, "ip_not_")
}

// slackAnswer reads the status from the body, because Slack always says 200.
func slackAnswer(body io.Reader) string {
	var in struct {
		OK    bool
		Error string
	}
	if err := json.NewDecoder(io.LimitReader(body, maxResponse)).Decode(&in); err != nil {
		return ""
	}
	if in.OK {
		return Active
	}
	if slices.Contains([]string{"invalid_auth", "account_inactive", "token_revoked", "token_expired", "not_authed"}, in.Error) {
		return Refused
	}
	return ""
}
