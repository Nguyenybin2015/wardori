package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Tickets can go to any service that takes a request signed as Standard
// Webhooks 1.0 describes: https://www.standardwebhooks.com

// webhookKey returns the key in a secret such as whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw.
func webhookKey(secret string) (key []byte, ok bool) {
	encoded, ok := strings.CutPrefix(secret, "whsec_")
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return key, ok && err == nil && headerToken.MatchString(secret) && len(key) >= 24 && len(key) <= 64
}

// checkWebhook is check for a webhook. Its address is kept as it is, because
// the receiver may care about every character.
func (cfg *trackerConfig) checkWebhook() error {
	bad := func(why string) error { return fail(http.StatusBadRequest, "%s", why) }
	site := strings.TrimSpace(cfg.Site)
	u, err := url.Parse(site)
	if err != nil || u.Scheme != "https" || u.User != nil || len(site) > 2000 || !headerToken.MatchString(site) || strings.ContainsAny(site, `#\`) {
		return bad("site must be the address of the webhook, such as https://hooks.example.com/tickets")
	}
	if err := validateHost(u, allowPrivateTickets()); err != nil {
		return bad("invalid site: " + err.Error())
	}
	cfg.Site = withHost(site, u)

	if cfg.Project = strings.TrimSpace(cfg.Project); cfg.Project == "" {
		return nil
	}
	u, err = url.Parse(cfg.Project)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || len(cfg.Project) > 500 || !headerToken.MatchString(cfg.Project) ||
		strings.ContainsAny(cfg.Project, `#?%\`) || !strings.HasSuffix(u.Path, "/") || strings.Contains(u.Path, "//") || dotSegments(u) {
		return bad("project must be empty or what links to tickets start with, such as https://tickets.example.com/browse/, with a / at the end")
	}
	cfg.Project = withHost(cfg.Project, u)
	return nil
}

// withHost returns an https address with its host in the usual spelling, and the rest as it was.
func withHost(address string, u *url.URL) string {
	rest := address[len("https://"):]
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		rest = rest[i:]
	} else {
		rest = ""
	}
	return "https://" + canonicalHTTPSHost(u.Host) + rest
}

func dotSegments(u *url.URL) bool {
	return slices.ContainsFunc(strings.Split(u.Path, "/"), func(s string) bool { return s == "." || s == ".." })
}

// hostOnly leaves out the path and the query, which often have a secret.
func hostOnly(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return "https://" + u.Host
}

// webhookLink checks a link from the receiver or from a member. Only an
// administrator decides where such links may lead: base.
func webhookLink(base, link string) (string, bool) {
	if base == "" || len(link) > 2000 || len(link) <= len(base) || !strings.EqualFold(link[:len(base)], base) || !headerToken.MatchString(link) || strings.Contains(link, `\`) {
		return "", false
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.User != nil || dotSegments(u) {
		return "", false
	}
	return base + link[len(base):], true
}

func (s *server) webhookTracker(cfg *trackerConfig, secret string, i *issue, text *ticketContent) (*tracker, error) {
	key, ok := webhookKey(secret)
	if !ok {
		return nil, fail(http.StatusConflict, "an administrator has to enter the signing secret of the webhook again")
	}
	now := time.Now().UTC().Truncate(time.Second)
	server := sha256.Sum256([]byte(s.cfg.PublicURL))
	field := text.fields
	return &tracker{target: cfg.target, label: trackerNames[cfg.target], base: cfg.Project, create: cfg.Site, signKey: key, sentAt: now,
		// The same for every attempt, so that the receiver can tell repetitions.
		messageID: fmt.Sprintf("ticket_%x_%d", server[:6], i.ID),
		body: map[string]any{"type": "ticket.create", "timestamp": now.Format(time.RFC3339), "data": map[string]any{
			"id": i.ID, "url": text.link, "title": text.title, "severity": text.severity,
			"project": field["Project"], "environment": field["Environment"], "kind": field["Type"], "rule": field["Rule"],
			"package": field["Package"], "fixedIn": field["Fixed in"], "file": field["File"], "resource": field["Resource"],
			"description": text.sections[0].plain(), "howToFix": text.sections[1].plain(),
		}}}, nil
}

// sign adds the headers of Standard Webhooks.
func (t *tracker) sign(h http.Header, body []byte) {
	timestamp := strconv.FormatInt(t.sentAt.Unix(), 10)
	mac := hmac.New(sha256.New, t.signKey)
	fmt.Fprintf(mac, "%s.%s.%s", t.messageID, timestamp, body)
	h.Set("webhook-id", t.messageID)
	h.Set("webhook-timestamp", timestamp)
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
}

// answeredLink returns the link in the answer of a webhook, or nothing: the answer needs none.
func (s *server) answeredLink(t *tracker, body []byte) string {
	var out struct{ URL any }
	if json.Unmarshal(body, &out) != nil || out.URL == nil || out.URL == "" {
		return ""
	}
	text, _ := out.URL.(string)
	link, ok := webhookLink(t.base, text)
	if !ok {
		s.log.Warn("the webhook answered with a link that does not start with the address in its settings", "webhook", hostOnly(t.create))
	}
	return link
}
