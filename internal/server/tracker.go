package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	targetJira    = "jira"
	targetGitHub  = "github"
	targetGitLab  = "gitlab"
	targetRedmine = "redmine"
	targetWebhook = "webhook"

	trackerTimeout  = 20 * time.Second // of one request
	maxTrackerReply = 1 << 20
)

func allowPrivateTickets() bool { return os.Getenv("WARDORI_ALLOW_PRIVATE_TICKETS") == "1" }

var trackerNames = map[string]string{targetJira: "Jira", targetGitHub: "GitHub", targetGitLab: "GitLab", targetRedmine: "Redmine", targetWebhook: "the webhook"}

// tracker is where one ticket is going to be created, and with what.
type tracker struct {
	target string
	label  string // for messages
	base   string // the link to the ticket is this and its number
	auth   string // Authorization header
	apiKey string // Redmine: instead of auth
	repo   string // GitHub, GitLab, Redmine: must say that the repository is not public
	create string
	body   any

	// for a webhook, instead of auth
	signKey   []byte
	messageID string
	sentAt    time.Time
}

var (
	jiraNumber   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,30}-[0-9]{1,18}$`)
	githubNumber = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	gitlabNumber = regexp.MustCompile(`^(?i:(?:-/)?issues/|-/work_items/)([1-9][0-9]{0,17})$`)
	githubPath   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// ticketLink checks that a link leads to a ticket under base, and returns it in the spelling of base.
func ticketLink(target, base, link string) (string, bool) {
	if target == targetWebhook {
		return webhookLink(base, link)
	}
	if len(link) <= len(base) || !strings.EqualFold(link[:len(base)], base) {
		return "", false
	}
	number := link[len(base):]
	switch target {
	case targetGitLab: // has several addresses for the same issue
		m := gitlabNumber.FindStringSubmatch(number)
		if m == nil {
			return "", false
		}
		return base + "-/issues/" + m[1], true
	case targetGitHub, targetRedmine:
		return base + number, githubNumber.MatchString(number)
	}
	return base + number, jiraNumber.MatchString(number)
}

// issuesRepo returns the host and the owner/name of a repository, if this
// server has a token to open issues in it for the organisation.
func (s *server) issuesRepo(org, repoURL string) (host, path string, ok bool) {
	u, err := url.Parse(repoURL)
	if err != nil || s.cfg.IssuesToken == "" || s.cfg.GitTokenHost == "" || org != s.cfg.GitTokenOrg {
		return "", "", false
	}
	host, path = canonicalHTTPSHost(u.Host), strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
	owner, name, _ := strings.Cut(path, "/")
	ok = host == canonicalHTTPSHost(s.cfg.GitTokenHost) && githubPath.MatchString(path) && strings.Trim(owner, ".") != "" && strings.Trim(name, ".") != ""
	return host, path, ok
}

// confirmedRepo returns the repository of a project if issues may be opened there.
func (s *server) confirmedRepo(ctx context.Context, q querier, c *caller, project int64) (host, path string, ok bool, err error) {
	var repo string
	err = q.QueryRow(ctx, "SELECT repo_url FROM projects WHERE id = $1 AND "+issuesConfirmed, project).Scan(&repo)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	} else if err != nil {
		return "", "", false, err
	}
	host, path, ok = s.issuesRepo(c.orgName, repo)
	return host, path, ok, nil
}

// ticketTargets are the trackers in which the caller can create a ticket for a finding now.
func (s *server) ticketTargets(ctx context.Context, q querier, c *caller, i *issue) ([]string, error) {
	out := []string{}
	if !i.CanTriage || i.Status != statusOpen || i.Ticket != nil && !i.Ticket.open() {
		return out, nil
	}
	if err := requireFlag(ctx, q, c.org, flagTickets); err == errFeatureOff {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	jira, err := loadJira(ctx, q, c.org)
	if err != nil {
		return nil, err
	}
	if jira != nil && s.aead != nil {
		out = append(out, targetJira)
	}
	_, _, ok, err := s.confirmedRepo(ctx, q, c, i.ProjectID)
	if err != nil {
		return nil, err
	}
	if ok {
		out = append(out, targetGitHub)
	}
	for _, target := range []string{targetGitLab, targetRedmine, targetWebhook} {
		cfg, err := loadTracker(ctx, q, c.org, target)
		if err != nil {
			return nil, err
		}
		if cfg != nil && s.aead != nil {
			out = append(out, target)
		}
	}
	return out, nil
}

// tracker prepares the ticket of a finding.
func (s *server) tracker(ctx context.Context, q querier, c *caller, target string, i *issue) (*tracker, error) {
	text := s.describe(i)
	if target == targetGitHub {
		host, path, ok, err := s.confirmedRepo(ctx, q, c, i.ProjectID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fail(http.StatusConflict, "issues cannot be opened in the repository of this project; a member of the whole organisation has to confirm it on the page of the project first")
		}
		api := "https://api.github.com"
		if host != "github.com" {
			api = "https://" + host + "/api/v3"
		}
		repo := api + "/repos/" + path
		return &tracker{target: target, label: "GitHub", base: "https://" + host + "/" + path + "/issues/", auth: "Bearer " + s.cfg.IssuesToken,
			repo: repo, create: repo + "/issues", body: map[string]string{"title": text.title, "body": text.markdown()}}, nil
	}
	if target == targetGitLab {
		cfg, token, err := s.configuredTracker(ctx, q, c.org, target)
		if err != nil {
			return nil, err
		}
		project := cfg.Site + "/api/v4/projects/" + url.PathEscape(cfg.Project)
		return &tracker{target: target, label: "GitLab", base: cfg.Site + "/" + cfg.Project + "/", auth: "Bearer " + token, repo: project, create: project + "/issues",
			body: map[string]any{"title": quietTitle(text.title), "description": text.markdown(), "confidential": true}}, nil
	}
	if target == targetRedmine {
		cfg, key, err := s.configuredTracker(ctx, q, c.org, target)
		if err != nil {
			return nil, err
		}
		project := cfg.Site + "/projects/" + cfg.Project
		return &tracker{target: target, label: "Redmine", base: cfg.Site + "/issues/", apiKey: key, repo: project + ".json", create: project + "/issues.json",
			body: map[string]any{"issue": map[string]any{"subject": text.title, "description": text.preformatted(), "is_private": true}}}, nil
	}
	if target == targetWebhook {
		cfg, secret, err := s.configuredTracker(ctx, q, c.org, target)
		if err != nil {
			return nil, err
		}
		return s.webhookTracker(cfg, secret, i, text)
	}
	cfg, err := loadJira(ctx, q, c.org)
	switch {
	case err != nil:
		return nil, err
	case cfg == nil:
		return nil, fail(http.StatusConflict, "an administrator has to set up Jira first")
	case s.aead == nil:
		return nil, fail(http.StatusConflict, "Jira needs WARDORI_SECRET_KEY to be set on the server")
	}
	token, err := s.aead.Open(nil, nil, cfg.token, jiraContext(c.org, cfg))
	if err != nil {
		return nil, fail(http.StatusConflict, "the stored token cannot be read, because the key of the server has changed; an administrator has to enter the Jira token again")
	}
	return &tracker{target: target, label: "Jira", base: cfg.Site + "/browse/", auth: "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Email+":"+string(token))),
		create: cfg.Site + "/rest/api/3/issue", body: map[string]any{"fields": map[string]any{
			"project": map[string]string{"key": cfg.ProjectKey}, "issuetype": map[string]string{"name": cfg.IssueType},
			"summary": text.title, "description": text.document(),
		}}}, nil
}

// send creates the ticket. With an error, unknown tells that it may exist
// nevertheless. A webhook can accept a ticket without a link.
func (s *server) send(ctx context.Context, t *tracker) (link string, unknown bool, err error) {
	if t.repo != "" {
		if err := s.checkNotPublic(ctx, t); err != nil {
			return "", false, err
		}
	}
	code, body, sent, err := s.callTracker(ctx, t, http.MethodPost, t.create, t.body)
	switch {
	case code/100 == 2 && t.target == targetWebhook: // even if the rest of the answer was lost
		if err != nil {
			return "", false, nil
		}
		return s.answeredLink(t, body), false, nil
	case code == http.StatusUnprocessableEntity && t.target == targetRedmine:
		return "", false, fail(http.StatusBadGateway, "Redmine refused the ticket (status %d); its project may have required fields, which Wardori does not fill in, or Redmine has no default priority", code)
	case t.target == targetWebhook && (code/100 == 3 || code/100 == 4):
		return "", false, fail(http.StatusBadGateway, "the webhook refused the ticket (status %d); check its address and the signing secret", code)
	case code/100 == 3 || code/100 == 4:
		return "", false, fail(http.StatusBadGateway, "%s refused the ticket (status %d); check the token, what it may access, and the project", t.label, code)
	case err != nil && !sent:
		return "", false, fail(http.StatusBadGateway, "%s cannot be reached: %s", t.label, err)
	case err == nil && code/100 == 2:
		var out struct {
			Key     string
			HTMLURL string `json:"html_url"`

			IID          json.RawMessage
			Confidential bool
			Issue        struct {
				ID        json.RawMessage
				IsPrivate bool `json:"is_private"`
			}
		}
		_ = json.Unmarshal(body, &out)
		link := out.HTMLURL
		switch t.target {
		case targetJira:
			link = t.base + out.Key
		case targetGitLab: // its web_url can name another host than the one it is reached at
			link = t.base + "-/issues/" + string(out.IID)
		case targetRedmine:
			link = t.base + string(out.Issue.ID)
		}
		if link, ok := ticketLink(t.target, t.base, link); ok {
			if t.target == targetGitLab && !out.Confidential || t.target == targetRedmine && !out.Issue.IsPrivate {
				s.log.Warn("the tracker did not make the ticket confidential; everybody who can see its project can read it", "target", t.target, "url", link)
			}
			return link, false, nil
		}
	}
	return "", true, fail(http.StatusBadGateway, "%s did not confirm the ticket, which may exist; look there before you create it again", t.label)
}

// checkNotPublic asks whether everybody could read the ticket.
func (s *server) checkNotPublic(ctx context.Context, t *tracker) error {
	code, body, _, err := s.callTracker(ctx, t, http.MethodGet, t.repo, nil)
	if err != nil {
		return fail(http.StatusBadGateway, "%s cannot be reached: %s", t.label, err)
	}
	var repo struct {
		Private    *bool
		Visibility string
		Project    struct {
			IsPublic *bool `json:"is_public"`
		}
	}
	known := code == http.StatusOK && json.Unmarshal(body, &repo) == nil
	switch t.target {
	case targetRedmine:
		if !known || repo.Project.IsPublic == nil {
			return fail(http.StatusBadGateway, "Redmine did not say whether the project is private (status %d); check that its REST API is on, the identifier of the project and what the API key may access", code)
		}
		if *repo.Project.IsPublic {
			return fail(http.StatusConflict, "this Redmine project is public; choose a private one for tickets about vulnerabilities")
		}
		return nil
	case targetGitLab:
		switch {
		case known && (repo.Visibility == "private" || repo.Visibility == "internal"):
			return nil
		case known && repo.Visibility == "public":
			return fail(http.StatusConflict, "this GitLab project is public; choose a private one for tickets about vulnerabilities")
		}
		return fail(http.StatusBadGateway, "GitLab did not say whether the project is private (status %d); check the path of the project and what the token may access", code)
	}
	if !known || repo.Private == nil {
		return fail(http.StatusBadGateway, "GitHub did not say whether the repository is private (status %d); check what WARDORI_ISSUES_TOKEN may access", code)
	}
	if !*repo.Private {
		return fail(http.StatusConflict, "this repository is public, and an issue would tell everybody about the vulnerability")
	}
	return nil
}

// withoutLocation hides where a redirect leads. It is not followed anyway, but
// http.Client fails without a status if the address is broken, and quotes it.
type withoutLocation struct{ http.RoundTripper }

func (t withoutLocation) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(r)
	if resp != nil {
		resp.Header.Del("Location")
	}
	return resp, err
}

// callTracker sends a request. sent tells that the tracker may have received
// it. A status is returned even if the rest of the answer could not be read.
func (s *server) callTracker(ctx context.Context, t *tracker, method, address string, in any) (code int, body []byte, sent bool, err error) {
	var payload []byte
	if in != nil {
		if payload, err = json.Marshal(in); err != nil {
			return 0, nil, false, err
		}
	}
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, false, err
	}
	switch {
	case t.signKey != nil:
		t.sign(req.Header, payload)
	case t.apiKey != "":
		req.Header.Set("X-Redmine-API-Key", t.apiKey)
	default:
		req.Header.Set("Authorization", t.auth)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "wardori")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *s.trackers
	client.Transport = withoutLocation{client.Transport}
	resp, err := client.Do(req)
	if err == nil {
		defer resp.Body.Close()
		code = resp.StatusCode
		body, err = io.ReadAll(io.LimitReader(resp.Body, maxTrackerReply+1))
		if err == nil && len(body) > maxTrackerReply {
			err = errors.New("the answer is too long")
		}
	}
	if err != nil || code/100 != 2 {
		if t.target == targetWebhook {
			address = hostOnly(address)
		}
		if e := (*url.Error)(nil); errors.As(err, &e) {
			err = e.Err // without the address
		}
		s.log.Warn("request to tracker failed", "target", t.target, "method", method, "url", address, "status", code, "err", err)
	}
	if err != nil {
		err = errors.New("the connection failed") // details are for the log: they may name internal addresses
	}
	return code, body, connected.Load(), err
}

// ---- what is in a ticket

type ticketContent struct {
	title, link, severity string
	facts                 []string          // one line each
	fields                map[string]string // the same by name
	sections              []ticketSection   // description, how to fix
}

type ticketSection struct {
	title, text string
	max         int // characters, with 5 more for every line
}

const (
	maxTicketTitle = 250
	maxTicketFact  = 300
)

var ticketKinds = map[model.Kind]string{model.KindSCA: "vulnerable dependency", model.KindCode: "code", model.KindContainer: "container image",
	model.KindIaC: "configuration", model.KindSecret: "secret", model.KindLicense: "licence"}

// describe says what is in the ticket of a finding. Never the code: it may be secret.
func (s *server) describe(i *issue) *ticketContent {
	severity := string(i.Severity)
	if severity == "" {
		severity = string(model.Unknown)
	}
	title, description, advice := i.Title, i.Description, i.Remediation
	if i.Kind == model.KindSecret { // reports of old clients quote the secret
		title, advice = secretTitle(i.RuleID), ""
		description = "Wardori found a hard-coded secret, which this ticket does not quote. Revoke it, create a new one and keep that out of the code."
	}
	t := &ticketContent{
		title: oneLine("["+strings.ToUpper(severity[:1])+severity[1:]+"] "+title, maxTicketTitle),
		link:  fmt.Sprintf("%s/issues/%d", s.cfg.PublicURL, i.ID), severity: severity, fields: map[string]string{},
	}
	fact := func(name, value string) {
		if value = oneLine(value, maxTicketFact); value != "" {
			t.facts, t.fields[name] = append(t.facts, name+": "+value), value
		}
	}
	fact("Project", i.ProjectName)
	fact("Environment", i.Environment)
	kind, ok := ticketKinds[i.Kind]
	if !ok {
		kind = string(i.Kind)
	}
	fact("Type", kind)
	fact("Rule", i.RuleID)
	if p := i.Package; p != nil {
		fact("Package", p.Name+" "+p.Version)
		fact("Fixed in", p.FixedVersion)
	}
	commit := ""
	if c := i.Location.ShortCommit(); c != "" {
		commit = " (commit " + c + ")"
	}
	switch l := i.Location; {
	case l.File != "" && l.StartLine > 0:
		fact("File", fmt.Sprintf("%s:%d%s", oneLine(l.File, maxTicketFact-40), l.StartLine, commit))
	case l.File != "":
		fact("File", oneLine(l.File, maxTicketFact-40)+commit)
	default:
		fact("Resource", l.Resource)
	}
	t.sections = []ticketSection{{"Description", description, 10_000}, {"How to fix", advice, 5_000}}
	return t
}

// quietTitle is for GitLab, which looks for mentions and references in titles
// too: an invisible character after the sign keeps it from finding any.
func quietTitle(title string) string {
	title = strings.NewReplacer("@", "@\u200b", "#", "#\u200b", "!", "!\u200b").Replace(title)
	if short := shortenTo(title, maxTicketTitle); short != title {
		return strings.TrimRight(strings.TrimSuffix(short, "…"), "@#!") + "…" // the cut can separate a sign from its character
	}
	return title
}

// markdown is for GitHub and GitLab. Everything from the report is in indented
// code blocks: they cannot be ended by what is in them, no mentions,
// references, links or images are looked for there, and no line starts with
// the / of a GitLab quick action.
func (t *ticketContent) markdown() string {
	var b strings.Builder
	block := func(lines []string) {
		b.WriteString("\n")
		for _, l := range lines {
			b.WriteString("    " + l + "\n")
		}
	}
	b.WriteString("Found by Wardori: " + t.link + "\n")
	block(t.facts)
	for _, s := range t.sections {
		if lines := s.lines(100); len(lines) > 0 {
			b.WriteString("\n**" + s.title + "**\n")
			block(lines)
		}
	}
	return b.String()
}

// preformatted is for Redmine, whose text is Textile or Markdown: a pre block
// works in both, if nothing in it ends the block.
func (t *ticketContent) preformatted() string {
	var b strings.Builder
	block := func(lines []string) {
		b.WriteString("\n<pre>\n" + quietPre(strings.Join(lines, "\n")) + "\n</pre>\n")
	}
	b.WriteString("Found by Wardori: " + t.link + "\n")
	block(t.facts)
	for _, s := range t.sections {
		if lines := s.lines(0); len(lines) > 0 {
			b.WriteString("\n" + s.title + ":\n")
			block(lines)
		}
	}
	return b.String()
}

var htmlEntity = regexp.MustCompile(`^&(#|[A-Za-z][A-Za-z0-9]*;)`)

// quietPre adds an invisible character after what Redmine acts on even in a pre
// block: tags, entities, macros, and mentions, which it looks for in the raw
// text. The links are for its old Markdown, which ignores the block. Nothing
// else is touched, so that commands can be copied.
func quietPre(text string) string {
	var b strings.Builder
	var last byte
	for i := range len(text) {
		c, next := text[i], byte(0)
		if i+1 < len(text) {
			next = text[i+1]
		}
		b.WriteByte(c)
		if c == '<' || c == '{' && next == '{' || c == ']' && (next == '(' || next == '[' || next == ':') ||
			c == '&' && htmlEntity.MatchString(text[i:]) || c == '@' && !wordByte(last) {
			b.WriteString("\u200b")
		}
		last = c
	}
	return b.String()
}

func wordByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}

// document is for Jira: plain text in the Atlassian Document Format.
func (t *ticketContent) document() any {
	type node map[string]any
	paragraph := func(text ...node) node { return node{"type": "paragraph", "content": text} }
	content := []node{paragraph(node{"type": "text", "text": "Found by Wardori: "},
		node{"type": "text", "text": t.link, "marks": []node{{"type": "link", "attrs": node{"href": t.link}}}})}
	add := func(lines ...string) {
		for _, l := range lines {
			if strings.TrimSpace(l) != "" { // Jira refuses empty text
				content = append(content, paragraph(node{"type": "text", "text": l}))
			}
		}
	}
	add(t.facts...)
	for _, s := range t.sections {
		if lines := s.lines(0); len(lines) > 0 {
			add(s.title + ":")
			add(lines...)
		}
	}
	return node{"type": "doc", "version": 1, "content": content}
}

func (s ticketSection) plain() string { return strings.Join(s.lines(0), "\n") }

// lines splits the text, and breaks lines at the first space after width characters, if any.
func (s ticketSection) lines(width int) (out []string) {
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n", "\t", "  ").Replace(strings.TrimSpace(s.text))
	left := s.max
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimRightFunc(dropControls(line), unicode.IsSpace)
		for {
			rest := ""
			if width > 0 && utf8.RuneCountInString(line) > width {
				n := 0
				at := strings.IndexFunc(line, func(r rune) bool { n++; return n > width && r == ' ' })
				if at >= 0 {
					line, rest = line[:at], line[at+1:]
				}
			}
			size := utf8.RuneCountInString(line)
			if size+5 > left {
				return append(out, shortenTo(line, max(left-5, 1)))
			}
			left -= size + 5
			out = append(out, line)
			if rest == "" {
				break
			}
			line = rest
		}
	}
	if len(out) == 1 && out[0] == "" {
		return nil
	}
	return out
}

func dropControls(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func oneLine(s string, limit int) string {
	return shortenTo(dropControls(strings.Join(strings.Fields(s), " ")), limit)
}

// shortenTo cuts a text to a number of characters.
func shortenTo(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit-1]) + "…"
}
