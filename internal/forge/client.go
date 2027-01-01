package forge

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	requestTimeout  = 30 * time.Second
	maxResponse     = 10 << 20
	pageSize        = 100
	maxPages        = 100
	maxGitHubBody   = 65000   // GitHub refuses comments over 65536 characters
	maxGitLabBody   = 1 << 20 // and GitLab descriptions over 1048576
	truncatedNotice = "\n\n_Truncated: the full report is too long for a comment._"
)

type Client struct {
	// BaseURL is the root of the REST API. New derives it from the host.
	BaseURL string

	repo  Repo
	token string
	http  *http.Client
	now   func() time.Time
}

type PR struct{ Title, Body, Head, Base string }

func New(repo Repo, token string) (*Client, error) {
	if repo.Provider != GitHub && repo.Provider != GitLab {
		return nil, fmt.Errorf("cannot tell whether %s runs GitHub or GitLab; set WARDORI_FORGE=github or gitlab", repo.Host)
	}
	if !hostRE.MatchString(repo.Host) || repo.Owner == "" || repo.Name == "" {
		return nil, errors.New("incomplete repository")
	}
	if token = strings.TrimSpace(token); token == "" {
		return nil, errors.New("an API token is required")
	}
	if strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("malformed API token")
	}
	return &Client{
		BaseURL: repo.apiBase(),
		repo:    repo,
		token:   token,
		http: &http.Client{
			Timeout: requestTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 || req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme {
					return errors.New("refusing redirect")
				}
				return nil
			},
		},
	}, nil
}

type apiError struct {
	status  int
	message string
}

func (e *apiError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.status, e.message) }

func statusOf(err error) int {
	if e, ok := errors.AsType[*apiError](err); ok {
		return e.status
	}
	return 0
}

type scrubbedError struct {
	msg   string
	cause error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.cause }

func (c *Client) scrub(s string) string {
	if c.token == "" {
		return s
	}
	forms := []string{
		c.token,
		url.QueryEscape(c.token),
		url.PathEscape(c.token),
		base64.StdEncoding.EncodeToString([]byte(c.token)),
		base64.StdEncoding.EncodeToString([]byte("x-access-token:" + c.token)),
		base64.StdEncoding.EncodeToString([]byte("oauth2:" + c.token)),
	}
	for _, f := range forms {
		if f != "" {
			s = strings.ReplaceAll(s, f, "***")
		}
	}
	return s
}

// do sends in as JSON and decodes the answer into out; both may be nil.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	_, err := c.send(ctx, method, path, query, in, out)
	return err
}

// send is do that also returns the headers of the answer.
func (c *Client) send(ctx context.Context, method, path string, query url.Values, in, out any) (header http.Header, err error) {
	defer func() {
		if err == nil {
			return
		}
		if ae, ok := errors.AsType[*apiError](err); ok {
			ae.message = c.scrub(ae.message)
			err = fmt.Errorf("%s: %s %s: %w", c.repo.Provider, method, path, ae)
			return
		}
		if cleaned := c.scrub(err.Error()); cleaned != err.Error() {
			var cause error
			switch {
			case errors.Is(err, context.Canceled):
				cause = context.Canceled
			case errors.Is(err, context.DeadlineExceeded):
				cause = context.DeadlineExceeded
			}
			err = fmt.Errorf("%s: %s %s: %w", c.repo.Provider, method, path, &scrubbedError{msg: cleaned, cause: cause})
			return
		}
		err = fmt.Errorf("%s: %s %s: %w", c.repo.Provider, method, path, err)
	}()
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	target := strings.TrimSuffix(c.BaseURL, "/") + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "wardori")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.repo.Provider == GitHub {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponse {
		return nil, errors.New("response too large")
	}
	if resp.StatusCode/100 != 2 {
		return nil, &apiError{resp.StatusCode, c.errorMessage(data)}
	}
	if out == nil {
		return resp.Header, nil
	}
	return resp.Header, json.Unmarshal(data, out)
}

func (c *Client) errorMessage(data []byte) string {
	var e struct {
		Message any `json:"message"`
		Error   any `json:"error"`
		Errors  any `json:"errors"`
	}
	msg := "no details"
	if json.Unmarshal(data, &e) == nil {
		var parts []string
		for _, v := range []any{e.Message, e.Error, e.Errors} {
			if s, ok := v.(string); ok {
				parts = append(parts, s)
			} else if v != nil {
				b, _ := json.Marshal(v)
				parts = append(parts, string(b))
			}
		}
		msg = cmp.Or(strings.Join(parts, " "), msg)
	}
	return truncate(c.scrub(msg), 500)
}

// truncate cuts s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (c *Client) repoPath(format string, args ...any) string {
	root := "/projects/" + url.PathEscape(c.repo.Owner+"/"+c.repo.Name)
	if c.repo.Provider == GitHub {
		root = "/repos/" + url.PathEscape(c.repo.Owner) + "/" + url.PathEscape(c.repo.Name)
	}
	return root + fmt.Sprintf(format, args...)
}

// CreatePR opens a pull or merge request. If one is already open for the head
// and base branches its URL is returned instead.
func (c *Client) CreatePR(ctx context.Context, pr PR) (string, error) {
	if existing, err := c.findPR(ctx, pr.Head, pr.Base); err != nil || existing != "" {
		return existing, err
	}
	created, err := c.postPR(ctx, pr)
	if s := statusOf(err); s == http.StatusConflict || s == http.StatusUnprocessableEntity {
		// Somebody else may have opened it in the meantime.
		if existing, findErr := c.findPR(ctx, pr.Head, pr.Base); findErr == nil && existing != "" {
			return existing, nil
		}
	}
	return created, err
}

func (c *Client) postPR(ctx context.Context, pr PR) (string, error) {
	var created struct {
		HTMLURL string `json:"html_url"`
		WebURL  string `json:"web_url"`
	}
	body, err := c.fit(pr.Body)
	if err != nil {
		return "", err
	}
	if c.repo.Provider == GitHub {
		err = c.do(ctx, http.MethodPost, c.repoPath("/pulls"), nil,
			map[string]any{"title": pr.Title, "body": body, "head": pr.Head, "base": pr.Base}, &created)
	} else {
		err = c.do(ctx, http.MethodPost, c.repoPath("/merge_requests"), nil,
			map[string]any{"title": pr.Title, "description": body, "source_branch": pr.Head, "target_branch": pr.Base,
				"remove_source_branch": true}, &created)
	}
	if err != nil {
		return "", err
	}
	return cmp.Or(created.HTMLURL, created.WebURL), nil
}

func (c *Client) findPR(ctx context.Context, head, base string) (string, error) {
	if c.repo.Provider == GitHub {
		var prs []struct {
			HTMLURL string `json:"html_url"`
			Head    struct {
				Ref string `json:"ref"`
			} `json:"head"`
			Base struct {
				Ref string `json:"ref"`
			} `json:"base"`
		}
		q := url.Values{"state": {"open"}, "head": {c.repo.Owner + ":" + head}}
		if base != "" {
			q.Set("base", base)
		}
		err := c.do(ctx, http.MethodGet, c.repoPath("/pulls"), q, nil, &prs)
		for _, pr := range prs {
			if pr.Head.Ref == head && (base == "" || pr.Base.Ref == base) {
				return pr.HTMLURL, err
			}
		}
		return "", err
	}
	var mrs []struct {
		WebURL       string `json:"web_url"`
		Branch       string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		Source       int64  `json:"source_project_id"`
		Target       int64  `json:"target_project_id"`
	}
	q := url.Values{"state": {"opened"}, "source_branch": {head}, "per_page": {fmt.Sprint(pageSize)}}
	if base != "" {
		q.Set("target_branch", base)
	}
	err := c.do(ctx, http.MethodGet, c.repoPath("/merge_requests"), q, nil, &mrs)
	for _, mr := range mrs {
		if mr.Branch == head && mr.Source == mr.Target && (base == "" || mr.TargetBranch == base) { // not a fork's branch
			return mr.WebURL, err
		}
	}
	return "", err
}

// fit shortens a body that the forge would refuse. A Remediation Evidence
// Block, which ends a body, is never cut: the text before it is, except for a
// leading marker line. It fails if that is not enough.
func (c *Client) fit(body string) (string, error) {
	limit := maxGitHubBody
	if c.repo.Provider == GitLab {
		limit = maxGitLabBody
	}
	if len(body) <= limit {
		return body, nil
	}
	i := strings.LastIndex(body, "\n"+evidenceHeading)
	if i < 0 && !strings.HasPrefix(body, evidenceHeading) {
		if c.repo.Provider == GitHub {
			return truncate(body, limit) + truncatedNotice, nil
		}
		return body, nil
	}
	head, block := body[:max(i, 0)], body[max(i, 0):]
	marker := 0
	if strings.HasPrefix(head, "<!--") {
		marker = strings.IndexByte(head, '\n') + 1
	}
	room := limit - len(truncatedNotice) - len("\n") - len(block)
	if room < marker {
		return "", fmt.Errorf("the Remediation Evidence Block (%d bytes) does not fit in a %s description (%d), and it is not published cut", len(block), c.repo.Provider, limit)
	}
	return truncate(head, room) + truncatedNotice + "\n" + block, nil
}

type comment struct {
	ID     int64  `json:"id"`
	Body   string `json:"body"`
	System bool   `json:"system"` // GitLab
	User   user   `json:"user"`   // GitHub
	Author user   `json:"author"` // GitLab
}

type user struct {
	ID   int64  `json:"id"`
	Type string `json:"type"` // GitHub
}

// UpsertComment updates our own comment that contains marker, or adds one.
// marker should be invisible, such as an HTML comment.
func (c *Client) UpsertComment(ctx context.Context, prNumber int, marker, body string) error {
	if marker == "" || prNumber <= 0 {
		return errors.New("a pull request number and a marker are required")
	}
	if !strings.Contains(body, marker) {
		body = marker + "\n" + body
	}
	list, update, method := c.repoPath("/issues/%d/comments", prNumber), c.repoPath("/issues/comments"), http.MethodPatch
	if c.repo.Provider == GitLab {
		list, method = c.repoPath("/merge_requests/%d/notes", prNumber), http.MethodPut
		update = list
	}
	fitted, err := c.fit(body)
	if err != nil {
		return err
	}
	payload := map[string]string{"body": fitted}

	mine, err := c.ownership(ctx)
	if err != nil {
		return err
	}
	for page := 1; ; page++ {
		if page > maxPages {
			return errors.New("too many comments")
		}
		var comments []comment
		err := c.do(ctx, http.MethodGet, list, url.Values{"per_page": {fmt.Sprint(pageSize)}, "page": {fmt.Sprint(page)}}, nil, &comments)
		if err != nil {
			return err
		}
		for _, cm := range comments {
			if !cm.System && strings.Contains(cm.Body, marker) && mine(cm) {
				err := c.do(ctx, method, fmt.Sprintf("%s/%d", update, cm.ID), nil, payload, nil)
				if s := statusOf(err); s == http.StatusForbidden || s == http.StatusNotFound {
					continue // another bot's comment, or deleted just now
				}
				return err
			}
		}
		if len(comments) < pageSize {
			return c.do(ctx, http.MethodPost, list, nil, payload, nil)
		}
	}
}

// ownership returns a test for our own comments. Without it anybody could plant
// the marker, have us update their comment, and then edit what we reported.
func (c *Client) ownership(ctx context.Context) (func(comment) bool, error) {
	var me user
	err := c.do(ctx, http.MethodGet, "/user", nil, nil, &me)
	switch {
	case err == nil && c.repo.Provider == GitHub:
		return func(cm comment) bool { return cm.User.ID == me.ID }, nil
	case err == nil:
		return func(cm comment) bool { return cm.Author.ID == me.ID }, nil
	case c.repo.Provider == GitHub && statusOf(err) == http.StatusForbidden:
		// App installation tokens, such as the one of GitHub Actions, have no user.
		return func(cm comment) bool { return cm.User.Type == "Bot" }, nil
	}
	return nil, err
}
