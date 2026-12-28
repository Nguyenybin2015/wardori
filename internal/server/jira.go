package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// jiraConfig says where an organisation creates its tickets.
type jiraConfig struct {
	Site       string `json:"site"`
	Email      string `json:"email"`
	ProjectKey string `json:"projectKey"`
	IssueType  string `json:"issueType"`

	token []byte // encrypted
}

var jiraProjectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,30}$`)

// jiraContext ties a token to where it is sent and as whom, so that a changed row makes it useless.
func jiraContext(org int64, cfg *jiraConfig) []byte {
	return fmt.Appendf(nil, "jira token %d %s %s", org, cfg.Site, cfg.Email)
}

// loadJira returns nil if the organisation has not set up Jira.
func loadJira(ctx context.Context, q querier, org int64) (*jiraConfig, error) {
	cfg := &jiraConfig{}
	err := q.QueryRow(ctx, "SELECT site, email, token, project_key, issue_type FROM jira_config WHERE org_id = $1", org).
		Scan(&cfg.Site, &cfg.Email, &cfg.token, &cfg.ProjectKey, &cfg.IssueType)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return cfg, err
}

func (cfg *jiraConfig) check() error {
	bad := func(why string) error { return fail(http.StatusBadRequest, "%s", why) }
	u, err := url.Parse(strings.TrimSpace(cfg.Site))
	if err != nil || u.Scheme != "https" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return bad("site must be the address of Jira Cloud, such as https://example.atlassian.net")
	}
	if err := validateHost(u, allowPrivateTickets()); err != nil {
		return bad("invalid site: " + err.Error())
	}
	cfg.Site = "https://" + canonicalHTTPSHost(u.Host)
	cfg.Email = strings.TrimSpace(cfg.Email)
	if !strings.Contains(cfg.Email, "@") || strings.Contains(cfg.Email, ":") || utf8.RuneCountInString(cfg.Email) > 320 || strings.ContainsFunc(cfg.Email, unicode.IsControl) {
		return bad("email must be an email address")
	}
	if !jiraProjectKey.MatchString(cfg.ProjectKey) {
		return bad("projectKey must be the key of a Jira project, such as ABC")
	}
	cfg.IssueType = strings.TrimSpace(cfg.IssueType)
	if n := utf8.RuneCountInString(cfg.IssueType); n < 1 || n > 100 || strings.ContainsFunc(cfg.IssueType, unicode.IsControl) {
		return bad("issueType must be 1 to 100 printable characters")
	}
	return nil
}

func (s *server) writeJira(w http.ResponseWriter, cfg *jiraConfig) error {
	out := struct {
		Configured bool `json:"configured"`
		Available  bool `json:"available"`
		TokenSet   bool `json:"tokenSet"`
		jiraConfig
	}{Available: s.aead != nil}
	if cfg != nil {
		out.Configured, out.TokenSet, out.jiraConfig = true, true, *cfg
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) getJira(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	var cfg *jiraConfig
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		cfg, err = loadJira(ctx, db, c.org)
		return err
	})
	if err != nil {
		return err
	}
	return s.writeJira(w, cfg)
}

func (s *server) putJira(w http.ResponseWriter, r *http.Request, c *caller) error {
	if s.aead == nil {
		return fail(http.StatusConflict, "Jira needs WARDORI_SECRET_KEY to be set on the server")
	}
	var in struct {
		jiraConfig
		Token string
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	cfg := &in.jiraConfig
	if err := cfg.check(); err != nil {
		return err
	}
	in.Token = strings.TrimSpace(in.Token)
	if len(in.Token) > 2000 {
		return fail(http.StatusBadRequest, "token is too long")
	}
	ctx := r.Context()
	err := s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		old, err := loadJira(ctx, tx, c.org)
		if err != nil {
			return err
		}
		switch {
		case in.Token != "":
			cfg.token = s.aead.Seal(nil, nil, []byte(in.Token), jiraContext(c.org, cfg))
		case old == nil:
			return fail(http.StatusBadRequest, "token is required")
		case old.Site != cfg.Site || old.Email != cfg.Email: // or the stored token could be sent to a server of the caller's choice
			return fail(http.StatusBadRequest, "changing the site or the email needs the token again")
		default:
			cfg.token = old.token
		}
		if _, err := tx.Exec(ctx, `INSERT INTO jira_config (org_id, site, email, token, project_key, issue_type) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (org_id) DO UPDATE SET site = excluded.site, email = excluded.email, token = excluded.token,
				project_key = excluded.project_key, issue_type = excluded.issue_type`,
			c.org, cfg.Site, cfg.Email, cfg.token, cfg.ProjectKey, cfg.IssueType); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "jira.update", "", fmt.Sprintf("site %s, email %s, project %s, type %s, token changed %t",
			cfg.Site, cfg.Email, cfg.ProjectKey, cfg.IssueType, in.Token != ""))
	})
	if err != nil {
		return err
	}
	return s.writeJira(w, cfg)
}

func (s *server) deleteJira(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	return noContent(w, s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		var site string
		err := tx.QueryRow(ctx, "DELETE FROM jira_config WHERE org_id = $1 RETURNING site", c.org).Scan(&site)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "jira.delete", "", "site "+site)
	}))
}
