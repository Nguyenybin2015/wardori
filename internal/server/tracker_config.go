package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// trackerConfig says where an organisation creates its tickets, for the
// trackers that need no more than an address, a project and a token.
type trackerConfig struct {
	Site    string `json:"site"`    // may have a path
	Project string `json:"project"` // for a webhook: what links to tickets start with

	target string
	token  []byte // encrypted
}

var (
	sitePath    = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*$`)
	headerToken = regexp.MustCompile(`^[!-~]+$`)
)

// configurableTrackers says what the settings of a tracker must look like.
var configurableTrackers = map[string]struct {
	site        string // an example
	project     *regexp.Regexp
	token       func(string) bool
	projectMax  int
	projectHelp string
	tokenHelp   string
}{
	targetGitLab: {
		site:        "https://gitlab.com",
		project:     regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+$`),
		projectMax:  500,
		projectHelp: "the path of a GitLab project, such as group/project",
		token:       headerToken.MatchString,
		tokenHelp:   "at most 2000 letters, digits and symbols, without spaces",
	},
	targetRedmine: {
		site:        "https://redmine.example.com",
		project:     regexp.MustCompile(`^[0-9]*[a-z_-][a-z0-9_-]*$`), // digits only would be the number of a project
		projectMax:  100,
		projectHelp: "the identifier of a Redmine project, as in its address",
		token:       regexp.MustCompile(`^[A-Za-z0-9]+$`).MatchString,
		tokenHelp:   "at most 2000 letters and digits",
	},
	targetWebhook: { // the rest is in checkWebhook
		token:     func(secret string) bool { _, ok := webhookKey(secret); return ok },
		tokenHelp: "whsec_ and 24 to 64 bytes in base64",
	},
}

// configurable returns the target in the path of a request, if it has a trackerConfig.
func configurable(r *http.Request) (string, error) {
	target := r.PathValue("target")
	if _, ok := configurableTrackers[target]; !ok {
		return "", errNotFound
	}
	return target, nil
}

// loadTracker returns nil if the organisation has not set up the tracker.
func loadTracker(ctx context.Context, q querier, org int64, target string) (*trackerConfig, error) {
	cfg := &trackerConfig{target: target}
	err := q.QueryRow(ctx, "SELECT site, project, token FROM tracker_config WHERE org_id = $1 AND target = $2", org, target).
		Scan(&cfg.Site, &cfg.Project, &cfg.token)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return cfg, err
}

// context ties a token to where it is sent, so that a changed row makes it useless.
func (cfg *trackerConfig) context(org int64) []byte {
	return fmt.Appendf(nil, "tracker token %d %s %s", org, cfg.target, cfg.Site)
}

func (cfg *trackerConfig) check() error {
	if cfg.target == targetWebhook {
		return cfg.checkWebhook()
	}
	bad := func(why string) error { return fail(http.StatusBadRequest, "%s", why) }
	want := configurableTrackers[cfg.target]
	site := strings.TrimSpace(cfg.Site)
	u, err := url.Parse(site)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.ContainsAny(site, `#?%\`) {
		return bad("site must be the address of " + trackerNames[cfg.target] + ", such as " + want.site)
	}
	path := strings.TrimSuffix(u.Path, "/")
	if !sitePath.MatchString(path) || strings.Contains(path+"/", "/./") || strings.Contains(path+"/", "/../") {
		return bad("the path in site is not valid")
	}
	if err := validateHost(u, allowPrivateTickets()); err != nil {
		return bad("invalid site: " + err.Error())
	}
	cfg.Site = "https://" + canonicalHTTPSHost(u.Host) + path
	cfg.Project = strings.TrimSpace(cfg.Project)
	if len(cfg.Project) > want.projectMax || !want.project.MatchString(cfg.Project) || strings.Contains(cfg.Project, "..") {
		return bad("project must be " + want.projectHelp)
	}
	return nil
}

func (s *server) writeTracker(w http.ResponseWriter, cfg *trackerConfig) error {
	out := struct {
		Configured bool `json:"configured"`
		Available  bool `json:"available"`
		TokenSet   bool `json:"tokenSet"`
		trackerConfig
	}{Available: s.aead != nil}
	if cfg != nil {
		out.Configured, out.TokenSet, out.trackerConfig = true, true, *cfg
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) getTracker(w http.ResponseWriter, r *http.Request, c *caller) error {
	target, err := configurable(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var cfg *trackerConfig
	err = s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		cfg, err = loadTracker(ctx, db, c.org, target)
		return err
	})
	if err != nil {
		return err
	}
	return s.writeTracker(w, cfg)
}

func (s *server) putTracker(w http.ResponseWriter, r *http.Request, c *caller) error {
	target, err := configurable(r)
	if err != nil {
		return err
	}
	if s.aead == nil {
		return fail(http.StatusConflict, "%s needs WARDORI_SECRET_KEY to be set on the server", trackerNames[target])
	}
	var in struct {
		trackerConfig
		Token string
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	cfg := &in.trackerConfig
	cfg.target = target
	if err := cfg.check(); err != nil {
		return err
	}
	in.Token = strings.TrimSpace(in.Token)
	if in.Token != "" && (len(in.Token) > 2000 || !configurableTrackers[target].token(in.Token)) {
		return fail(http.StatusBadRequest, "token must be %s", configurableTrackers[target].tokenHelp)
	}
	ctx := r.Context()
	err = s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		old, err := loadTracker(ctx, tx, c.org, target)
		if err != nil {
			return err
		}
		switch {
		case in.Token != "":
			cfg.token = s.aead.Seal(nil, nil, []byte(in.Token), cfg.context(c.org))
		case old == nil:
			return fail(http.StatusBadRequest, "token is required")
		case old.Site != cfg.Site: // or the stored token could be sent to a server of the caller's choice
			return fail(http.StatusBadRequest, "changing the site needs the token again")
		default:
			if _, err := s.aead.Open(nil, nil, old.token, old.context(c.org)); err != nil {
				return fail(http.StatusBadRequest, "the stored token cannot be read, because the key of the server has changed; enter the token again")
			}
			cfg.token = old.token
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tracker_config (org_id, target, site, project, token) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (org_id, target) DO UPDATE SET site = excluded.site, project = excluded.project, token = excluded.token`,
			c.org, target, cfg.Site, cfg.Project, cfg.token); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "tracker.update", target, fmt.Sprintf("site %s, project %s, token changed %t", shownSite(target, cfg.Site), cfg.Project, in.Token != ""))
	})
	if err != nil {
		return err
	}
	return s.writeTracker(w, cfg)
}

func (s *server) deleteTracker(w http.ResponseWriter, r *http.Request, c *caller) error {
	target, err := configurable(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	return noContent(w, s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		var site, project string
		err := tx.QueryRow(ctx, "DELETE FROM tracker_config WHERE org_id = $1 AND target = $2 RETURNING site, project", c.org, target).Scan(&site, &project)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "tracker.delete", target, fmt.Sprintf("site %s, project %s", shownSite(target, site), project))
	}))
}

// shownSite is the site for the audit log.
func shownSite(target, site string) string {
	if target == targetWebhook {
		return hostOnly(site)
	}
	return site
}

// configuredTracker returns the settings of a tracker and its token.
func (s *server) configuredTracker(ctx context.Context, q querier, org int64, target string) (*trackerConfig, string, error) {
	name := trackerNames[target]
	cfg, err := loadTracker(ctx, q, org, target)
	switch {
	case err != nil:
		return nil, "", err
	case cfg == nil:
		return nil, "", fail(http.StatusConflict, "an administrator has to set up %s first", name)
	case s.aead == nil:
		return nil, "", fail(http.StatusConflict, "%s needs WARDORI_SECRET_KEY to be set on the server", name)
	}
	token, err := s.aead.Open(nil, nil, cfg.token, cfg.context(org))
	if err != nil {
		return nil, "", fail(http.StatusConflict, "the stored token cannot be read, because the key of the server has changed; an administrator has to enter the token of %s again", name)
	}
	return cfg, string(token), nil
}
