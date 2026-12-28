package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// This file decides who may do what. Handlers reach project data only through
// caller.scope (lists) and requireProject or requireFinding (single objects).

type role int

const (
	none role = iota
	viewer
	developer
	member
	admin
)

var roleNames = []string{"none", "viewer", "developer", "member", "admin"}

func (r role) String() string { return roleNames[r] }

func parseRole(s string) (role, bool) {
	i := slices.Index(roleNames, s)
	return role(max(i, 0)), i >= 0
}

// grant gives a role on the projects in its scope. The organisation role and an
// API token's rights are grants too, so there is one rule for everything.
type grant struct {
	role    role
	project *string // exact name, or a prefix ending in *; nil = all
	env     *string // nil = all, "" = unassigned
	via     string
}

func (g grant) everywhere() bool { return (g.project == nil || *g.project == "*") && g.env == nil }

func (g grant) matches(project, env string) bool {
	if g.env != nil && *g.env != env {
		return false
	}
	if g.project == nil {
		return true
	}
	if prefix, ok := strings.CutSuffix(*g.project, "*"); ok {
		return strings.HasPrefix(project, prefix)
	}
	return *g.project == project
}

type caller struct {
	org         int64
	orgName     string
	user        int64 // 0 for a token
	name        string
	token       bool
	hasPassword bool
	sso         bool // has signed in through SSO at least once
	ssoSession  bool // is signed in through SSO now
	grants      []grant

	secret []byte // hash of the session or API token, to load the caller again
}

// roleOn is the effective role on a project.
func (c *caller) roleOn(project, env string) role {
	r := none
	for _, g := range c.grants {
		if g.matches(project, env) {
			r = max(r, g.role)
		}
	}
	return r
}

// orgRole is the effective role on everything in the organisation.
func (c *caller) orgRole() role {
	r := none
	for _, g := range c.grants {
		if g.everywhere() {
			r = max(r, g.role)
		}
	}
	return r
}

func (c *caller) canCreateProjects() bool {
	return slices.ContainsFunc(c.grants, func(g grant) bool { return g.role >= member })
}

// args collects query parameters.
type args []any

func (a *args) add(v any) string {
	*a = append(*a, v)
	return "$" + strconv.Itoa(len(*a))
}

// scope returns a subquery for the ids of the projects on which the caller has
// at least the given role, optionally in one environment only. It is the SQL
// counterpart of roleOn.
func (c *caller) scope(a *args, need role, env *string) string {
	sql := "SELECT id FROM projects WHERE org_id = " + a.add(c.org)
	if env != nil {
		sql += " AND environment = " + a.add(*env)
	}
	var names, prefixes, envs []*string
	for _, g := range c.grants {
		if g.role < need {
			continue
		}
		if g.everywhere() {
			return sql
		}
		name, prefix := g.project, (*string)(nil)
		if name != nil {
			if p, ok := strings.CutSuffix(*name, "*"); ok {
				name, prefix = nil, &p
			}
		}
		names, prefixes, envs = append(names, name), append(prefixes, prefix), append(envs, g.env)
	}
	if len(names) == 0 {
		return sql + " AND false"
	}
	return sql + ` AND EXISTS (SELECT 1 FROM unnest(` + a.add(names) + `::text[], ` + a.add(prefixes) + `::text[], ` + a.add(envs) + `::text[]) AS g (name, prefix, env)
		WHERE (g.name IS NULL OR projects.name = g.name) AND (g.prefix IS NULL OR starts_with(projects.name, g.prefix))
			AND (g.env IS NULL OR projects.environment = g.env))`
}

type projectRef struct {
	id                      int64
	name, env, repo, branch string
	issues                  bool // may be opened in the repository
}

type rowLock string

const (
	noLock    rowLock = ""
	shareLock rowLock = " FOR SHARE"
	writeLock rowLock = " FOR UPDATE"
)

// requireProject loads a project if the caller may do something on it that needs
// the given role. Writers must lock it, so that it cannot move to another
// environment before they commit.
func requireProject(ctx context.Context, q querier, c *caller, id int64, need role, lock rowLock) (p projectRef, err error) {
	if lock != noLock {
		// First without: whether a hidden project is locked must not be noticeable.
		if p, err = requireProject(ctx, q, c, id, need, noLock); err != nil {
			return p, err
		}
	}
	err = q.QueryRow(ctx, "SELECT id, name, environment, repo_url, branch, "+issuesConfirmed+" FROM projects WHERE id = $1 AND org_id = $2"+string(lock), id, c.org).
		Scan(&p.id, &p.name, &p.env, &p.repo, &p.branch, &p.issues)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, errNotFound
	} else if err != nil {
		return p, err
	}
	switch have := c.roleOn(p.name, p.env); {
	case have == none:
		return p, errNotFound
	case have < need:
		return p, errForbidden
	}
	return p, nil
}

// lockFinding is requireProject for the project of a finding. It locks the
// finding before the project, like apply does.
func lockFinding(ctx context.Context, tx pgx.Tx, c *caller, id int64, need role) error {
	for _, lock := range []rowLock{noLock, shareLock} {
		var project int64
		sql := "SELECT project_id FROM findings WHERE id = $1 AND org_id = $2"
		if lock != noLock {
			sql += string(writeLock)
		}
		err := tx.QueryRow(ctx, sql, id, c.org).Scan(&project)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		if _, err := requireProject(ctx, tx, c, project, need, lock); err != nil {
			return err
		}
	}
	return nil
}

var (
	errUnauthenticated = fail(http.StatusUnauthorized, "authentication required")
	errBadToken        = fail(http.StatusUnauthorized, "invalid or expired API token")
	errForbidden       = fail(http.StatusForbidden, "your role does not allow this")
)

// authenticate finds the caller and everything the caller is allowed to do.
func (s *server) authenticate(r *http.Request) (*caller, error) {
	c := &caller{}
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, tok, _ := strings.Cut(h, " ")
		tok = strings.TrimSpace(tok)
		if !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(tok, tokenPrefix) && !strings.HasPrefix(tok, oldPrefix) {
			return nil, errBadToken
		}
		c.token, c.secret = true, hash(tok)
	} else {
		ck, err := r.Cookie(sessionCookie)
		if err != nil {
			return nil, errUnauthenticated
		}
		c.secret = hash(ck.Value)
	}
	ctx := r.Context()
	var out *caller
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		if out, err = c.reload(ctx, db); err == nil && c.token {
			_, err = db.Exec(ctx, "UPDATE tokens SET last_used_at = now() WHERE token_hash = $1 AND coalesce(last_used_at < now() - interval '1 minute', true)", c.secret)
		}
		return err
	})
	return out, err
}

// reload reads the caller's current identity and rights.
func (c *caller) reload(ctx context.Context, q querier) (*caller, error) {
	n := &caller{token: c.token, secret: c.secret}
	if c.token {
		g := grant{role: viewer, via: "token"}
		err := q.QueryRow(ctx, `SELECT t.org_id, o.name, 'token:' || t.name, t.project, t.environment
			FROM tokens t JOIN orgs o ON o.id = t.org_id WHERE t.token_hash = $1 AND coalesce(t.expires_at > now(), true)`, c.secret).
			Scan(&n.org, &n.orgName, &n.name, &g.project, &g.env)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errBadToken
		}
		n.grants = []grant{g}
		return n, err
	}
	var orgRole string
	// requireSso also ends password sessions that existed before it was switched on.
	err := q.QueryRow(ctx, `SELECT u.id, u.org_id, o.name, u.email, u.role, u.password_hash IS NOT NULL, EXISTS (SELECT 1 FROM identities WHERE user_id = u.id), s.sso
		FROM sessions s JOIN users u ON u.id = s.user_id JOIN orgs o ON o.id = u.org_id
		WHERE s.token_hash = $1 AND s.expires_at > now()
			AND (s.sso OR u.role = 'admin' OR NOT EXISTS (SELECT 1 FROM sso_config WHERE org_id = u.org_id AND enabled AND require_sso))`, c.secret).
		Scan(&n.user, &n.org, &n.orgName, &n.name, &orgRole, &n.hasPassword, &n.sso, &n.ssoSession)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errUnauthenticated
	} else if err != nil {
		return nil, err
	}
	n.grants, err = loadGrants(ctx, q, n.org, n.user, orgRole, n.ssoSession)
	return n, err
}

// loadGrants reads what a user may do. Groups that the identity provider named
// count only in sessions it has vouched for: it cannot withdraw them from others.
func loadGrants(ctx context.Context, q querier, org, user int64, orgRole string, ssoSession bool) ([]grant, error) {
	r, _ := parseRole(orgRole)
	out := []grant{{role: r, via: "organisation role"}}
	rows, _ := q.Query(ctx, `SELECT g.role, g.project, g.environment,
			CASE WHEN g.user_id IS NOT NULL THEN 'grant' WHEN m.manual THEN 'group ' || gr.name
				ELSE 'group ' || gr.name || ' (only when signed in through single sign-on)' END
		FROM grants g LEFT JOIN groups gr ON gr.id = g.group_id
			LEFT JOIN (SELECT group_id, bool_or(via = 'manual') AS manual FROM group_members WHERE user_id = $2 GROUP BY group_id) m ON m.group_id = g.group_id
		WHERE g.org_id = $1 AND (g.user_id = $2 OR m.manual OR m.group_id IS NOT NULL AND $3) ORDER BY g.id`, org, user, ssoSession)
	return pgx.AppendRows(out, rows, func(row pgx.CollectableRow) (g grant, err error) {
		var name string
		err = row.Scan(&name, &g.project, &g.env, &g.via)
		g.role, _ = parseRole(name)
		return g, err
	})
}

const accessLock = 0x61636373 // first key of the per-organisation advisory lock

// write runs a transaction with the caller's rights as they are now. Until it
// ends, changes to rights in the organisation wait, so none can be missed.
func (s *server) write(ctx context.Context, c *caller, fn func(pgx.Tx, *caller) error) error {
	var err error
	for range maxAttempts {
		err = s.db.tx(ctx, func(tx pgx.Tx) error {
			c, err := c.confirm(ctx, tx)
			if err != nil {
				return err
			}
			return fn(tx, c)
		})
		if !isDeadlock(err) {
			break
		}
	}
	return err
}

// confirm loads the caller again and keeps the result valid until the end of the transaction.
func (c *caller) confirm(ctx context.Context, tx pgx.Tx) (*caller, error) {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1, $2)", int32(accessLock), int32(c.org)); err != nil {
		return nil, err
	}
	return c.reload(ctx, tx)
}

// administer runs a transaction that changes who may do what. One runs at a time per organisation.
func (s *server) administer(ctx context.Context, c *caller, fn func(pgx.Tx, *caller) error) error {
	var err error
	for range maxAttempts {
		err = s.db.tx(ctx, func(tx pgx.Tx) error {
			if err := lockAccess(ctx, tx, c.org); err != nil {
				return err
			}
			c, err := c.reload(ctx, tx)
			if err != nil {
				return err
			}
			if c.token || c.orgRole() < admin {
				return errForbidden
			}
			return fn(tx, c)
		})
		if !isDeadlock(err) {
			break
		}
	}
	return err
}

func lockAccess(ctx context.Context, tx pgx.Tx, org int64) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", int32(accessLock), int32(org))
	return err
}

var envPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

var errUnknownEnvironment = fail(http.StatusUnprocessableEntity, "unknown environment")

// environment reads the filter of lists: "-" selects unassigned projects.
func (q *query) environment() *string {
	v := q.Get("environment")
	switch {
	case v == "":
		return nil
	case v == "-":
		v = ""
	case !envPattern.MatchString(v):
		q.reject("environment")
	}
	return &v
}

// checkScope validates the scope of a grant or token.
func checkScope(project, env *string) error {
	if project != nil {
		name, err := cleanName("project", *project)
		if err != nil {
			return err
		}
		if strings.Contains(strings.TrimSuffix(name, "*"), "*") {
			return fail(http.StatusBadRequest, "* is only allowed at the end of a project scope")
		}
		*project = name
	}
	if env != nil && *env != "" && !envPattern.MatchString(*env) {
		return errUnknownEnvironment
	}
	return nil
}

func describeScope(project, env *string) string {
	s := "all projects"
	if project != nil {
		s = "project " + *project
	}
	switch {
	case env == nil:
		return s + " in all environments"
	case *env == "":
		return s + " without environment"
	}
	return s + " in " + *env
}

type tokenRow struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Prefix      string     `json:"prefix"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastUsedAt  *time.Time `json:"lastUsedAt"`
	Project     *string    `json:"project"`
	Environment *string    `json:"environment"`
	ExpiresAt   *time.Time `json:"expiresAt"`
}
