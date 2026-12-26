package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---- environments ----

type environment struct {
	Name     string `json:"name"`
	Projects int    `json:"projects"` // that the caller can see
}

func (s *server) listEnvironments(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx, out := r.Context(), []environment{}
	var a args
	sql := `SELECT e.name, count(p.id) FROM environments e
		LEFT JOIN projects p ON p.org_id = e.org_id AND p.environment = e.name AND p.id IN (` + c.scope(&a, viewer, nil) + `)
		WHERE e.org_id = ` + a.add(c.org) + ` GROUP BY e.name, e.created_at ORDER BY e.created_at, array_position(ARRAY['development', 'staging', 'production'], e.name), e.name`
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		rows, _ := db.Query(ctx, sql, a...)
		out, err = pgx.AppendRows(out, rows, pgx.RowToStructByPos[environment])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) createEnvironment(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in struct{ Name string }
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if !envPattern.MatchString(in.Name) {
		return fail(http.StatusBadRequest, "name must be 1 to 40 lower-case letters, digits or dashes, and not start with a dash")
	}
	ctx := r.Context()
	err := s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		_, err := tx.Exec(ctx, "INSERT INTO environments (org_id, name) VALUES ($1, $2)", c.org, in.Name)
		if isUniqueViolation(err) {
			return fail(http.StatusConflict, "this environment already exists")
		} else if err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "environment.create", in.Name, "")
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, environment{Name: in.Name})
}

func (s *server) deleteEnvironment(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx, name := r.Context(), r.PathValue("name")
	if !envPattern.MatchString(name) {
		return errNotFound
	}
	err := s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		tag, err := tx.Exec(ctx, "DELETE FROM environments WHERE org_id = $1 AND name = $2", c.org, name)
		switch {
		case isForeignKeyViolation(err):
			return fail(http.StatusConflict, "this environment is still used by a project, grant or API token")
		case err != nil:
			return err
		case tag.RowsAffected() == 0:
			return errNotFound
		}
		return audit(ctx, tx, c.org, c.name, "environment.delete", name, "")
	})
	return noContent(w, err)
}

func seedEnvironments(ctx context.Context, tx pgx.Tx, org int64) error {
	_, err := tx.Exec(ctx, "INSERT INTO environments (org_id, name) SELECT $1, unnest(ARRAY['development', 'staging', 'production'])", org)
	return err
}

// ---- groups ----

type groupMember struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Via   string `json:"via"`
}

type group struct {
	ID           int64         `json:"id"`
	Name         string        `json:"name"`
	ExternalName *string       `json:"externalName"`
	Members      []groupMember `json:"members"`
}

// queryGroups loads one group, or all if id is 0.
func queryGroups(ctx context.Context, q querier, org, id int64) ([]group, error) {
	// Somebody who is a member in both ways is shown as a manual one, since that is the lasting part.
	rows, _ := q.Query(ctx, `SELECT g.id, g.name, g.external_name, coalesce(
			(SELECT jsonb_agg(jsonb_build_object('id', u.id, 'email', u.email, 'via', m.via) ORDER BY u.email)
			FROM (SELECT user_id, min(via) AS via FROM group_members WHERE group_id = g.id GROUP BY user_id) m JOIN users u ON u.id = m.user_id), '[]')
		FROM groups g WHERE g.org_id = $1 AND ($2 = 0 OR g.id = $2) ORDER BY g.name`, org, id)
	return pgx.AppendRows([]group{}, rows, pgx.RowToStructByPos[group])
}

func (s *server) listGroups(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	var out []group
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		out, err = queryGroups(ctx, db, c.org, 0)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) createGroup(w http.ResponseWriter, r *http.Request, c *caller) error {
	return s.saveGroup(w, r, c, 0)
}

func (s *server) updateGroup(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil || id <= 0 {
		return errNotFound
	}
	return s.saveGroup(w, r, c, id)
}

func (s *server) saveGroup(w http.ResponseWriter, r *http.Request, c *caller, id int64) error {
	var in struct {
		Name         string
		ExternalName *string
		MemberIDs    []int64
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	name, err := cleanName("name", in.Name)
	if err != nil {
		return err
	}
	if in.ExternalName != nil && strings.TrimSpace(*in.ExternalName) == "" {
		in.ExternalName = nil
	}
	if in.ExternalName != nil {
		if *in.ExternalName, err = cleanName("externalName", *in.ExternalName); err != nil {
			return err
		}
	}
	slices.Sort(in.MemberIDs)
	members := slices.Compact(in.MemberIDs)
	action, code := "group.update", http.StatusOK
	if id == 0 {
		action, code = "group.create", http.StatusCreated
	}

	ctx := r.Context()
	origID := id
	var out []group
	err = s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		id := origID
		var err error
		if id == 0 {
			err = tx.QueryRow(ctx, "INSERT INTO groups (org_id, name, external_name) VALUES ($1, $2, $3) RETURNING id", c.org, name, in.ExternalName).Scan(&id)
		} else {
			// Memberships that came from the old external name have no basis any more.
			_, err = tx.Exec(ctx, `DELETE FROM group_members m USING groups g WHERE g.id = $1 AND g.org_id = $2 AND m.group_id = g.id
				AND m.via = 'sso' AND g.external_name IS DISTINCT FROM $3`, id, c.org, in.ExternalName)
			if err != nil {
				return err
			}
			err = tx.QueryRow(ctx, "UPDATE groups SET name = $3, external_name = $4 WHERE id = $1 AND org_id = $2 RETURNING id", id, c.org, name, in.ExternalName).Scan(&id)
		}
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return errNotFound
		case isUniqueViolation(err):
			return fail(http.StatusConflict, "a group with this name already exists")
		case err != nil:
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM group_members WHERE group_id = $1 AND via = 'manual'", id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "INSERT INTO group_members (group_id, user_id, via) SELECT $1, id, 'manual' FROM users WHERE org_id = $2 AND id = ANY($3)", id, c.org, members)
		if err != nil {
			return err
		}
		if int(tag.RowsAffected()) != len(members) {
			return fail(http.StatusBadRequest, "memberIds contains an unknown user")
		}
		if out, err = queryGroups(ctx, tx, c.org, id); err != nil {
			return err
		}
		var manual []string
		for _, m := range out[0].Members {
			if m.Via == "manual" {
				manual = append(manual, m.Email)
			}
		}
		detail := "members: " + strings.Join(manual, ", ")
		if in.ExternalName != nil {
			detail = "external name: " + *in.ExternalName + "; " + detail
		}
		cut(&detail, 4000)
		return audit(ctx, tx, c.org, c.name, action, name, detail)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, code, out[0])
}

func (s *server) deleteGroup(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	return noContent(w, s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		var name string
		err := tx.QueryRow(ctx, "DELETE FROM groups WHERE id = $1 AND org_id = $2 RETURNING name", id, c.org).Scan(&name) // grants cascade
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "group.delete", name, "")
	}))
}

// ---- grants ----

type grantRow struct {
	ID          int64     `json:"id"`
	SubjectType string    `json:"subjectType"`
	SubjectID   int64     `json:"subjectId"`
	SubjectName string    `json:"subjectName"`
	Role        string    `json:"role"`
	Project     *string   `json:"project"`
	Environment *string   `json:"environment"`
	CreatedAt   time.Time `json:"createdAt"`
	CreatedBy   string    `json:"createdBy"`
}

func queryGrants(ctx context.Context, q querier, org, id int64) ([]grantRow, error) {
	rows, _ := q.Query(ctx, `SELECT g.id, CASE WHEN g.user_id IS NULL THEN 'group' ELSE 'user' END, coalesce(g.user_id, g.group_id), coalesce(u.email, gr.name),
			g.role, g.project, g.environment, g.created_at, g.created_by
		FROM grants g LEFT JOIN users u ON u.id = g.user_id LEFT JOIN groups gr ON gr.id = g.group_id
		WHERE g.org_id = $1 AND ($2 = 0 OR g.id = $2) ORDER BY g.id`, org, id)
	return pgx.AppendRows([]grantRow{}, rows, pgx.RowToStructByPos[grantRow])
}

func (s *server) listGrants(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	var out []grantRow
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		out, err = queryGrants(ctx, db, c.org, 0)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) createGrant(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in struct {
		SubjectType          string
		SubjectID            int64
		Role                 string
		Project, Environment *string
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	subject := map[string]string{"user": "users", "group": "groups"}[in.SubjectType]
	if subject == "" {
		return fail(http.StatusBadRequest, "subjectType must be user or group")
	}
	if ro, ok := parseRole(in.Role); !ok || ro == none {
		return fail(http.StatusBadRequest, "role must be viewer, developer, member or admin")
	} else if ro == admin && (in.Project != nil || in.Environment != nil) {
		return fail(http.StatusBadRequest, "an admin grant cannot be limited to a project or environment")
	}
	if err := checkScope(in.Project, in.Environment); err != nil {
		return err
	}
	ctx := r.Context()
	var out []grantRow
	err := s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		var id int64
		err := tx.QueryRow(ctx, fmt.Sprintf(`INSERT INTO grants (org_id, %s_id, role, project, environment, created_by)
			SELECT org_id, id, $3, $4, $5, $6 FROM %s WHERE id = $1 AND org_id = $2 RETURNING id`, in.SubjectType, subject),
			in.SubjectID, c.org, in.Role, in.Project, in.Environment, c.name).Scan(&id)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return fail(http.StatusBadRequest, "unknown %s", in.SubjectType)
		case isForeignKeyViolation(err):
			return errUnknownEnvironment
		case isUniqueViolation(err):
			return fail(http.StatusConflict, "this grant already exists")
		case err != nil:
			return err
		}
		if out, err = queryGrants(ctx, tx, c.org, id); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "grant.create", in.SubjectType+" "+out[0].SubjectName, in.Role+" on "+describeScope(in.Project, in.Environment))
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, out[0])
}

func (s *server) deleteGrant(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	return noContent(w, s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		if id == 0 {
			return errNotFound
		}
		gs, err := queryGrants(ctx, tx, c.org, id)
		if err != nil {
			return err
		}
		if len(gs) == 0 {
			return errNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM grants WHERE id = $1 AND org_id = $2", id, c.org); err != nil {
			return err
		}
		g := gs[0]
		return audit(ctx, tx, c.org, c.name, "grant.delete", g.SubjectType+" "+g.SubjectName, g.Role+" on "+describeScope(g.Project, g.Environment))
	}))
}

// ---- effective access ----

type projectAccess struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Environment string   `json:"environment"`
	Role        string   `json:"role"`
	Via         []string `json:"via"`
}

// userAccess explains what a user can reach and why, using the same rules as every request.
func (s *server) userAccess(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	out := struct {
		OrgRole  string          `json:"orgRole"`
		Projects []projectAccess `json:"projects"`
	}{Projects: []projectAccess{}}
	err = s.db.conn(ctx, func(db *pgx.Conn) error {
		err := db.QueryRow(ctx, "SELECT role FROM users WHERE id = $1 AND org_id = $2", id, c.org).Scan(&out.OrgRole)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		u := &caller{org: c.org}
		if u.grants, err = loadGrants(ctx, db, c.org, id, out.OrgRole, true); err != nil {
			return err
		}
		var a args
		rows, _ := db.Query(ctx, "SELECT id, name, environment FROM projects WHERE id IN ("+u.scope(&a, viewer, nil)+") ORDER BY name, environment", a...)
		out.Projects, err = pgx.AppendRows(out.Projects, rows, func(row pgx.CollectableRow) (p projectAccess, err error) {
			err = row.Scan(&p.ID, &p.Name, &p.Environment)
			p.Role = u.roleOn(p.Name, p.Environment).String()
			for _, g := range u.grants {
				if g.role > none && g.matches(p.Name, p.Environment) && !slices.Contains(p.Via, g.via) {
					p.Via = append(p.Via, g.via)
				}
			}
			return p, err
		})
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}
