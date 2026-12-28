package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// owner is the user who answers for ignoring a finding.
type owner struct {
	ID        int64  `json:"id"`
	Email     string `json:"email"`
	HasAccess bool   `json:"hasAccess"` // may still see the project
}

// userSees is an SQL condition: user u may see project p. It is the counterpart
// of caller.roleOn for other users, whose groups all count.
const userSees = `(u.org_id = p.org_id AND (u.role <> 'none' OR EXISTS (
		SELECT 1 FROM grants g WHERE g.org_id = p.org_id
			AND (g.user_id = u.id OR EXISTS (SELECT 1 FROM group_members m WHERE m.group_id = g.group_id AND m.user_id = u.id))
			AND (g.environment IS NULL OR g.environment = p.environment)
			AND (g.project IS NULL OR g.project = p.name OR right(g.project, 1) = '*' AND starts_with(p.name, left(g.project, -1))))))`

// joinOwner adds the owner u of finding f, while the feature is on.
const joinOwner = " LEFT JOIN users u ON u.id = f.ignore_owner AND " + effectiveIgnoredF +
	" AND f.ignored_by = 'user' AND coalesce((o.flags->>'riskOwner')::boolean, true) "

var errBadOwner = fail(http.StatusBadRequest, "the owner must be a user with access to this project")

// ownerEmail checks that a user can be the owner in the project of a finding.
func ownerEmail(ctx context.Context, tx pgx.Tx, finding, user int64) (email string, err error) {
	err = tx.QueryRow(ctx, "SELECT u.email FROM findings f JOIN projects p ON p.id = f.project_id JOIN users u ON "+userSees+
		" WHERE f.id = $1 AND u.id = $2", finding, user).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		err = errBadOwner
	}
	return email, err
}

func (s *server) listOwners(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	type candidate struct {
		ID    int64  `json:"id"`
		Email string `json:"email"`
	}
	ctx, out := r.Context(), []candidate{}
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		if _, err := requireProject(ctx, tx, c, id, member, noLock); err != nil {
			return err
		}
		if err := requireFlag(ctx, tx, c.org, flagRiskOwner); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, "SELECT u.id, u.email FROM projects p JOIN users u ON "+userSees+" WHERE p.id = $1 ORDER BY u.email", id)
		var err error
		out, err = pgx.AppendRows(out, rows, pgx.RowToStructByPos[candidate])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

const neverExpires = -1

// expiring reads the filter for ignores that end within some days, or never. 0: no filter.
func (q *query) expiring() int {
	v := q.Get("expiring")
	if v == "" {
		return 0
	}
	days, err := strconv.Atoi(v)
	if v == "never" {
		days, err = neverExpires, nil
	} else if days < 1 || days > 365 {
		q.reject("expiring")
	}
	if err != nil || q.Get("status") != statusIgnored {
		q.reject("expiring")
	}
	return days
}
