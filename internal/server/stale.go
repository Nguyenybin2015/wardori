package server

import (
	"fmt"
	"net/http"
)

const defaultStaleDays = 14 // as in 013_stale_projects.sql

// lastDone joins the last complete scan of project p. staleP tells whether that
// is too long ago; a project without one counts from the day it was added.
var (
	lastDone = " LEFT JOIN LATERAL (SELECT finished_at FROM scans WHERE project_id = p.id AND status = 'done' ORDER BY id DESC LIMIT 1) done ON true "
	staleP   = "(" + notTurnedOff(flagStaleProjects) + " AND coalesce(done.finished_at, p.created_at) < now() - make_interval(hours => 24 * " +
		fmt.Sprintf("coalesce((SELECT stale_days FROM org_settings WHERE org_id = p.org_id), %d)))", defaultStaleDays)
)

type staleDays struct {
	Days int `json:"days"`
}

func (s *server) getStaleDays(w http.ResponseWriter, r *http.Request, c *caller) error {
	o, err := s.settings(r.Context(), c.org)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, staleDays{o.staleDays})
}

func (s *server) putStaleDays(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in map[string]*int
	if err := decode(w, r, &in); err != nil {
		return err
	}
	days := in["days"]
	if len(in) != 1 || days == nil || *days < 1 || *days > 365 {
		return fail(http.StatusBadRequest, "send only days, from 1 to 365")
	}
	o, err := s.changeSettings(r.Context(), c, "stale.update", func(o *orgSettings) (string, error) {
		old := o.staleDays
		if o.staleDays = *days; old == *days {
			return "", nil
		}
		return fmt.Sprintf("days: %d -> %d", old, *days), nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, staleDays{o.staleDays})
}
