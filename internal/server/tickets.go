package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	ticketCreating = "creating"
	ticketDone     = "done"
	ticketUnknown  = "unknown" // whether it exists
)

// ticket is a finding in the tracker of the organisation.
type ticket struct {
	Target    string    `json:"target"`
	Status    string    `json:"status"`
	URL       string    `json:"url"`
	CreatedBy string    `json:"createdBy"`
	CreatedAt time.Time `json:"createdAt"`

	// What a link to it must start with, while one can be added.
	LinkBase string `json:"linkBase,omitempty"`

	id   int64
	base string
}

// open tells that the ticket may not exist: nobody knows, or a webhook took it
// without saying what became of it. Then a link can be added, or another ticket created.
func (t *ticket) open() bool {
	return t.Status == ticketUnknown || t.Status == ticketDone && t.URL == ""
}

// joinTicket adds the ticket t of finding f, while the feature is on.
const joinTicket = " LEFT JOIN tickets t ON t.finding_id = f.id AND coalesce((o.flags->>'tickets')::boolean, false) "

var errTicketBusy = fail(http.StatusConflict, "a ticket for this issue is being created")

// createTicket stores its intention first, calls the tracker outside of any
// transaction, and then stores the result. So two callers cannot create two
// tickets, and a crash in between leaves a trace.
func (s *server) createTicket(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct {
		Target string
		Retry  bool
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if trackerNames[in.Target] == "" {
		return fail(http.StatusBadRequest, "target must be jira, github, gitlab, redmine or webhook")
	}

	ctx := r.Context()
	var to *tracker
	t := ticket{Target: in.Target, Status: ticketCreating}
	err = s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		i, err := lockForTicket(ctx, tx, c, id)
		if err != nil {
			return err
		}
		switch old := i.Ticket; {
		case old != nil && old.Status == ticketDone && old.URL != "":
			return fail(http.StatusConflict, "this issue already has a ticket: %s", old.URL)
		case old != nil && old.Status == ticketCreating:
			return errTicketBusy
		case old != nil && old.Status == ticketDone && !in.Retry:
			return fail(http.StatusConflict, "this issue already has a ticket: it was sent to the webhook; send it again only if nothing came of it")
		case old != nil && !in.Retry:
			return fail(http.StatusConflict, "a ticket for this issue may already exist; look for it, then add its link or create it again")
		case i.Status != statusOpen:
			return fail(http.StatusConflict, "only an open issue can get a ticket")
		}
		if to, err = s.tracker(ctx, tx, c, in.Target, &i); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM tickets WHERE finding_id = $1", id); err != nil {
			return err
		}
		t.CreatedBy, t.base = c.name, to.base
		return tx.QueryRow(ctx, `INSERT INTO tickets (finding_id, org_id, target, status, base, created_by) VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, created_at`, id, c.org, t.Target, t.Status, to.base, t.CreatedBy).Scan(&t.id, &t.CreatedAt)
	})
	if err != nil {
		return err
	}

	// From here on the caller may leave: what happened must be stored anyway.
	link, unknown, sendErr := s.send(context.WithoutCancel(ctx), to)
	if to.target == targetWebhook && sendErr == nil {
		return s.acceptTicket(w, r, c, id, &t, link, in.Retry)
	}
	n, err := s.settleTicket(t.id, link, unknown)
	switch {
	case sendErr != nil:
		if err != nil {
			s.log.Error("storing the result of a ticket failed", "finding", id, "err", err)
		}
		return sendErr
	case err != nil:
		s.log.Error("storing the link of a ticket failed", "finding", id, "url", link, "err", err)
		return fail(http.StatusInternalServerError, "the ticket was created, but its link could not be stored: %s", link)
	case n == 0:
		return s.lateTicket(id, link)
	}
	detail := link
	if in.Retry {
		detail += " (retry)"
	}
	s.recordTicket(context.WithoutCancel(ctx), c, id, link, detail)
	t.Status, t.URL = ticketDone, link
	return writeJSON(w, http.StatusOK, t)
}

// acceptTicket ends an attempt that a webhook took, with or without a link. A
// link that a member added in the meantime stays.
func (s *server) acceptTicket(w http.ResponseWriter, r *http.Request, c *caller, finding int64, t *ticket, link string, retry bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // without the organisation, whose connections may all be in use
	defer cancel()
	var err error
	for range maxAttempts {
		err = s.db.conn(ctx, func(db *pgx.Conn) error {
			return db.QueryRow(ctx, "UPDATE tickets SET status = 'done', url = CASE WHEN url = '' THEN $2 ELSE url END WHERE id = $1 RETURNING url", t.id, link).Scan(&t.URL)
		})
		if err == nil || errors.Is(err, pgx.ErrNoRows) {
			break
		}
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return s.lateTicket(finding, link)
	case err != nil:
		s.log.Error("storing that the webhook took a ticket failed", "finding", finding, "url", link, "err", err)
		return fail(http.StatusInternalServerError, "%s", strings.TrimSuffix("the webhook took the ticket, but this could not be stored: "+link, ": "))
	}
	t.Status = ticketDone
	if t.open() {
		t.LinkBase = t.base
	}
	if t.URL == link { // else the one who added the link is in the history
		note := cmp.Or(link, t.Target)
		detail := note
		if retry {
			detail += " (retry)"
		}
		s.recordTicket(context.WithoutCancel(r.Context()), c, finding, note, detail)
	}
	return writeJSON(w, http.StatusOK, t)
}

// lockForTicket loads a finding for a change of its ticket.
func lockForTicket(ctx context.Context, tx pgx.Tx, c *caller, id int64) (i issue, err error) {
	if err = lockFinding(ctx, tx, c, id, member); err != nil {
		return i, err
	}
	if err = requireFlag(ctx, tx, c.org, flagTickets); err != nil {
		return i, err
	}
	return loadIssue(ctx, tx, c, id)
}

// settleTicket stores how an attempt ended. It touches only the ticket, because
// a scan that is being stored may lock the finding for long. n is 0 if the
// attempt is no longer the current one.
func (s *server) settleTicket(id int64, link string, unknown bool) (n int64, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for range maxAttempts {
		switch {
		case link != "":
			n, err = s.db.exec(ctx, "UPDATE tickets SET status = 'done', url = $2 WHERE id = $1 AND (status <> 'done' OR url = $2)", id, link)
		case unknown:
			n, err = s.db.exec(ctx, "UPDATE tickets SET status = 'unknown' WHERE id = $1 AND status = 'creating'", id)
		default:
			n, err = s.db.exec(ctx, "DELETE FROM tickets WHERE id = $1 AND status <> 'done'", id)
		}
		if err == nil {
			break
		}
	}
	return n, err
}

// lateTicket explains why a new ticket is not the one of the finding.
func (s *server) lateTicket(finding int64, link string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.log.Warn("a ticket was created too late to be stored", "finding", finding, "url", link)
	var exists bool
	err := s.db.conn(ctx, func(db *pgx.Conn) error {
		return db.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM findings WHERE id = $1)", finding).Scan(&exists)
	})
	if err == nil && !exists {
		return errNotFound
	}
	if link == "" {
		return fail(http.StatusConflict, "the webhook took the ticket, but this issue got another one in the meantime")
	}
	return fail(http.StatusConflict, "the ticket %s was created, but this issue got another one in the meantime", link)
}

// recordTicket writes the history. It does not ask whether the caller still
// may: the ticket exists. While a scan locks the finding it tries again and
// again, because waiting for the lock would occupy a connection.
func (s *server) recordTicket(ctx context.Context, c *caller, finding int64, link, detail string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		err := s.db.tx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT 1 FROM findings WHERE id = $1 FOR KEY SHARE NOWAIT", finding); err != nil {
				return err
			}
			return ticketHistory(ctx, tx, c, finding, link, detail)
		})
		if err == nil {
			return
		}
		if (isBusy(err) || errors.Is(err, errBusy)) && ctx.Err() == nil {
			select {
			case <-time.After(250 * time.Millisecond):
				continue
			case <-ctx.Done():
			}
		}
		s.log.Error("recording a ticket in the history failed", "finding", finding, "url", link, "err", err)
		return
	}
}

func ticketHistory(ctx context.Context, tx pgx.Tx, c *caller, finding int64, link, detail string) error {
	if _, err := tx.Exec(ctx, "INSERT INTO finding_events (finding_id, actor, action, note) VALUES ($1, $2, 'ticket', $3)", finding, c.name, link); err != nil {
		return err
	}
	return audit(ctx, tx, c.org, c.name, "finding.ticket", fmt.Sprintf("finding %d", finding), detail)
}

// linkTicket stores the link to a ticket that turned out to exist.
func (s *server) linkTicket(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct{ URL string }
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if in.URL = strings.TrimSpace(in.URL); in.URL == "" {
		return fail(http.StatusBadRequest, "url is required")
	}
	ctx := r.Context()
	var t *ticket
	err = s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		i, err := lockForTicket(ctx, tx, c, id)
		if err != nil {
			return err
		}
		if t = i.Ticket; t == nil || !t.open() {
			return fail(http.StatusConflict, "a link can only be added when it is unknown whether the ticket exists")
		}
		if t.base == "" {
			return fail(http.StatusConflict, "the settings of the webhook did not say what links start with; create the ticket again instead")
		}
		link, ok := ticketLink(t.Target, t.base, in.URL)
		if !ok {
			return fail(http.StatusBadRequest, "the link must start with %s and lead to the ticket", t.base)
		}
		err = tx.QueryRow(ctx, "UPDATE tickets SET status = 'done', url = $2 WHERE id = $1 AND status <> 'creating' AND url = '' RETURNING status, url", t.id, link).Scan(&t.Status, &t.URL)
		if errors.Is(err, pgx.ErrNoRows) { // the late answer of the tracker was faster
			return fail(http.StatusConflict, "this ticket has just changed, load the page again")
		} else if err != nil {
			return err
		}
		t.LinkBase = ""
		return ticketHistory(ctx, tx, c, id, link, link)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, t)
}
