package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (s *server) githubWebhook(w http.ResponseWriter, r *http.Request) error {
	if s.cfg.GitHubWebhookSecret == "" {
		return errNotFound
	}
	body, err := readBody(w, r, maxBody)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, []byte(s.cfg.GitHubWebhookSecret))
	mac.Write(body)
	sig, ok := strings.CutPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256=")
	got, err := hex.DecodeString(sig)
	if !ok || err != nil || !hmac.Equal(got, mac.Sum(nil)) {
		return fail(http.StatusUnauthorized, "invalid signature")
	}
	// The answer does not tell what was queued: the secret is shared by all organisations.
	if r.Header.Get("X-GitHub-Event") != "push" {
		return writeJSON(w, http.StatusOK, struct{}{})
	}

	var push struct {
		Ref        string
		Deleted    bool
		Repository struct {
			CloneURL      string `json:"clone_url"`
			DefaultBranch string `json:"default_branch"`
		}
	}
	if err := unmarshal(body, &push); err != nil {
		return err
	}
	u, err := url.Parse(push.Repository.CloneURL)
	if err != nil || u.Host == "" {
		return fail(http.StatusBadRequest, "repository.clone_url is missing")
	}
	branch, isBranch := strings.CutPrefix(push.Ref, "refs/heads/")
	var n int64
	if isBranch && branch != "" && !push.Deleted && s.cfg.Scan != nil {
		ctx := r.Context()
		// A project may track another branch than the repository's default one.
		err := s.db.conn(ctx, func(db *pgx.Conn) error {
			tag, err := db.Exec(ctx, fmt.Sprintf(queueMany, "'webhook', $2",
				"repo_key = $1 AND repo_key <> '' AND $2 = coalesce(nullif(branch, ''), $3)", maxQueued),
				repoKey(u), branch, push.Repository.DefaultBranch)
			n = tag.RowsAffected()
			return err
		})
		if err != nil {
			return err
		}
		if n > 0 {
			s.wakeWorker()
		}
	}
	return writeJSON(w, http.StatusAccepted, struct{}{})
}
