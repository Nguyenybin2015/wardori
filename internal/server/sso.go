package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

const (
	ssoCookie     = "wardori_sso" // binds a sign-in to the browser that started it
	ssoCookiePath = "/api/sso"
	ssoStateTTL   = 10 * time.Minute
	ssoSessionTTL = 12 * time.Hour
	googleIssuer  = "https://accounts.google.com"
)

type ssoConfig struct {
	Enabled        bool     `json:"enabled"`
	Issuer         string   `json:"issuer"`
	ClientID       string   `json:"clientId"`
	Label          string   `json:"label"`
	AllowedDomains []string `json:"allowedDomains"`
	GroupsClaim    string   `json:"groupsClaim"`
	DefaultRole    string   `json:"defaultRole"`
	RequireSSO     bool     `json:"requireSso"`

	org    int64
	secret []byte // encrypted
}

// loadSSO returns nil if the organisation has not configured SSO.
func loadSSO(ctx context.Context, q querier, org int64) (*ssoConfig, error) {
	c := &ssoConfig{org: org}
	err := q.QueryRow(ctx, `SELECT enabled, issuer, client_id, client_secret, label, allowed_domains, groups_claim, default_role, require_sso
		FROM sso_config WHERE org_id = $1`, org).
		Scan(&c.Enabled, &c.Issuer, &c.ClientID, &c.secret, &c.Label, &c.AllowedDomains, &c.GroupsClaim, &c.DefaultRole, &c.RequireSSO)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// redirectURL differs per organisation. A provider returns a code only to the
// address registered with it, so the path tells whose provider issued the code.
func (s *server) redirectURL(org int64) string {
	return fmt.Sprintf("%s/api/sso/callback/%d", s.cfg.PublicURL, org)
}

func (s *server) writeSSO(w http.ResponseWriter, org int64, c *ssoConfig) error {
	out := struct {
		Configured bool `json:"configured"`
		Available  bool `json:"available"`
		SecretSet  bool `json:"secretSet"`
		ssoConfig
		RedirectURL string `json:"redirectUrl"`
	}{Available: s.aead != nil, RedirectURL: s.redirectURL(org),
		ssoConfig: ssoConfig{AllowedDomains: []string{}, GroupsClaim: "groups", DefaultRole: "none"}}
	if c != nil {
		out.Configured, out.SecretSet, out.ssoConfig = true, true, *c
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) getSSO(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	var cfg *ssoConfig
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		cfg, err = loadSSO(ctx, db, c.org)
		return err
	})
	if err != nil {
		return err
	}
	return s.writeSSO(w, c.org, cfg)
}

func (cfg *ssoConfig) check() (err error) {
	if cfg.Issuer, err = parseIssuer(cfg.Issuer); err != nil {
		return err
	}
	if cfg.ClientID, err = cleanName("clientId", cfg.ClientID); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Label) == "" {
		cfg.Label = "single sign-on"
	}
	if cfg.Label, err = cleanName("label", cfg.Label); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.GroupsClaim) == "" {
		cfg.GroupsClaim = "groups"
	}
	if cfg.GroupsClaim, err = cleanName("groupsClaim", cfg.GroupsClaim); err != nil {
		return err
	}
	// Making everybody in the company an admin is never what anyone wants; a group with an admin grant can do it for some.
	if r, ok := parseRole(cfg.DefaultRole); !ok || r == admin {
		return fail(http.StatusBadRequest, "defaultRole must be none, viewer, developer or member")
	}
	domains := []string{}
	for _, d := range cfg.AllowedDomains {
		d = normEmail(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if !hostPattern.MatchString(d) || !strings.Contains(d, ".") || len(d) > 253 {
			return fail(http.StatusBadRequest, "allowedDomains contains an invalid domain")
		}
		domains = append(domains, d)
	}
	if len(domains) > 100 {
		return fail(http.StatusBadRequest, "too many allowed domains")
	}
	if cfg.Issuer == googleIssuer && len(domains) == 0 {
		return fail(http.StatusBadRequest, "allowedDomains is required for Google, which signs in anybody with a Google account")
	}
	cfg.AllowedDomains = domains
	return nil
}

func (s *server) putSSO(w http.ResponseWriter, r *http.Request, c *caller) error {
	if s.aead == nil {
		return fail(http.StatusConflict, "single sign-on needs WARDORI_SECRET_KEY to be set on the server")
	}
	var in struct {
		ssoConfig
		ClientSecret string
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	cfg := &in.ssoConfig
	cfg.org = c.org
	if err := cfg.check(); err != nil {
		return err
	}
	if len(in.ClientSecret) > 2000 {
		return fail(http.StatusBadRequest, "clientSecret is too long")
	}
	ctx := r.Context()
	// Switching off must also work while the provider is down.
	if cfg.Enabled {
		if !s.logins.allow(fmt.Sprintf("discovery %d", c.org), 60) {
			return fail(http.StatusTooManyRequests, "too many attempts, try again later")
		}
		if _, err := s.oidc.provider(ctx, cfg.Issuer, true); err != nil {
			s.log.Warn("sso discovery failed", "org", c.org, "err", shorten(err))
			return fail(http.StatusBadRequest, "no OpenID Connect provider answers at this issuer; the server log has details")
		}
	}
	err := s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		old, err := loadSSO(ctx, tx, c.org)
		if err != nil {
			return err
		}
		moved := old != nil && old.Issuer != cfg.Issuer
		switch {
		case in.ClientSecret != "":
			cfg.secret = s.aead.Seal(nil, nil, []byte(in.ClientSecret), secretContext(c.org, cfg.Issuer))
		case old == nil:
			return fail(http.StatusBadRequest, "clientSecret is required")
		case moved: // or the stored secret could be sent to a server of the caller's choice
			return fail(http.StatusBadRequest, "changing the issuer needs the client secret again")
		default:
			cfg.secret = old.secret
		}
		_, err = tx.Exec(ctx, `INSERT INTO sso_config (org_id, enabled, issuer, client_id, client_secret, label, allowed_domains, groups_claim, default_role, require_sso)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (org_id) DO UPDATE SET enabled = excluded.enabled, issuer = excluded.issuer, client_id = excluded.client_id,
				client_secret = excluded.client_secret, label = excluded.label, allowed_domains = excluded.allowed_domains,
				groups_claim = excluded.groups_claim, default_role = excluded.default_role, require_sso = excluded.require_sso`,
			c.org, cfg.Enabled, cfg.Issuer, cfg.ClientID, cfg.secret, cfg.Label, cfg.AllowedDomains, cfg.GroupsClaim, cfg.DefaultRole, cfg.RequireSSO)
		if err != nil {
			return err
		}
		if !cfg.Enabled || moved {
			err = endSSO(ctx, tx, c.org)
		} else if old != nil && old.GroupsClaim != cfg.GroupsClaim {
			err = dropSSOMembers(ctx, tx, c.org)
		}
		if err != nil {
			return err
		}
		detail := fmt.Sprintf("enabled %t, client %s, domains %s, groups claim %s, default role %s, required %t, secret changed %t",
			cfg.Enabled, cfg.ClientID, strings.Join(cfg.AllowedDomains, " "), cfg.GroupsClaim, cfg.DefaultRole, cfg.RequireSSO, in.ClientSecret != "")
		return audit(ctx, tx, c.org, c.name, "sso.update", cfg.Issuer, detail)
	})
	if err != nil {
		return err
	}
	return s.writeSSO(w, c.org, cfg)
}

func (s *server) deleteSSO(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	return noContent(w, s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		var issuer string
		err := tx.QueryRow(ctx, "DELETE FROM sso_config WHERE org_id = $1 RETURNING issuer", c.org).Scan(&issuer)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		if err := endSSO(ctx, tx, c.org); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "sso.delete", issuer, "")
	}))
}

// endSSO withdraws everything that rests on the word of a provider that is no longer in use.
func endSSO(ctx context.Context, tx pgx.Tx, org int64) error {
	for _, sql := range []string{
		"DELETE FROM sessions WHERE sso AND user_id IN (SELECT id FROM users WHERE org_id = $1)",
		"DELETE FROM sso_states WHERE org_id = $1",
	} {
		if _, err := tx.Exec(ctx, sql, org); err != nil {
			return err
		}
	}
	return dropSSOMembers(ctx, tx, org)
}

func dropSSOMembers(ctx context.Context, tx pgx.Tx, org int64) error {
	_, err := tx.Exec(ctx, "DELETE FROM group_members WHERE via = 'sso' AND group_id IN (SELECT id FROM groups WHERE org_id = $1)", org)
	return err
}

func (s *server) authConfig(w http.ResponseWriter, r *http.Request, _ *caller) error {
	var out struct {
		SSO struct {
			Enabled bool    `json:"enabled"`
			Org     *string `json:"org"`
			Label   *string `json:"label"`
		} `json:"sso"`
	}
	if s.aead != nil {
		ctx := r.Context()
		err := s.db.conn(ctx, func(db *pgx.Conn) error {
			return db.QueryRow(ctx, `SELECT count(c.org_id) > 0, CASE WHEN count(*) = 1 THEN min(o.name) FILTER (WHERE c.org_id IS NOT NULL) END, CASE WHEN count(*) = 1 THEN min(c.label) END
				FROM orgs o LEFT JOIN sso_config c ON c.org_id = o.id AND c.enabled`).Scan(&out.SSO.Enabled, &out.SSO.Org, &out.SSO.Label)
		})
		if err != nil {
			return err
		}
	}
	return writeJSON(w, http.StatusOK, out)
}

// ssoError is a reason for a failed sign-in that the login page explains.
type ssoError string

const (
	ssoUnavailable ssoError = "unavailable"
	ssoDenied      ssoError = "denied"
	ssoExpired     ssoError = "expired"
	ssoNotAllowed  ssoError = "not_allowed"
	ssoFailed      ssoError = "failed"
)

func (e ssoError) Error() string { return "single sign-on: " + string(e) }

// ssoFail logs the cause and sends the browser back to the login page.
func (s *server) ssoFail(w http.ResponseWriter, r *http.Request, err error) error {
	code := ssoFailed
	errors.As(err, &code)
	s.log.Warn("sso sign-in failed", "reason", string(code), "ip", s.origin(r).ip, "err", shorten(err))
	http.Redirect(w, r, "/login?sso_error="+string(code), http.StatusSeeOther)
	return nil
}

func shorten(err error) string {
	var re *oauth2.RetrieveError
	msg := err.Error()
	if errors.As(err, &re) { // its message contains the whole response
		msg = "token endpoint: " + re.ErrorCode
		if re.Response != nil {
			msg += " " + re.Response.Status
		}
	}
	cut(&msg, 500)
	return msg
}

func localPath(p string) bool {
	return len(p) <= 2000 && strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") &&
		!strings.ContainsFunc(p, func(r rune) bool { return r == '\\' || r == unicode.ReplacementChar || unicode.IsControl(r) })
}

func (s *server) limitSSO(w http.ResponseWriter, r *http.Request, step string) error {
	// Generous, since a whole office may share one address.
	if from := s.origin(r); !s.logins.allow("sso "+step+" "+from.ip, from.limit(1000)) {
		w.Header().Set("Retry-After", "900")
		return fail(http.StatusTooManyRequests, "too many sign-in attempts, try again later")
	}
	return nil
}

func (s *server) ssoStart(w http.ResponseWriter, r *http.Request, _ *caller) error {
	// Another site must not sign the visitor in, possibly to an account of its choice.
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		return fail(http.StatusForbidden, "open the login page of Wardori to sign in")
	}
	if err := s.limitSSO(w, r, "start"); err != nil {
		return err
	}
	q := newQuery(r)
	back := q.Get("return")
	if back == "" {
		back = "/"
	}
	if q.err != nil || !localPath(back) {
		return fail(http.StatusBadRequest, "return must be a path on this server")
	}
	ctx := r.Context()
	var cfg *ssoConfig
	err := s.db.conn(ctx, func(db *pgx.Conn) error {
		var org int64
		err := db.QueryRow(ctx, "SELECT id FROM orgs WHERE name = $1", q.Get("org")).Scan(&org)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // answered like an organisation without SSO
		} else if err != nil {
			return err
		}
		cfg, err = loadSSO(ctx, db, org)
		return err
	})
	if err != nil {
		return err
	}
	if s.aead == nil || cfg == nil || !cfg.Enabled {
		return s.ssoFail(w, r, ssoUnavailable)
	}
	p, err := s.oidc.provider(ctx, cfg.Issuer, false)
	if err != nil {
		return s.ssoFail(w, r, fmt.Errorf("%w: %s", ssoUnavailable, shorten(err)))
	}

	state, browser, nonce, verifier := randomToken(), randomToken(), randomToken(), oauth2.GenerateVerifier()
	_, err = s.db.exec(ctx, `INSERT INTO sso_states (state_hash, browser_hash, org_id, issuer, nonce, verifier, return_to, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, hash(state), hash(browser), cfg.org, cfg.Issuer, nonce, verifier, back, time.Now().Add(ssoStateTTL))
	if err != nil {
		return err
	}
	s.setCookie(w, ssoCookie, ssoCookiePath, browser, ssoStateTTL)
	http.Redirect(w, r, p.oauth(cfg, "", s.redirectURL(cfg.org)).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
	return nil
}

type claims struct {
	issuer, subject, email string
	verified               bool // the provider says that the email is verified
	groups                 []string
	groupsOmitted          bool // the provider has groups for the user, but did not send them
}

func (s *server) ssoCallback(w http.ResponseWriter, r *http.Request, _ *caller) error {
	if err := s.limitSSO(w, r, "callback"); err != nil {
		return err
	}
	s.setCookie(w, ssoCookie, ssoCookiePath, "", 0)
	session, back, err := s.finishSSO(r)
	if err != nil {
		return s.ssoFail(w, r, err)
	}
	s.setCookie(w, sessionCookie, "/", session, ssoSessionTTL)
	http.Redirect(w, r, back, http.StatusSeeOther)
	return nil
}

func (s *server) finishSSO(r *http.Request) (session, back string, err error) {
	ctx, params := r.Context(), r.URL.Query()
	// Deleting comes first, so a state works once, whatever happens next.
	var org int64
	var browser []byte
	var issuer, nonce, verifier string
	var expires time.Time
	var cfg *ssoConfig
	err = s.db.conn(ctx, func(db *pgx.Conn) error {
		err := db.QueryRow(ctx, "DELETE FROM sso_states WHERE state_hash = $1 RETURNING org_id, browser_hash, issuer, nonce, verifier, return_to, expires_at", hash(params.Get("state"))).
			Scan(&org, &browser, &issuer, &nonce, &verifier, &back, &expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return ssoExpired
		} else if err != nil {
			return err
		}
		cfg, err = loadSSO(ctx, db, org)
		return err
	})
	if err != nil {
		return "", "", err
	}
	// Otherwise a malicious provider of one organisation could send the browser
	// on to another's, and have the code that comes back delivered to itself.
	if r.PathValue("org") != strconv.FormatInt(org, 10) {
		return "", "", errors.New("the response arrived at the address of another organisation")
	}
	ck, err := r.Cookie(ssoCookie)
	if err != nil || subtle.ConstantTimeCompare(hash(ck.Value), browser) != 1 || time.Now().After(expires) {
		return "", "", ssoExpired
	}
	if s.aead == nil || cfg == nil || !cfg.Enabled || cfg.Issuer != issuer {
		return "", "", ssoUnavailable
	}
	p, err := s.oidc.provider(ctx, issuer, false)
	if err != nil {
		return "", "", fmt.Errorf("%w: %s", ssoUnavailable, shorten(err))
	}
	// The same defence from the provider's side, where supported (RFC 9207).
	if iss := params.Get("iss"); iss != issuer && (iss != "" || p.sendsIss) {
		return "", "", errors.New("the response is from another issuer")
	}
	if e := params.Get("error"); e == "access_denied" {
		return "", "", ssoDenied
	} else if e != "" {
		return "", "", fmt.Errorf("the identity provider reported %q", e)
	}

	secret, err := s.aead.Open(nil, nil, cfg.secret, secretContext(org, issuer))
	if err != nil {
		return "", "", fmt.Errorf("%w: the client secret was encrypted with another key", ssoUnavailable)
	}
	ctx = oidc.ClientContext(ctx, s.oidc.http)
	tok, err := p.oauth(cfg, string(secret), s.redirectURL(org)).Exchange(ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		return "", "", err
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw) // signature, issuer, audience, expiry
	if err != nil {
		return "", "", err
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 {
		return "", "", errors.New("wrong nonce")
	}
	who, err := readClaims(idt, cfg)
	if err != nil {
		return "", "", err
	}
	session, err = s.signIn(r, cfg, who)
	return session, back, err
}

// readClaims extracts the identity from a verified token and applies the rules about email addresses.
func readClaims(idt *oidc.IDToken, cfg *ssoConfig) (claims, error) {
	who := claims{issuer: cfg.Issuer, subject: idt.Subject}
	var all map[string]json.RawMessage
	if err := idt.Claims(&all); err != nil {
		return who, err
	}
	str := func(name string) (v string) {
		json.Unmarshal(all[name], &v)
		return v
	}
	if azp := str("azp"); azp != cfg.ClientID && (azp != "" || len(idt.Audience) > 1) {
		return who, errors.New("the token was issued to another client")
	}
	if who.subject == "" || len(who.subject) > 255 || strings.ContainsFunc(who.subject, unicode.IsControl) {
		return who, errors.New("missing or invalid subject")
	}
	who.email = normEmail(str("email"))
	if !validEmail(who.email) {
		return who, fmt.Errorf("%w: no usable email claim", ssoNotAllowed)
	}
	// Some providers send a string. Absent is accepted, anything but true is not.
	v, ok := all["email_verified"]
	who.verified = string(v) == "true" || string(v) == `"true"`
	if ok && !who.verified {
		return who, fmt.Errorf("%w: email is not verified", ssoNotAllowed)
	}
	domain := who.email[strings.LastIndexByte(who.email, '@')+1:]
	if len(cfg.AllowedDomains) > 0 && !slices.Contains(cfg.AllowedDomains, domain) {
		return who, fmt.Errorf("%w: email domain is not allowed", ssoNotAllowed)
	}
	if json.Unmarshal(all[cfg.GroupsClaim], &who.groups) != nil {
		who.groups = nil
		if one := str(cfg.GroupsClaim); one != "" {
			who.groups = []string{one}
		}
	}
	// Entra does this for members of more than about 200 groups.
	var elsewhere map[string]json.RawMessage
	json.Unmarshal(all["_claim_names"], &elsewhere)
	_, who.groupsOmitted = elsewhere[cfg.GroupsClaim]
	who.groups = slices.DeleteFunc(who.groups, func(g string) bool { return strings.ContainsRune(g, 0) })
	return who, nil
}

// signIn finds or creates the user, brings the group memberships in line and starts a session.
func (s *server) signIn(r *http.Request, cfg *ssoConfig, who claims) (session string, err error) {
	ctx := r.Context()
	err = s.db.tx(ctx, func(tx pgx.Tx) error {
		if err := lockAccess(ctx, tx, cfg.org); err != nil {
			return err
		}
		// The admin may have changed the configuration while the browser was away.
		now, err := loadSSO(ctx, tx, cfg.org)
		if err != nil {
			return err
		}
		if now == nil || !now.Enabled || now.Issuer != cfg.Issuer || now.ClientID != cfg.ClientID || !slices.Equal(now.AllowedDomains, cfg.AllowedDomains) || now.GroupsClaim != cfg.GroupsClaim {
			return ssoUnavailable
		}

		var user, byEmail, emailOrg int64
		err = tx.QueryRow(ctx, "SELECT user_id FROM identities WHERE org_id = $1 AND issuer = $2 AND subject = $3", cfg.org, who.issuer, who.subject).Scan(&user)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = tx.QueryRow(ctx, "SELECT id, org_id FROM users WHERE email = $1", who.email).Scan(&byEmail, &emailOrg)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if byEmail != 0 && emailOrg != cfg.org {
			return fmt.Errorf("%w: the email belongs to another organisation", ssoNotAllowed)
		}
		if user == 0 {
			if user, err = linkUser(ctx, tx, now, who, byEmail); err != nil {
				return err
			}
		}
		var email string
		if err := tx.QueryRow(ctx, "SELECT email FROM users WHERE id = $1", user).Scan(&email); err != nil {
			return err
		}
		if err := syncGroups(ctx, tx, cfg.org, user, email, who.groups); err != nil {
			return err
		}
		if who.groupsOmitted {
			s.log.Warn("the identity provider did not send the user's groups because there are too many", "org", cfg.org, "user", user)
			err := audit(ctx, tx, cfg.org, "single sign-on", "user.groups_missing", email,
				"the identity provider did not send the groups because there are too many; limit the groups claim to groups assigned to the application")
			if err != nil {
				return err
			}
		}
		if ck, err := r.Cookie(sessionCookie); err == nil {
			var other bool
			err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM sessions WHERE token_hash = $1 AND expires_at > now() AND user_id <> $2)", hash(ck.Value), user).Scan(&other)
			if err != nil {
				return err
			}
			if other {
				return errors.New("the browser is signed in as somebody else, who has to sign out first")
			}
		}
		if session, err = newSession(ctx, tx, r, user, true, ssoSessionTTL); err != nil {
			return err
		}
		return audit(ctx, tx, cfg.org, email, "login.sso", email, "from "+s.origin(r).ip)
	})
	return session, err
}

func linkUser(ctx context.Context, tx pgx.Tx, cfg *ssoConfig, who claims, existing int64) (int64, error) {
	user, action := existing, "user.link"
	if existing != 0 && !who.verified {
		var role string
		if err := tx.QueryRow(ctx, "SELECT role FROM users WHERE id = $1", existing).Scan(&role); err != nil {
			return 0, err
		}
		if role == "admin" {
			return 0, fmt.Errorf("%w: the provider does not say whether the email is verified, which is not enough to take over an admin", ssoNotAllowed)
		}
	}
	if user == 0 {
		action = "user.create"
		var err error
		user, err = insertUser(ctx, tx, cfg.org, who.email, nil, cfg.DefaultRole)
		var ae *apiError
		if errors.As(err, &ae) { // created in another organisation a moment ago
			return 0, fmt.Errorf("%w: %s", ssoNotAllowed, ae.msg)
		} else if err != nil {
			return 0, err
		}
	}
	_, err := tx.Exec(ctx, "INSERT INTO identities (org_id, issuer, subject, user_id) VALUES ($1, $2, $3, $4)", cfg.org, who.issuer, who.subject, user)
	if isUniqueViolation(err) {
		// The address may have been given to somebody else; they must not inherit the account.
		return 0, fmt.Errorf("%w: the user is linked to another account of the identity provider", ssoNotAllowed)
	} else if err != nil {
		return 0, err
	}
	return user, audit(ctx, tx, cfg.org, "single sign-on", action, who.email, "subject "+who.subject)
}

// syncGroups makes the memberships managed by SSO equal to the groups claim.
func syncGroups(ctx context.Context, tx pgx.Tx, org, user int64, email string, claimed []string) error {
	if claimed == nil {
		claimed = []string{}
	}
	names := func(sql string, args ...any) ([]string, error) {
		rows, _ := tx.Query(ctx, sql, args...)
		return pgx.CollectRows(rows, pgx.RowTo[string])
	}
	removed, err := names(`DELETE FROM group_members m USING groups g WHERE m.user_id = $1 AND m.via = 'sso' AND g.id = m.group_id
		AND (g.external_name = ANY($2)) IS NOT TRUE RETURNING g.name`, user, claimed)
	if err != nil {
		return err
	}
	added, err := names(`WITH new AS (
			INSERT INTO group_members (group_id, user_id, via) SELECT id, $2, 'sso' FROM groups WHERE org_id = $1 AND external_name = ANY($3)
			ON CONFLICT DO NOTHING RETURNING group_id
		) SELECT name FROM groups JOIN new ON id = group_id`, org, user, claimed)
	if err != nil {
		return err
	}
	if len(added)+len(removed) == 0 {
		return nil
	}
	detail := fmt.Sprintf("added to: %s; removed from: %s", strings.Join(added, ", "), strings.Join(removed, ", "))
	cut(&detail, 4000)
	return audit(ctx, tx, org, "single sign-on", "user.groups", email, detail)
}
