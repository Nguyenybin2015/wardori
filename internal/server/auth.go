package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookie = "wardori_session"
	sessionTTL    = 7 * 24 * time.Hour
	tokenPrefix   = "wdr_"
	oldPrefix     = "wst_" // tokens made before the project was renamed
	minPassword   = 12
	maxPassword   = 72 // bytes; bcrypt ignores the rest

	deviceCookie = "wardori_device"
	deviceTTL    = 180 * 24 * time.Hour
)

var bcryptCost = 12 // lowered by tests

// dummyHash keeps the login time of unknown users the same as that of known ones.
var dummyHash = sync.OnceValue(func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), bcryptCost)
	if err != nil {
		panic(err)
	}
	return h
})

type user struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	Role        string `json:"role"`
	Org         string `json:"org"`
	HasPassword bool   `json:"hasPassword"`
	SSO         bool   `json:"sso"`
}

// profile is what callers learn about themselves.
type profile struct {
	user
	CanCreateProjects bool     `json:"canCreateProjects"`
	Features          features `json:"features"`
}

func (s *server) profile(ctx context.Context, c *caller) (profile, error) {
	o, err := s.settings(ctx, c.org)
	return profile{
		user{ID: c.user, Email: c.name, Role: c.orgRole().String(), Org: c.orgName, HasPassword: c.hasPassword, SSO: c.sso},
		c.canCreateProjects(),
		o.features,
	}, err
}

func hash(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *server) login(w http.ResponseWriter, r *http.Request, _ *caller) error {
	var in struct{ Email, Password string }
	if err := decode(w, r, &in); err != nil {
		return err
	}
	ctx, email, from := r.Context(), normEmail(in.Email), s.origin(r)
	if len(email) > 254 {
		email = ""
	}
	counted, err := s.limitLogin(r, from, email)
	if err != nil {
		return err
	}

	var user, org int64
	var role, stored string
	var ssoOnly bool
	err = s.db.conn(ctx, func(db *pgx.Conn) error {
		return db.QueryRow(ctx, `SELECT u.id, u.org_id, u.role, coalesce(u.password_hash, ''), coalesce(c.enabled AND c.require_sso, false)
			FROM users u LEFT JOIN sso_config c ON c.org_id = u.org_id WHERE u.email = $1`, email).
			Scan(&user, &org, &role, &stored, &ssoOnly)
	})
	known := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// Unknown users and those without a password take as long as everybody else.
	compare := []byte(stored)
	if stored == "" {
		compare = dummyHash()
	}
	ok, err := s.checkPassword(ctx, compare, in.Password)
	if err != nil {
		return err
	}
	if stored == "" || !ok {
		if known {
			err := s.db.conn(ctx, func(db *pgx.Conn) error {
				return audit(ctx, db, org, email, "login.failed", email, "from "+from.ip)
			})
			if err != nil {
				return err
			}
		}
		s.log.Warn("login failed", "ip", from.ip)
		return fail(http.StatusUnauthorized, "wrong email or password")
	}
	if ssoOnly && role != "admin" {
		return fail(http.StatusForbidden, "your organisation requires single sign-on")
	}

	var c *caller
	var token string
	err = s.db.tx(ctx, func(tx pgx.Tx) (err error) {
		if token, err = newSession(ctx, tx, r, user, false, sessionTTL); err != nil {
			return err
		}
		if c, err = (&caller{secret: hash(token)}).reload(ctx, tx); err != nil {
			return err
		}
		return audit(ctx, tx, org, email, "login", email, "from "+from.ip)
	})
	if err != nil {
		return err
	}
	p, err := s.profile(ctx, c)
	if err != nil {
		return err
	}
	for _, key := range counted {
		s.logins.forgive(key)
	}
	s.setCookie(w, deviceCookie, "/api/login", s.deviceToken(email, time.Now().Add(deviceTTL)), deviceTTL)
	s.setCookie(w, sessionCookie, "/", token, sessionTTL)
	return writeJSON(w, http.StatusOK, p)
}

var errTooManyLogins = &apiError{http.StatusTooManyRequests, "too many login attempts, try again later", 900}

// limitLogin counts an attempt before the password is checked, so parallel
// guesses cannot slip through. Nobody can lock others out of an account:
// attempts at one account from many addresses only become slow, and a browser
// that has signed in to it before has a limit of its own.
func (s *server) limitLogin(r *http.Request, from origin, email string) (counted []string, err error) {
	if s.knownDevice(r, email) {
		key := "device " + email
		if !s.logins.allow(key, 30) {
			return nil, errTooManyLogins
		}
		return []string{key}, nil
	}
	ip := "ip " + from.ip
	if !s.logins.allow(ip, from.limit(300)) {
		return nil, errTooManyLogins
	}
	counted = append(counted, ip)
	if !from.shared {
		pair := "pair " + from.ip + " " + email
		if !s.logins.allow(pair, 10) {
			return nil, errTooManyLogins
		}
		counted = append(counted, pair)
	}
	account := "email " + email
	n := s.logins.count(account, 1000)
	counted = append(counted, account)
	if n <= 20 {
		return counted, nil
	}
	defer s.delayed.Add(-1)
	if s.delayed.Add(1) > 2000 {
		return nil, errBusy
	}
	if !sleep(r.Context(), min(time.Duration(n-20)*250*time.Millisecond, s.loginDelay), nil) {
		return nil, r.Context().Err()
	}
	return counted, nil
}

// deviceToken marks a browser that has signed in to an account. It does not name the account.
func (s *server) deviceToken(email string, expires time.Time) string {
	exp := strconv.FormatInt(expires.Unix(), 10)
	mac := hmac.New(sha256.New, s.deviceKey)
	mac.Write([]byte(exp + " " + email))
	return exp + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) knownDevice(r *http.Request, email string) bool {
	ck, err := r.Cookie(deviceCookie)
	if err != nil {
		return false
	}
	exp, _, _ := strings.Cut(ck.Value, ".")
	n, err := strconv.ParseInt(exp, 10, 64)
	expires := time.Unix(n, 0)
	return err == nil && time.Now().Before(expires) && hmac.Equal([]byte(ck.Value), []byte(s.deviceToken(email, expires)))
}

// serverKey returns a random key that all servers on this database share.
func serverKey(ctx context.Context, db *pool, name string) (key []byte, err error) {
	fresh := make([]byte, 32)
	rand.Read(fresh)
	err = db.conn(ctx, func(c *pgx.Conn) error {
		if _, err := c.Exec(ctx, "INSERT INTO server_keys (name, value) VALUES ($1, $2) ON CONFLICT DO NOTHING", name, fresh); err != nil {
			return err
		}
		return c.QueryRow(ctx, "SELECT value FROM server_keys WHERE name = $1", name).Scan(&key)
	})
	return key, err
}

func (s *server) checkPassword(ctx context.Context, hash []byte, password string) (bool, error) {
	select {
	case s.bcryptSem <- struct{}{}:
		defer func() { <-s.bcryptSem }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	ok := bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
	return ok && len(password) <= maxPassword, nil
}

// newSession starts a session under a fresh token and ends the one the browser had before.
func newSession(ctx context.Context, tx pgx.Tx, r *http.Request, user int64, sso bool, ttl time.Duration) (string, error) {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE token_hash = $1", hash(ck.Value)); err != nil {
			return "", err
		}
	}
	token := randomToken()
	_, err := tx.Exec(ctx, "INSERT INTO sessions (token_hash, user_id, expires_at, sso) VALUES ($1, $2, $3, $4)", hash(token), user, time.Now().Add(ttl), sso)
	return token, err
}

// setCookie sets a cookie, or deletes it if value is empty.
func (s *server) setCookie(w http.ResponseWriter, name, path, value string, ttl time.Duration) {
	age := int(ttl.Seconds())
	if value == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: age,
		HttpOnly: true, Secure: s.cfg.SecureCookies, SameSite: http.SameSiteLaxMode, // Strict would break the redirect from the identity provider
	})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request, _ *caller) error {
	if ck, err := r.Cookie(sessionCookie); err == nil {
		if _, err := s.db.exec(r.Context(), "DELETE FROM sessions WHERE token_hash = $1", hash(ck.Value)); err != nil {
			return err
		}
	}
	s.setCookie(w, sessionCookie, "/", "", 0)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *server) me(w http.ResponseWriter, r *http.Request, c *caller) error {
	p, err := s.profile(r.Context(), c)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, p)
}

func (s *server) changePassword(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in struct{ Current, New string }
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if !c.hasPassword {
		return fail(http.StatusConflict, "your account has no password; you sign in through single sign-on")
	}
	if err := checkPasswordRules(in.New); err != nil {
		return err
	}
	key := fmt.Sprintf("password %d", c.user)
	if !s.logins.allow(key, 10) {
		w.Header().Set("Retry-After", "900")
		return fail(http.StatusTooManyRequests, "too many attempts, try again later")
	}
	ctx := r.Context()
	var stored string
	err := s.db.conn(ctx, func(db *pgx.Conn) error {
		return db.QueryRow(ctx, "SELECT coalesce(password_hash, '') FROM users WHERE id = $1", c.user).Scan(&stored)
	})
	if err != nil {
		return err
	}
	if ok, err := s.checkPassword(ctx, []byte(stored), in.Current); err != nil {
		return err
	} else if !ok {
		return fail(http.StatusForbidden, "the current password is wrong")
	}
	s.logins.forgive(key)
	pw, err := s.hashPassword(ctx, in.New)
	if err != nil {
		return err
	}
	return noContent(w, s.write(ctx, c, func(tx pgx.Tx, c *caller) error {
		tag, err := tx.Exec(ctx, "UPDATE users SET password_hash = $2 WHERE id = $1 AND password_hash = $3", c.user, string(pw), stored)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fail(http.StatusConflict, "the password was changed in the meantime")
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2", c.user, c.secret); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "user.password", c.name, "")
	}))
}

func (s *server) listTokens(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx, out := r.Context(), []tokenRow{}
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		rows, _ := db.Query(ctx, `SELECT id, name, prefix, created_at, last_used_at, project, environment, expires_at
			FROM tokens WHERE org_id = $1 ORDER BY id DESC`, c.org)
		out, err = pgx.AppendRows(out, rows, pgx.RowToStructByPos[tokenRow])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) createToken(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in struct {
		Name                 string
		Project, Environment *string
		ExpiresInDays        *int
	}
	if err := decode(w, r, &in); err != nil {
		return err
	}
	name, err := cleanName("name", in.Name)
	if err != nil {
		return err
	}
	if err := checkScope(in.Project, in.Environment); err != nil {
		return err
	}
	secret := tokenPrefix + randomToken()
	out := struct {
		tokenRow
		Token string `json:"token"`
	}{tokenRow{Name: name, Prefix: secret[:12], Project: in.Project, Environment: in.Environment}, secret}
	expiry := "never expires"
	if d := in.ExpiresInDays; d != nil {
		if *d < 1 || *d > 3650 {
			return fail(http.StatusBadRequest, "expiresInDays must be between 1 and 3650, or null")
		}
		t := time.Now().AddDate(0, 0, *d).UTC()
		out.ExpiresAt, expiry = &t, "expires "+t.Format(time.DateOnly)
	}
	ctx := r.Context()
	err = s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		err := tx.QueryRow(ctx, `INSERT INTO tokens (org_id, name, prefix, token_hash, project, environment, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, created_at`,
			c.org, name, out.Prefix, hash(secret), in.Project, in.Environment, out.ExpiresAt).Scan(&out.ID, &out.CreatedAt)
		if isForeignKeyViolation(err) {
			return errUnknownEnvironment
		} else if err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "token.create", name, out.Prefix+", "+describeScope(in.Project, in.Environment)+", "+expiry)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, out)
}

func (s *server) deleteToken(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	return noContent(w, s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		var name, prefix string
		err := tx.QueryRow(ctx, "DELETE FROM tokens WHERE id = $1 AND org_id = $2 RETURNING name, prefix", id, c.org).Scan(&name, &prefix)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		} else if err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "token.delete", name, prefix)
	}))
}

// queryUsers loads one user, or all if id is 0.
func queryUsers(ctx context.Context, q querier, org, id int64) ([]user, error) {
	rows, _ := q.Query(ctx, `SELECT u.id, u.email, u.role, o.name, u.password_hash IS NOT NULL, EXISTS (SELECT 1 FROM identities WHERE user_id = u.id)
		FROM users u JOIN orgs o ON o.id = u.org_id WHERE u.org_id = $1 AND ($2 = 0 OR u.id = $2) ORDER BY u.id`, org, id)
	return pgx.AppendRows([]user{}, rows, pgx.RowToStructByPos[user])
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request, c *caller) error {
	ctx := r.Context()
	var out []user
	err := s.db.conn(ctx, func(db *pgx.Conn) (err error) {
		out, err = queryUsers(ctx, db, c.org, 0)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *server) createUser(w http.ResponseWriter, r *http.Request, c *caller) error {
	var in struct{ Email, Password, Role string }
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := checkUser(&in.Email, in.Password, in.Role); err != nil {
		return err
	}
	ctx := r.Context()
	pw, err := s.hashPassword(ctx, in.Password)
	if err != nil {
		return err
	}
	u := user{Email: in.Email, Role: in.Role, Org: c.orgName, HasPassword: true}
	err = s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		if u.ID, err = insertUser(ctx, tx, c.org, in.Email, string(pw), in.Role); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "user.create", in.Email, in.Role)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, u)
}

// targetUser loads the user an admin wants to change. If the change takes away
// the last admin who can sign in without the identity provider, it is refused.
func targetUser(ctx context.Context, tx pgx.Tx, org, id int64, staysAdmin bool) (user, error) {
	if id == 0 {
		return user{}, errNotFound
	}
	us, err := queryUsers(ctx, tx, org, id)
	if err != nil {
		return user{}, err
	}
	if len(us) == 0 {
		return user{}, errNotFound
	}
	if u := us[0]; u.Role == "admin" && u.HasPassword && !staysAdmin {
		var others bool
		err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE org_id = $1 AND role = 'admin' AND password_hash IS NOT NULL AND id <> $2)", org, id).Scan(&others)
		if err != nil {
			return u, err
		}
		if !others {
			return u, fail(http.StatusConflict, "this is the last admin with a password; the organisation would be locked out")
		}
	}
	return us[0], nil
}

func (s *server) updateUser(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	var in struct{ Role string }
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if _, ok := parseRole(in.Role); !ok {
		return errBadRole
	}
	ctx := r.Context()
	var u user
	err = s.administer(ctx, c, func(tx pgx.Tx, c *caller) (err error) {
		if u, err = targetUser(ctx, tx, c.org, id, in.Role == "admin"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET role = $3 WHERE id = $1 AND org_id = $2", id, c.org, in.Role); err != nil {
			return err
		}
		old := u.Role
		u.Role = in.Role
		return audit(ctx, tx, c.org, c.name, "user.role", u.Email, old+" to "+in.Role)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, u)
}

func (s *server) deleteUser(w http.ResponseWriter, r *http.Request, c *caller) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if id == c.user {
		return fail(http.StatusConflict, "you cannot delete yourself")
	}
	ctx := r.Context()
	return noContent(w, s.administer(ctx, c, func(tx pgx.Tx, c *caller) error {
		u, err := targetUser(ctx, tx, c.org, id, false)
		if err != nil {
			return err
		}
		// Sessions, group memberships, grants and identities cascade.
		if _, err := tx.Exec(ctx, "DELETE FROM users WHERE id = $1 AND org_id = $2", id, c.org); err != nil {
			return err
		}
		return audit(ctx, tx, c.org, c.name, "user.delete", u.Email, u.Role)
	}))
}

type auditEntry struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Detail string    `json:"detail"`
}

func (s *server) listAudit(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		return q.err
	}
	ctx, out := r.Context(), page[auditEntry]{Items: []auditEntry{}}
	err := s.db.conn(ctx, func(db *pgx.Conn) error {
		if err := db.QueryRow(ctx, "SELECT count(*) FROM audit WHERE org_id = $1", c.org).Scan(&out.Total); err != nil {
			return err
		}
		rows, _ := db.Query(ctx, "SELECT at, actor, action, target, detail FROM audit WHERE org_id = $1 ORDER BY id DESC LIMIT $2 OFFSET $3", c.org, limit, offset)
		var err error
		out.Items, err = pgx.AppendRows(out.Items, rows, pgx.RowToStructByPos[auditEntry])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// normEmail returns "" for an address with characters outside ASCII. Lower-casing
// maps some of them to ASCII letters, which would make different addresses equal.
func normEmail(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s))
}

var errBadRole = fail(http.StatusBadRequest, "role must be none, viewer, developer, member or admin")

func validEmail(email string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && a.Address == email && len(email) <= 254 && !strings.ContainsFunc(email, unicode.IsControl)
}

func checkPasswordRules(password string) error {
	if utf8.RuneCountInString(password) < minPassword {
		return fail(http.StatusBadRequest, "password must have at least %d characters", minPassword)
	}
	if len(password) > maxPassword {
		return fail(http.StatusBadRequest, "password must not be longer than %d bytes", maxPassword)
	}
	return nil
}

// checkUser normalises the email and validates all fields.
func checkUser(email *string, password, role string) error {
	*email = normEmail(*email)
	if !validEmail(*email) {
		return fail(http.StatusBadRequest, "invalid email address")
	}
	if _, ok := parseRole(role); !ok {
		return errBadRole
	}
	return checkPasswordRules(password)
}

func (s *server) hashPassword(ctx context.Context, password string) ([]byte, error) {
	select {
	case s.bcryptSem <- struct{}{}:
		defer func() { <-s.bcryptSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
}

// insertUser adds a user; pw is nil for one who only signs in through SSO.
func insertUser(ctx context.Context, tx pgx.Tx, org int64, email string, pw any, role string) (id int64, err error) {
	err = tx.QueryRow(ctx, "INSERT INTO users (org_id, email, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING id", org, email, pw, role).Scan(&id)
	if isUniqueViolation(err) {
		return 0, fail(http.StatusConflict, "a user with this email already exists")
	}
	return id, err
}

// CreateUser adds a user directly to the database, creating the organisation if it does not exist.
func CreateUser(ctx context.Context, databaseURL, org, email, password, role string) error {
	org, err := cleanName("organisation", org)
	if err != nil {
		return err
	}
	if err := checkUser(&email, password, role); err != nil {
		return err
	}
	pw, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return err
	}
	db, err := newPool(ctx, databaseURL, 1)
	if err != nil {
		return err
	}
	defer db.close()
	if err := migrate(ctx, db); err != nil {
		return err
	}
	return db.tx(ctx, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, "INSERT INTO orgs (name) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id", org).Scan(&id)
		if err == nil {
			err = seedEnvironments(ctx, tx, id)
		} else if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, "SELECT id FROM orgs WHERE name = $1", org).Scan(&id)
		}
		if err != nil {
			return err
		}
		if _, err := insertUser(ctx, tx, id, email, string(pw), role); err != nil {
			return fmt.Errorf("create user: %w", err)
		}
		return audit(ctx, tx, id, "command line", "user.create", email, role)
	})
}

// cleanName validates a short single-line label.
func cleanName(field, s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > 200 || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return "", fail(http.StatusBadRequest, "%s must be 1 to 200 printable characters", field)
	}
	return s, nil
}
