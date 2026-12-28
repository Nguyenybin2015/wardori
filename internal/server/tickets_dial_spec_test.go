package server

// Tests of docs/specs/tickets.md with the real client of the server, which
// talks to a server on this machine. These tests change variables and the
// resolver of the process, so they do not run in parallel.

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The certificate of httptest must be trusted before anything reads the
// certificates of the system, which happens once.
func init() {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	dir, err := os.MkdirTemp("", "wardori-test-ca")
	if err != nil {
		panic(err)
	}
	file := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		panic(err)
	}
	os.Setenv("SSL_CERT_FILE", file)
	if _, err := x509.SystemCertPool(); err != nil { // reads the file, once and for all
		panic(err)
	}
	os.RemoveAll(dir)
}

// localTracker is Jira and GitHub on this machine.
type localTracker struct {
	*httptest.Server
	conns, requests atomic.Int32
	handle          func(http.ResponseWriter, *http.Request) // nil for the usual answer
}

func newLocalTracker(t *testing.T) *localTracker {
	l := &localTracker{}
	l.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		l.requests.Add(1)
		switch {
		case l.handle != nil:
			l.handle(w, r)
		case r.Method == "GET":
			io.WriteString(w, `{"private":true}`)
		default:
			w.WriteHeader(201)
			io.WriteString(w, `{"key":"ABC-1"}`)
		}
	}))
	l.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			l.conns.Add(1)
		}
	}
	l.StartTLS()
	t.Cleanup(l.Close)
	return l
}

// dialTickets is newTickets with the real client and Jira at another address.
func dialTickets(t *testing.T, site string, change func(*Config)) *ticketTest {
	t.Helper()
	x := bareTickets(t, change, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.admin.ask("PUT", "/api/jira", specJira("site", site)).want(t, "PUT /api/jira with "+site, 200)
	return x.dial()
}

// dial starts the server again, without the fake.
func (x *ticketTest) dial() *ticketTest {
	x.Helper()
	e := startEnv(x.T, x.db, func(c *Config) { *c = x.s.cfg })
	if e.s.trackers.Transport == nil {
		x.Error("the client has no transport of its own, so nothing checks the addresses")
		e.s.trackers.Transport = &fakeTracker{t: x.T} // do not go to the internet
	}
	if tr, ok := e.s.trackers.Transport.(*http.Transport); ok && tr.Proxy != nil {
		x.Error("the client uses a proxy, which would dial past the check of the address")
	}
	return &ticketTest{env: e, tr: x.tr, project: x.project,
		admin: &client{env: e, cookie: x.admin.cookie}, m: &client{env: e, cookie: x.m.cookie}, tok: &client{env: e, bearer: x.tok.bearer}}
}

// resolveWith makes all lookups of names in this process go to dial.
func resolveWith(t *testing.T, dial func(context.Context, string, string) (net.Conn, error)) {
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: dial}
	t.Cleanup(func() { net.DefaultResolver = old })
}

// loopbackDNS says that every name is 127.0.0.1.
func loopbackDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5 // the zero, type and class
			if end > n {
				continue
			}
			isA := buf[end-3] == 1
			out := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:end]...)
			if isA {
				out[7] = 1
				out = append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1)
			}
			pc.WriteTo(out, from)
		}
	}()
	resolveWith(t, func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	})
}

func port(l *localTracker) string {
	_, p, _ := net.SplitHostPort(l.Listener.Addr().String())
	return p
}

func TestD8AddressIsCheckedWhenDialling(t *testing.T) {
	l := newLocalTracker(t)
	loopbackDNS(t)
	site := "https://jira.example.com:" + port(l) // looks public

	x := dialTickets(t, site, nil)
	x.m.postTicket("1", askJira).want(t, "a name that leads to this machine", 502)
	x.m.wantTicket("a name that leads to this machine", "1", "null")
	if n := l.conns.Load(); n != 0 {
		t.Errorf("%d connections to a private address", n)
	}

	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	x = x.dial()
	x.m.postTicket("1", askJira).want(t, "with WARDORI_ALLOW_PRIVATE_TICKETS", 200)
	x.m.wantTicket("with WARDORI_ALLOW_PRIVATE_TICKETS", "1", "jira done "+site+"/browse/ABC-1 by m@example.com")
}

func TestD8PrivateAddresses(t *testing.T) {
	l := newLocalTracker(t)
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	x := dialTickets(t, l.URL, nil)
	x.admin.ask("PUT", "/api/jira", specJira("site", "http://127.0.0.1:"+port(l))).want(t, "the variable does not allow http", 400)

	// Stored while it was allowed.
	os.Unsetenv("WARDORI_ALLOW_PRIVATE_TICKETS")
	x = x.dial()
	x.admin.ask("PUT", "/api/jira", specJira("site", l.URL)).want(t, "saving a private address", 400)
	x.m.postTicket("1", askJira).want(t, "a private address", 502)
	x.m.wantTicket("a private address", "1", "null")
	if n := l.conns.Load(); n != 0 {
		t.Errorf("%d connections to a private address", n)
	}
}

func TestT13NoConnection(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	t.Run("refused", func(t *testing.T) {
		l := newLocalTracker(t)
		l.Close()
		x := dialTickets(t, l.URL, nil)
		x.m.postTicket("1", askJira).want(t, "nobody listens", 502)
		x.m.wantTicket("nobody listens", "1", "null")
		x.m.wantTargets("nobody listens", "1", "jira")
	})
	t.Run("no such name", func(t *testing.T) {
		resolveWith(t, func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no name server in this test")
		})
		x := dialTickets(t, "https://jira.example.com", nil)
		x.m.postTicket("1", askJira).want(t, "a name that does not exist", 502)
		x.m.wantTicket("a name that does not exist", "1", "null")
	})
	t.Run("GitHub goes away after the repository was read", func(t *testing.T) {
		t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "1")
		l := newLocalTracker(t)
		l.handle = func(w http.ResponseWriter, r *http.Request) {
			l.Listener.Close()
			w.Header().Set("Connection", "close")
			io.WriteString(w, `{"private":true}`)
		}
		x := localGitHub(t, l)
		x.m.postTicket("1", askGitHub).want(t, "no connection for creating the issue", 502)
		x.m.wantTicket("no connection for creating the issue", "1", "null")
		if n := l.requests.Load(); n != 1 {
			t.Errorf("%d requests, want only the one that reads the repository", n)
		}
	})
}

// localGitHub makes the tracker the GitHub Enterprise of the project.
func localGitHub(t *testing.T, l *localTracker) *ticketTest {
	t.Helper()
	host := strings.TrimPrefix(l.URL, "https://")
	x := bareTickets(t, func(c *Config) { c.GitTokenHost = host }, "1")
	x.admin.prepare("PATCH", "/api/features", `{"tickets":true}`)
	x.sql("UPDATE projects SET repo_url = $1, repo_key = $2", l.URL+"/acme/app", host+"/acme/app")
	x.confirm(true)
	return x.dial()
}

func TestT12RealConnection(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	t.Setenv("WARDORI_ALLOW_PRIVATE_GIT", "1")
	hangUp := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			io.WriteString(w, `{"private":true}`)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}
	t.Run("Jira hangs up", func(t *testing.T) {
		l := newLocalTracker(t)
		l.handle = hangUp
		x := dialTickets(t, l.URL, nil)
		x.m.postTicket("1", askJira).want(t, "Jira hangs up", 502)
		x.m.wantTicket("Jira hangs up", "1", "jira unknown - by m@example.com")
		if n := l.requests.Load(); n != 1 {
			t.Errorf("%d requests, want 1: creating a ticket must not be repeated", n)
		}
		x.m.putTicket("1", l.URL+"/browse/ABC-3").want(t, "pasting the link", 200)
	})
	t.Run("GitHub hangs up", func(t *testing.T) {
		l := newLocalTracker(t)
		l.handle = hangUp
		x := localGitHub(t, l)
		x.m.postTicket("1", askGitHub).want(t, "GitHub hangs up", 502)
		x.m.wantTicket("GitHub hangs up", "1", "github unknown - by m@example.com")
	})
}

func TestT14RealRedirect(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_TICKETS", "1")
	l := newLocalTracker(t)
	l.handle = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}
	x := dialTickets(t, l.URL, nil)
	x.m.postTicket("1", askJira).want(t, "a redirect", 502)
	x.m.wantTicket("a redirect", "1", "null")
	if n := l.requests.Load(); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}
