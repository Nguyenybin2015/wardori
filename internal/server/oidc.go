package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func allowPrivateSSO() bool { return os.Getenv("WARDORI_ALLOW_PRIVATE_SSO") == "1" }

// ---- secrets ----

func newAEAD(key string) (cipher.AEAD, error) {
	if key == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid secret key: it must be 32 random bytes in base64")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// secretContext binds a client secret to its owner, so that a value copied to
// another row, or combined with another issuer, does not decrypt.
func secretContext(org int64, issuer string) []byte {
	return fmt.Appendf(nil, "sso client secret %d %s", org, issuer)
}

// ---- talking to identity providers ----

const (
	maxProviderBody = 1 << 20
	discoveryTTL    = time.Hour
)

// oidcClient fetches from hosts that an organisation's admin, or the document
// at the issuer the admin entered, has named. None of them is trusted.
type oidcClient struct {
	http *http.Client
	mu   sync.Mutex
	m    map[string]cachedProvider
}

type cachedProvider struct {
	*oidc.Provider
	auth     oauth2.AuthStyle
	sendsIss bool // the authorization response names the issuer (RFC 9207)
	expires  time.Time
}

// newOIDCClient trusts the system's certificate authorities if roots is nil.
func newOIDCClient(roots *x509.CertPool) *oidcClient {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		// Runs on the address actually dialled, after DNS, for every endpoint.
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !allowPrivateSSO() && !publicAddr(ap.Addr()) {
				return errors.New("the identity provider is not on the public internet")
			}
			return nil
		},
	}
	return &oidcClient{
		m: map[string]cachedProvider{},
		http: &http.Client{
			Timeout: 15 * time.Second,
			// No endpoint used here has a reason to redirect.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: guardedTransport{&http.Transport{ // no Proxy: it would dial on our behalf, past the check
				DialContext:            dialer.DialContext,
				TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
				TLSHandshakeTimeout:    5 * time.Second,
				ResponseHeaderTimeout:  10 * time.Second,
				MaxResponseHeaderBytes: 64 << 10,
				MaxIdleConnsPerHost:    2,
				IdleConnTimeout:        time.Minute,
				ForceAttemptHTTP2:      true,
			}},
		},
	}
}

type guardedTransport struct{ next http.RoundTripper }

func (t guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, errors.New("the identity provider uses an address without https")
	}
	resp, err := t.next.RoundTrip(r)
	if err == nil {
		resp.Body = &limitedBody{resp.Body, maxProviderBody}
	}
	return resp, err
}

type limitedBody struct {
	io.ReadCloser
	left int
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.left -= n; b.left < 0 {
		return 0, errors.New("the response of the identity provider is too large")
	}
	return n, err
}

// provider returns the discovered provider; fresh skips the cache.
func (o *oidcClient) provider(ctx context.Context, issuer string, fresh bool) (cachedProvider, error) {
	o.mu.Lock()
	p, ok := o.m[issuer]
	o.mu.Unlock()
	if ok && !fresh && time.Now().Before(p.expires) {
		return p, nil
	}
	found, err := oidc.NewProvider(oidc.ClientContext(ctx, o.http), issuer)
	if err != nil {
		return p, err
	}
	var doc struct {
		JWKS        string   `json:"jwks_uri"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
		SendsIss    bool     `json:"authorization_response_iss_parameter_supported"`
	}
	if err := found.Claims(&doc); err != nil {
		return p, err
	}
	for _, raw := range []string{found.Endpoint().AuthURL, found.Endpoint().TokenURL, doc.JWKS} {
		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return p, errors.New("the discovery document lacks a valid https endpoint")
		}
	}
	p = cachedProvider{found, oauth2.AuthStyleInHeader, doc.SendsIss, time.Now().Add(discoveryTTL)}
	if len(doc.AuthMethods) > 0 && !slices.Contains(doc.AuthMethods, "client_secret_basic") {
		p.auth = oauth2.AuthStyleInParams
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, v := range o.m {
		if time.Now().After(v.expires) {
			delete(o.m, k)
		}
	}
	o.m[issuer] = p
	return p, nil
}

func (p cachedProvider) oauth(cfg *ssoConfig, secret, redirect string) *oauth2.Config {
	ep := p.Endpoint()
	ep.AuthStyle = p.auth
	return &oauth2.Config{ClientID: cfg.ClientID, ClientSecret: secret, Endpoint: ep, RedirectURL: redirect,
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
}

// parseIssuer validates an issuer without contacting it. It is kept as entered,
// since it must equal the iss claim exactly.
func parseIssuer(raw string) (string, error) {
	bad := func(why string) (string, error) { return "", fail(http.StatusBadRequest, "invalid issuer: %s", why) }
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	switch {
	case err != nil || len(raw) > 500 || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == '\\' || r > '~' }):
		return bad("it cannot be parsed")
	case u.Scheme != "https":
		return bad("only https:// is supported")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return bad("it must not contain credentials, a query or a fragment")
	}
	host := strings.ToLower(u.Hostname())
	ip, err := netip.ParseAddr(host)
	if err != nil && !hostPattern.MatchString(host) {
		return bad("invalid host")
	}
	if !allowPrivateSSO() && (host == "localhost" || err == nil && !publicAddr(ip)) {
		return bad("the host is not on the public internet")
	}
	if strings.Contains(host, "microsoftonline") || strings.HasSuffix(host, "windows.net") {
		for _, tenant := range strings.Split(strings.ToLower(u.Path), "/") {
			// The last one is the id behind "consumers": all personal Microsoft accounts.
			if slices.Contains([]string{"common", "organizations", "consumers", "9188040d-6c67-4c5b-b112-36a304b66dad"}, tenant) {
				return bad("this Microsoft address accepts accounts of any company; use the one with your tenant id")
			}
		}
	}
	return raw, nil
}
