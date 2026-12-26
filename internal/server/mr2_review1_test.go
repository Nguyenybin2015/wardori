package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestV12Review1WebhookValidNotBlockedByBadSigLimiter(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.GitHubWebhookSecret = "s3"
		c.Scan = noScan
		c.TrustedProxies = []string{"127.0.0.1"}
	})

	const validBody = `{"ref":"refs/heads/main","repository":{"clone_url":"https://github.com/Acme/App.git","default_branch":"main"}}`

	send := func(secret, delivery, xff, body string) (int, string, error) {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(body))
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.ts.URL+"/api/webhooks/github", strings.NewReader(body))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-GitHub-Delivery", delivery)
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Retry-After"), nil
	}

	t.Run("valid_after_bad_sig_limit", func(t *testing.T) {
		const ip = "203.0.113.20"
		for i := range 10 {
			code, _, err := send("wrong", fmt.Sprintf("r1-bad-%d", i), ip, validBody)
			if err != nil {
				t.Fatalf("bad sig #%d: %v", i+1, err)
			}
			if code != http.StatusUnauthorized {
				t.Errorf("bad sig #%d: status %d, want 401", i+1, code)
			}
		}
		code, retryAfter, err := send("wrong", "r1-bad-10", ip, validBody)
		if err != nil {
			t.Fatalf("bad sig #11: %v", err)
		}
		if code != http.StatusTooManyRequests || retryAfter == "" {
			t.Errorf("bad sig #11: status %d Retry-After=%q, want 429 with Retry-After", code, retryAfter)
		}

		code, retryAfter, err = send("s3", "r1-valid-after-limit", ip, validBody)
		if err != nil {
			t.Fatalf("valid after bad sig limit: %v", err)
		}
		if code != http.StatusAccepted {
			t.Errorf("valid after bad sig limit: status %d Retry-After=%q, want 202", code, retryAfter)
		}
	})

	t.Run("concurrent_valid_webhooks", func(t *testing.T) {
		const (
			ip = "203.0.113.21"
			n  = 16
		)
		type result struct {
			code       int
			retryAfter string
			err        error
		}
		results := make([]result, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(n)
		for i := range n {
			go func(idx int) {
				defer wg.Done()
				<-start
				code, retryAfter, err := send("s3", fmt.Sprintf("r1-conc-%d", idx), ip, validBody)
				results[idx] = result{code: code, retryAfter: retryAfter, err: err}
			}(i)
		}
		close(start)
		wg.Wait()

		for i, res := range results {
			if res.err != nil {
				t.Errorf("concurrent valid #%d: %v", i+1, res.err)
				continue
			}
			if res.code != http.StatusAccepted {
				t.Errorf("concurrent valid #%d: status %d Retry-After=%q, want 202", i+1, res.code, res.retryAfter)
			}
		}
	})

	t.Run("oversized_body_not_counted_as_bad_sig", func(t *testing.T) {
		const ip = "203.0.113.22"
		oversized := strings.Repeat("x", maxBody+1)
		for i := range 11 {
			code, retryAfter, err := send("wrong", fmt.Sprintf("r1-big-%d", i), ip, oversized)
			if err != nil {
				t.Fatalf("oversized #%d: %v", i+1, err)
			}
			if code != http.StatusRequestEntityTooLarge {
				t.Errorf("oversized #%d: status %d Retry-After=%q, want 413", i+1, code, retryAfter)
			}
		}
		code, retryAfter, err := send("wrong", "r1-bad-after-big", ip, validBody)
		if err != nil {
			t.Fatalf("bad sig after oversized: %v", err)
		}
		if code != http.StatusUnauthorized {
			t.Errorf("bad sig after oversized: status %d Retry-After=%q, want 401", code, retryAfter)
		}
	})
}

func TestV13Review1GitStderrBase64WithoutAuthHeader(t *testing.T) {
	b64UserToken := base64.StdEncoding.EncodeToString([]byte("x-access-token:sekrit"))
	b64ColonToken := base64.StdEncoding.EncodeToString([]byte(":sekrit"))
	b64Token := base64.StdEncoding.EncodeToString([]byte("sekrit"))

	bin := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\necho 'failed sending token %s and %s and %s and sekrit' >&2\nexit 1\n",
		b64UserToken, b64ColonToken, b64Token)
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	s := &server{cfg: Config{GitToken: "sekrit"}}
	_, err := s.git(t.Context(), os.Environ(), t.TempDir(), "status")
	if err == nil {
		t.Fatal("expected git error, got nil")
	}
	msg := err.Error()
	for name, secret := range map[string]string{
		"raw":            "sekrit",
		"x-access-token": b64UserToken,
		"colon-token":    b64ColonToken,
		"token-only":     b64Token,
	} {
		if strings.Contains(msg, secret) {
			t.Errorf("git error leaked %s secret (%q): %s", name, secret, msg)
		}
	}
}

func TestV13Review1SlackDialerBlocksPrivateIPs(t *testing.T) {
	t.Setenv("WARDORI_ALLOW_PRIVATE_SLACK", "0")

	var tlsHits, httpHits atomic.Int64
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tlsSrv.Close)

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(httpSrv.Close)

	tlsURL, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		target string
		hits   *atomic.Int64
	}{
		{name: "https_localhost", target: fmt.Sprintf("https://localhost:%s/hook", tlsURL.Port()), hits: &tlsHits},
		{name: "http_loopback", target: httpSrv.URL, hits: &httpHits},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, tc.target, strings.NewReader(`{"text":"hi"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := slackClient.Do(req)
			if resp != nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			if err == nil {
				t.Fatalf("slackClient.Do(%s) succeeded, want error containing %q", tc.target, "public internet")
			}
			if !strings.Contains(err.Error(), "public internet") {
				t.Errorf("slackClient.Do(%s) error = %q, want substring %q", tc.target, err.Error(), "public internet")
			}
			if got := tc.hits.Load(); got != 0 {
				t.Errorf("server for %s received %d hits, want 0", tc.target, got)
			}
		})
	}
}
