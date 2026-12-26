package main

import (
	"testing"
)

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestV12ServeConfigCaseInsensitiveHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		publicURL string
		want      bool
	}{
		{"uppercase HTTPS with trailing slash", "HTTPS://w.example/", true},
		{"mixed case HtTpS", "HtTpS://w.example", true},
		{"lowercase http control", "http://w.example", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := serveConfig(mapGetenv(map[string]string{
				"WARDORI_DATABASE_URL": "postgres://x",
				"WARDORI_PUBLIC_URL":   tc.publicURL,
			}))
			if err != nil {
				t.Fatalf("serveConfig(%q) unexpected error: %v", tc.publicURL, err)
			}
			if cfg.SecureCookies != tc.want {
				t.Fatalf("serveConfig(%q).SecureCookies = %v, want %v", tc.publicURL, cfg.SecureCookies, tc.want)
			}
		})
	}
}
