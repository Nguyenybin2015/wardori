package forge

import "testing"

func TestV1_ParseRemoteExplicitPortAndCanonicalPort(t *testing.T) {
	t.Run("GITHUB_SERVER_URL with explicit port", func(t *testing.T) {
		clearForgeEnv(t)
		t.Setenv("GITHUB_SERVER_URL", "https://ghe.internal:8443")
		for _, tc := range []struct {
			remote   string
			wantProv string
		}{
			{"https://ghe.internal/o/r", ""},
			{"https://ghe.internal:443/o/r", ""},
			{"https://ghe.internal:8443/o/r", GitHub},
			{"git@ghe.internal:o/r", GitHub},
		} {
			repo, err := ParseRemote(tc.remote)
			if err != nil {
				t.Errorf("%s: ParseRemote err = %v", tc.remote, err)
				continue
			}
			if repo.Provider != tc.wantProv {
				t.Errorf("%s: Provider = %q, want %q", tc.remote, repo.Provider, tc.wantProv)
			}
			if tc.wantProv == "" {
				if _, err := New(repo, token); err == nil {
					t.Errorf("%s: New(%+v) succeeded, want error", tc.remote, repo)
				}
			}
		}
	})

	t.Run("CI_SERVER_URL with explicit port", func(t *testing.T) {
		clearForgeEnv(t)
		t.Setenv("CI_SERVER_URL", "https://gitlab.example.com:8443")
		for _, tc := range []struct {
			remote   string
			wantProv string
		}{
			{"https://gitlab.example.com/g/r", ""},
			{"https://gitlab.example.com:443/g/r", ""},
			{"https://gitlab.example.com:8443/g/r", GitLab},
		} {
			repo, err := ParseRemote(tc.remote)
			if err != nil {
				t.Errorf("%s: ParseRemote err = %v", tc.remote, err)
				continue
			}
			if repo.Provider != tc.wantProv {
				t.Errorf("%s: Provider = %q, want %q", tc.remote, repo.Provider, tc.wantProv)
			}
			if tc.wantProv == "" {
				if _, err := New(repo, token); err == nil {
					t.Errorf("%s: New(%+v) succeeded, want error", tc.remote, repo)
				}
			}
		}
	})

	t.Run("canonical hosts reject non-default port", func(t *testing.T) {
		clearForgeEnv(t)
		for _, remote := range []string{
			"https://github.com:8443/o/r",
			"https://gitlab.com:8443/g/r",
			"https://acme.ghe.com:8443/o/r",
		} {
			repo, err := ParseRemote(remote)
			if err != nil {
				t.Errorf("%s: ParseRemote err = %v", remote, err)
				continue
			}
			if repo.Provider != "" {
				t.Errorf("%s: Provider = %q, want empty", remote, repo.Provider)
			}
			if _, err := New(repo, token); err == nil {
				t.Errorf("%s: New(%+v) succeeded, want error", remote, repo)
			}
		}
	})
}
