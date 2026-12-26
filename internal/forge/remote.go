// Package forge talks to GitHub and GitLab, hosted or self-managed.
package forge

import (
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const (
	GitHub = "github"
	GitLab = "gitlab"
)

// Repo identifies a repository. Provider is empty when the host does not tell
// which software it runs; Host includes a non-default https port. Owner is a
// path such as "group/subgroup" for nested GitLab groups.
type Repo struct{ Provider, Host, Owner, Name string }

var (
	scpRE     = regexp.MustCompile(`^(?:[^@/:\s]+@)?([^@/:\s]+):([^\s]+)$`)
	hostRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
	segmentRE = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.-]*$`)
)

// errRemote never quotes the remote, which may hold credentials.
var errRemote = errors.New("unsupported git remote: want an https or ssh URL of a GitHub or GitLab repository")

// ParseRemote understands https, ssh and scp-like git remotes. Credentials are
// dropped. Self-managed hosts are recognised only from the CI environment
// (GITHUB_SERVER_URL, CI_SERVER_URL) or from WARDORI_FORGE=github|gitlab.
func ParseRemote(remote string) (Repo, error) {
	remote = strings.TrimSpace(remote)
	var host, path string
	isHTTP := false
	if strings.Contains(remote, "://") {
		u, err := url.Parse(remote)
		if err != nil {
			return Repo{}, errRemote
		}
		path = u.Path
		switch u.Scheme {
		case "https", "http":
			isHTTP = true
			host = u.Host
			if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
				host = u.Hostname()
			}
		case "ssh", "git+ssh":
			host = u.Hostname() // the ssh port says nothing about the API
		default:
			return Repo{}, errRemote
		}
	} else if m := scpRE.FindStringSubmatch(remote); m != nil {
		host, path = m[1], m[2]
	}
	host = strings.ToLower(host)
	switch host {
	case "www.github.com", "ssh.github.com":
		host = "github.com"
	case "altssh.gitlab.com":
		host = "gitlab.com"
	}
	parts := strings.Split(strings.TrimSuffix(strings.Trim(path, "/"), ".git"), "/")
	if !hostRE.MatchString(host) || strings.Contains(host, "..") || len(parts) < 2 {
		return Repo{}, errRemote
	}
	for _, p := range parts {
		if !segmentRE.MatchString(p) || p == "." || p == ".." {
			return Repo{}, errRemote
		}
	}
	n := len(parts) - 1
	r := Repo{Provider: provider(host, isHTTP), Host: host, Owner: strings.Join(parts[:n], "/"), Name: parts[n]}
	if r.Provider == GitHub && n != 1 {
		return Repo{}, errRemote
	}
	return r, nil
}

func provider(host string, isHTTP bool) string {
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	}
	serves := func(env string) bool {
		u, err := url.Parse(os.Getenv(env))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || !strings.EqualFold(u.Hostname(), name) {
			return false
		}
		if isHTTP {
			envPort := u.Port()
			if (u.Scheme == "https" && envPort == "443") || (u.Scheme == "http" && envPort == "80") {
				envPort = ""
			}
			return envPort == port
		}
		return true
	}
	forced := os.Getenv("WARDORI_FORGE")
	switch {
	case port == "" && (name == "github.com" || (strings.HasSuffix(name, ".ghe.com") && len(name) > len(".ghe.com"))):
		return GitHub
	case port == "" && name == "gitlab.com":
		return GitLab
	case serves("GITHUB_SERVER_URL"):
		return GitHub
	case serves("CI_SERVER_URL"):
		return GitLab
	case forced == GitHub || forced == GitLab:
		return forced
	}
	return ""
}

func (r Repo) apiBase() string {
	switch {
	case r.Provider == GitLab:
		return "https://" + r.Host + "/api/v4"
	case r.Host == "github.com":
		return "https://api.github.com"
	case strings.HasSuffix(r.Host, ".ghe.com"):
		return "https://api." + r.Host
	}
	return "https://" + r.Host + "/api/v3"
}
