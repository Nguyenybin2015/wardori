package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/engine"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/server"
)

func databaseURL() (string, error) {
	if v := os.Getenv("WARDORI_DATABASE_URL"); v != "" {
		return v, nil
	}
	return "", errors.New("WARDORI_DATABASE_URL is not set")
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

func isHTTPSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != ""
}

func serveConfig(getenv func(string) string) (server.Config, error) {
	db := getenv("WARDORI_DATABASE_URL")
	if db == "" {
		return server.Config{}, errors.New("WARDORI_DATABASE_URL is not set")
	}
	getOr := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	public := strings.TrimSpace(getOr("WARDORI_PUBLIC_URL", "http://localhost:8686"))
	return server.Config{
		DatabaseURL:         db,
		Addr:                getOr("WARDORI_ADDR", "127.0.0.1:8686"),
		PublicURL:           strings.TrimRight(public, "/"),
		GitToken:            getenv("WARDORI_GIT_TOKEN"),
		GitTokenHost:        getOr("WARDORI_GIT_TOKEN_HOST", "github.com"),
		GitTokenOrg:         getOr("WARDORI_GIT_TOKEN_ORG", "default"),
		GitHubWebhookSecret: getenv("WARDORI_GITHUB_WEBHOOK_SECRET"),
		SecretKey:           getenv("WARDORI_SECRET_KEY"),
		TrustedProxies:      splitList(getenv("WARDORI_TRUSTED_PROXIES")),
		SlackWebhook:        getenv("WARDORI_SLACK_WEBHOOK"),
		SecureCookies:       isHTTPSURL(public),
		Scan:                serverScan,
		Logger:              slog.New(slog.NewJSONHandler(os.Stderr, nil)),
	}, nil
}

func serveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the dashboard, API and background scanner",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := serveConfig(os.Getenv)
			if err != nil {
				return err
			}
			return server.Run(c.Context(), cfg)
		},
	}
}

func serverScanConfig(dir string, p server.ScanRequest) (engine.Config, error) {
	cfg, err := scanConfig(dir, "directory", dir)
	if err != nil {
		return engine.Config{}, err
	}
	// Untrusted repositories must not exclude paths or enable opt-in scanners on the server.
	cfg.Exclude = nil
	cfg.Policy.Exclude = nil
	cfg.Extra = map[string]bool{}
	cfg.Policy.Scanners = nil
	cfg.Untrusted = true
	cfg.Project, cfg.Branch, cfg.Commit, cfg.SourceRepo = p.Project, p.Branch, p.Commit, p.SourceRepo
	return cfg, nil
}

func serverScan(ctx context.Context, dir string, p server.ScanRequest) (*model.Report, error) {
	cfg, err := serverScanConfig(dir, p)
	if err != nil {
		return nil, err
	}
	return engine.Scan(ctx, cfg)
}

func userCmd() *cobra.Command {
	c := &cobra.Command{Use: "user", Short: "Manage dashboard users"}
	var org, role string
	create := &cobra.Command{
		Use:   "create <email>",
		Short: "Create a user; the password is read from standard input",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			db, err := databaseURL()
			if err != nil {
				return err
			}
			fmt.Fprint(c.ErrOrStderr(), "Password (12 characters or more): ")
			password, err := bufio.NewReader(c.InOrStdin()).ReadString('\n')
			if err != nil && password == "" {
				return errors.New("no password on standard input")
			}
			if err := server.CreateUser(c.Context(), db, org, args[0], strings.TrimRight(password, "\r\n"), role); err != nil {
				return err
			}
			fmt.Fprintln(c.ErrOrStderr(), "\ncreated", args[0])
			return nil
		},
	}
	create.Flags().StringVar(&org, "org", "default", "organisation, created when missing")
	create.Flags().StringVar(&role, "role", "admin", "admin, member, developer, viewer or none")
	c.AddCommand(create)
	return c
}
