package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// LocalConfig configures the zero-database, read-only local dashboard.
type LocalConfig struct {
	Addr     string
	Report   *model.Report
	Logger   *slog.Logger
	OnListen func(addr string)
}

// RunLocal serves the embedded Wardori dashboard directly from an in-memory
// scan report, with no PostgreSQL database or login required.
func RunLocal(ctx context.Context, cfg LocalConfig) error {
	if cfg.Report == nil {
		return errors.New("local dashboard requires a scan report")
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8686"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           newLocalHandler(cfg.Report, cfg.Logger),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
	}

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	cfg.Logger.Info("local dashboard listening", "addr", ln.Addr().String(), "project", cfg.Report.Project)
	if cfg.OnListen != nil {
		cfg.OnListen(ln.Addr().String())
	}

	select {
	case err = <-served:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		stop, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		err = srv.Shutdown(stop)
		<-served
		return err
	}
}

type localState struct {
	report   *model.Report
	proj     project
	scanRow  scan
	issues   []issue
	packages []json.RawMessage
	pkgNames []string
	log      *slog.Logger
}

func newLocalState(r *model.Report, log *slog.Logger) *localState {
	if log == nil {
		log = slog.Default()
	}
	now := r.FinishedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	started := r.StartedAt
	if started.IsZero() {
		started = now
	}

	notes := slices.Clone(r.Notes)
	if notes == nil {
		notes = []string{}
	}
	partial := len(notes) > 0
	hasOK := false
	for _, sc := range r.Scanners {
		switch sc.Status {
		case "ok":
			if len(sc.Kinds) > 0 {
				hasOK = true
			}
			if sc.Error != "" {
				partial = true
			}
		case "error":
			partial = true
		case "skipped":
			if len(sc.Kinds) > 0 {
				partial = true
			}
		}
	}
	if !hasOK && len(r.Scanners) > 0 {
		partial = true
	}

	var open counts
	topScore := 0
	issues := make([]issue, 0, len(r.Findings))
	for idx, f := range r.Findings {
		st, ignoredBy := statusOpen, ""
		if f.Ignored {
			st, ignoredBy = statusIgnored, "policy"
		} else {
			open.add(f.Severity)
			if f.Score > topScore {
				topScore = f.Score
			}
		}
		issues = append(issues, issue{
			Finding:     f,
			ID:          int64(idx + 1),
			ProjectID:   1,
			ProjectName: r.Project,
			Status:      st,
			FirstSeen:   started,
			LastSeen:    now,
			IgnoreUntil: f.IgnoreUntil,
			IgnoredBy:   ignoredBy,
			Environment: r.Environment,
			CanTriage:   false,
		})
	}

	fin := now
	proj := project{
		ID:              1,
		Name:            r.Project,
		TargetType:      r.TargetType,
		RepoURL:         r.SourceRepo,
		Branch:          r.Branch,
		Environment:     r.Environment,
		Role:            "viewer",
		LastScanAt:      &fin,
		LastScanStatus:  "done",
		LastScanPartial: partial,
		LastScanNotes:   notes,
		Open:            open,
		Score:           topScore,
	}

	scRaw, _ := json.Marshal(r.Scanners)
	if len(scRaw) == 0 || string(scRaw) == "null" {
		scRaw = json.RawMessage("[]")
	}
	scanRow := scan{
		ID:         1,
		Status:     "done",
		Trigger:    "local",
		Branch:     r.Branch,
		Commit:     r.Commit,
		CreatedAt:  started,
		FinishedAt: &fin,
		Counts:     open,
		Scanners:   scRaw,
		Notes:      notes,
	}

	pkgs := make([]model.Package, len(r.Packages))
	copy(pkgs, r.Packages)
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		return pkgs[i].Version < pkgs[j].Version
	})
	pkgJSON := make([]json.RawMessage, 0, len(pkgs))
	pkgNames := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		b, err := json.Marshal(p)
		if err != nil {
			continue
		}
		pkgJSON = append(pkgJSON, b)
		pkgNames = append(pkgNames, strings.ToLower(p.Name))
	}

	return &localState{
		report:   r,
		proj:     proj,
		scanRow:  scanRow,
		issues:   issues,
		packages: pkgJSON,
		pkgNames: pkgNames,
		log:      log,
	}
}

func newLocalHandler(r *model.Report, log *slog.Logger) http.Handler {
	ls := newLocalState(r, log)
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_ = writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "mode": "local"})
	})
	mux.HandleFunc("GET /api/auth-config", func(w http.ResponseWriter, _ *http.Request) {
		_ = writeJSON(w, http.StatusOK, map[string]any{"sso": []any{}})
	})
	flags := features{}
	for f := range flagDefaults {
		flags[f] = f == flagAIExport || f == flagPackages || f == flagTrends // the rest needs PostgreSQL
	}
	flags[flagCheckKeys] = slices.ContainsFunc(ls.issues, func(i issue) bool { return i.KeyCheck != nil })
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, _ *http.Request) {
		_ = writeJSON(w, http.StatusOK, profile{
			user:     user{ID: 1, Email: "local@wardori", Role: "viewer", Org: "local"},
			Features: flags,
		})
	})
	mux.HandleFunc("GET /api/environments", func(w http.ResponseWriter, _ *http.Request) {
		if ls.proj.Environment != "" {
			_ = writeJSON(w, http.StatusOK, []string{ls.proj.Environment})
			return
		}
		_ = writeJSON(w, http.StatusOK, []string{})
	})
	mux.HandleFunc("GET /api/overview", ls.handleOverview)
	mux.HandleFunc("GET /api/projects", ls.handleListProjects)
	mux.HandleFunc("GET /api/projects/{id}", ls.handleGetProject)
	mux.HandleFunc("GET /api/projects/{id}/scans", ls.handleListScans)
	mux.HandleFunc("GET /api/projects/{id}/packages", ls.handleListPackages)
	mux.HandleFunc("GET /api/findings", ls.handleListFindings)
	mux.HandleFunc("GET /api/findings/ai-markdown", ls.handleAIMarkdown)
	mux.HandleFunc("GET /api/findings/export", func(w http.ResponseWriter, _ *http.Request) {
		_ = writeJSON(w, http.StatusConflict, map[string]string{"error": errFeatureOff.Error()})
	})
	mux.HandleFunc("GET /api/findings/{id}", ls.handleGetFinding)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			_ = writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "local dashboard is read-only; run with PostgreSQL for triage and multi-user features",
			})
			return
		}
		_ = writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})
	mux.HandleFunc("/", serveSPA(distFS()))

	dummy := &server{log: ls.log}
	return dummy.secure(mux)
}

func (ls *localState) matchesEnv(env *string) bool {
	return env == nil || *env == ls.proj.Environment
}

func (ls *localState) handleOverview(w http.ResponseWriter, r *http.Request) {
	q := newQuery(r)
	env := q.environment()
	if q.err != nil {
		_ = writeJSON(w, http.StatusBadRequest, map[string]string{"error": q.err.Error()})
		return
	}
	out := overview{ByKind: map[string]int{}, Trend: []trendPoint{}, TopProjects: []project{}}
	for k := range kinds {
		out.ByKind[k] = 0
	}
	day := time.Now().UTC().Format(time.DateOnly)
	if !ls.matchesEnv(env) {
		out.Trend = []trendPoint{{Date: day}}
		_ = writeJSON(w, http.StatusOK, out)
		return
	}
	out.Projects = 1
	out.Open = ls.proj.Open
	out.TopProjects = []project{ls.proj}
	for _, it := range ls.issues {
		if it.Status != statusOpen {
			continue
		}
		out.ByKind[string(it.Kind)]++
		if it.KEV {
			out.KEV++
		}
		if it.Package != nil && it.Package.FixedVersion != "" {
			out.Fixable++
		}
	}
	out.Trend = []trendPoint{{
		Date:     day,
		Critical: out.Open.Critical,
		High:     out.Open.High,
		Medium:   out.Open.Medium,
		Low:      out.Open.Low,
	}}
	_ = writeJSON(w, http.StatusOK, out)
}

func (ls *localState) handleListProjects(w http.ResponseWriter, r *http.Request) {
	q := newQuery(r)
	env, stale := q.environment(), q.flag("stale")
	if q.err != nil {
		_ = writeJSON(w, http.StatusBadRequest, map[string]string{"error": q.err.Error()})
		return
	}
	if stale {
		_ = writeJSON(w, http.StatusConflict, map[string]string{"error": errFeatureOff.Error()})
		return
	}
	if !ls.matchesEnv(env) {
		_ = writeJSON(w, http.StatusOK, []project{})
		return
	}
	_ = writeJSON(w, http.StatusOK, []project{ls.proj})
}

func (ls *localState) handleGetProject(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil || id != 1 {
		_ = writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	_ = writeJSON(w, http.StatusOK, ls.proj)
}

func (ls *localState) handleListScans(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil || id != 1 {
		_ = writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	_ = writeJSON(w, http.StatusOK, []scan{ls.scanRow})
}

func (ls *localState) handleListPackages(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil || id != 1 {
		_ = writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	q := newQuery(r)
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		_ = writeJSON(w, http.StatusBadRequest, map[string]string{"error": q.err.Error()})
		return
	}
	needle := strings.ToLower(strings.TrimSpace(q.Get("q")))
	matched := make([]json.RawMessage, 0, len(ls.packages))
	for i, name := range ls.pkgNames {
		if needle == "" || strings.Contains(name, needle) {
			matched = append(matched, ls.packages[i])
		}
	}
	items := []json.RawMessage{}
	if offset < len(matched) {
		end := min(offset+limit, len(matched))
		items = matched[offset:end]
	}
	_ = writeJSON(w, http.StatusOK, page[json.RawMessage]{Total: len(matched), Items: items})
}

func (ls *localState) handleListFindings(w http.ResponseWriter, r *http.Request) {
	q := newQuery(r)
	env := q.environment()
	var projID int64
	if v := q.Get("project"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			q.reject("project")
		}
		projID = id
	}
	st := q.Get("status")
	if st != "" && st != statusOpen && st != statusIgnored && st != statusFixed {
		q.reject("status")
	}
	sevs := q.list("severity", severities)
	kds := q.list("kind", kinds)
	rchs := q.list("reach", reaches)
	key := q.keyStatus()
	kevOnly := q.flag("kev")
	fixOnly := q.flag("fixable")
	overdue, expiring := q.flag("overdue"), q.expiring()
	needle := strings.ToLower(strings.TrimSpace(q.Get("q")))
	sortBy := q.Get("sort")
	if sortBy != "" && sortBy != "score" && sortBy != "severity" && sortBy != "newest" && (sortBy != "expiry" || st != statusIgnored) {
		q.reject("sort")
	}
	limit, offset := q.limit(), q.int("offset", 0)
	if q.err != nil {
		_ = writeJSON(w, http.StatusBadRequest, map[string]string{"error": q.err.Error()})
		return
	}

	if overdue || expiring != 0 || sortBy == "expiry" {
		_ = writeJSON(w, http.StatusConflict, map[string]string{"error": errFeatureOff.Error()})
		return
	}

	filtered := make([]issue, 0, len(ls.issues))
	if ls.matchesEnv(env) && (projID == 0 || projID == 1) {
		for _, it := range ls.issues {
			if st != "" && it.Status != st {
				continue
			}
			if len(sevs) > 0 && !slices.Contains(sevs, string(it.Severity)) {
				continue
			}
			if len(kds) > 0 && !slices.Contains(kds, string(it.Kind)) {
				continue
			}
			if len(rchs) > 0 && !slices.Contains(rchs, string(it.Reachability)) {
				continue
			}
			if key != "" && (it.KeyCheck == nil || it.KeyCheck.Status != key) {
				continue
			}
			if kevOnly && !it.KEV {
				continue
			}
			if fixOnly && (it.Package == nil || it.Package.FixedVersion == "") {
				continue
			}
			if needle != "" && !localIssueMatches(it, needle) {
				continue
			}
			filtered = append(filtered, it)
		}
	}

	sort.Slice(filtered, func(i, j int) bool {
		switch sortBy {
		case "severity":
			if filtered[i].Severity.Rank() != filtered[j].Severity.Rank() {
				return filtered[i].Severity.Rank() > filtered[j].Severity.Rank()
			}
		case "newest":
			if !filtered[i].FirstSeen.Equal(filtered[j].FirstSeen) {
				return filtered[i].FirstSeen.After(filtered[j].FirstSeen)
			}
		}
		if filtered[i].Score != filtered[j].Score {
			return filtered[i].Score > filtered[j].Score
		}
		return filtered[i].ID < filtered[j].ID
	})

	items := []issue{}
	if offset < len(filtered) {
		end := min(offset+limit, len(filtered))
		items = filtered[offset:end]
	}
	_ = writeJSON(w, http.StatusOK, page[issue]{Total: len(filtered), Items: items})
}

func localIssueMatches(it issue, needle string) bool {
	haystack := strings.ToLower(fmt.Sprintf("%s %s %s %s %s",
		it.RuleID, it.Title, it.Location.File, it.Location.Resource, strings.Join(it.Aliases, " ")))
	if it.Package != nil {
		haystack += " " + strings.ToLower(it.Package.Name+" "+it.Package.Version)
	}
	return strings.Contains(haystack, needle)
}

func (ls *localState) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil || id < 1 || int(id) > len(ls.issues) {
		_ = writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	out := struct {
		issue
		TicketTargets []string `json:"ticketTargets"`
		History       []event  `json:"history"`
	}{
		issue:         ls.issues[id-1],
		TicketTargets: []string{},
		History:       []event{},
	}
	_ = writeJSON(w, http.StatusOK, out)
}

func (ls *localState) handleAIMarkdown(w http.ResponseWriter, _ *http.Request) {
	open := make([]issue, 0, len(ls.issues))
	for _, it := range ls.issues {
		if it.Status == statusOpen {
			open = append(open, it)
		}
	}
	sort.Slice(open, func(i, j int) bool {
		if open[i].Score != open[j].Score {
			return open[i].Score > open[j].Score
		}
		return open[i].ID < open[j].ID
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", "inline; filename=\"wardori-open-issues.md\"")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(formatAIMarkdown(open, len(open))))
}
