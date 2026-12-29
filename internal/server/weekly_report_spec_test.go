package server

// Tests of the weekly report and the summary file. The code at the start of
// every name is that of the behaviour in the specification.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	weeklyFlag   = "weeklyReport"
	schedulePath = "/api/report-schedule"
	testPath     = "/api/report-schedule/test"
	quietWeek    = "Wardori weekly report: 0 open issues (0 critical, 0 high). Last 7 days: 0 new, 0 fixed. https://ward.example/"
)

// ---- helpers

// newWeeklySlack records every message except those about new and overdue findings.
func newWeeklySlack(t *testing.T) *slackFake {
	f := &slackFake{}
	f.code.Store(200)
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Text string }
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &in); err != nil {
			t.Errorf("Slack got %s", b)
		}
		if !strings.HasPrefix(in.Text, "Wardori: ") {
			f.mu.Lock()
			f.msgs = append(f.msgs, in.Text)
			f.mu.Unlock()
			if f.onPost != nil {
				f.onPost()
			}
		}
		w.WriteHeader(int(f.code.Load()))
	}))
	t.Cleanup(f.Close)
	f.hook = f.URL + "/services/" + slackSecret
	return f
}

// weekly starts a server with Slack, and an organisation that wants the report.
func weekly(t *testing.T) (*slackFake, *client) {
	slack := newWeeklySlack(t)
	c := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook }).login("acme", "a@example.com", "admin")
	c.turn(true, weeklyFlag)
	return slack, c
}

// schedule plans the report for the start of an hour, so many hours before this
// one, and forgets what was sent. It returns that time, which stays the same
// when the hour ends during the test.
func (e *env) schedule(hours int) (slot time.Time) {
	e.Helper()
	e.value(&slot, `UPDATE org_settings SET report_day = extract(isodow FROM x.at)::int, report_hour = extract(hour FROM x.at)::int,
			report_after = now() - interval '8 days', report_retry_at = NULL, report_tries = 0
		FROM (SELECT date_trunc('hour', now() AT TIME ZONE 'utc') - make_interval(hours => $1) AS at) x RETURNING x.at AT TIME ZONE 'utc'`, hours)
	return slot
}

// nextWeek moves what the server remembers back by a week, so that the last slot is a new one.
func (e *env) nextWeek() {
	e.Helper()
	e.sql("UPDATE org_settings SET report_after = report_after - interval '7 days', report_retry_at = report_retry_at - interval '7 days'")
}

func (e *env) retryReport(in string) {
	e.Helper()
	e.sql("UPDATE org_settings SET report_retry_at = now() + $1::interval", in)
}

func (e *env) wantReport(slack *slackFake, n int, when, want string) {
	e.Helper()
	if got := strings.Join(strings.Fields(slack.wantMessages(e, n, when)), " "); got != want {
		e.Errorf("%s: message %q, want %q", when, got, want)
	}
}

// sendNow presses "Send one now".
func (c *client) sendNow() {
	c.Helper()
	if got := c.status("POST", testPath, ""); got/100 != 2 {
		c.Fatalf("POST %s: status %d, want success", testPath, got)
	}
}

// some are n equal findings. Times count back from the end of the period.
type some struct {
	n                int
	severity, status string
	seen, fixed      time.Duration // fixed 0: never
	expired          bool          // the ignore ended
	overdue, kev     bool
	key              string // result of the key check, for a secret
}

func (e *env) put(project int64, end time.Time, list ...some) {
	e.Helper()
	for _, f := range list {
		var fixed *time.Time
		if f.fixed != 0 {
			fixed = new(end.Add(-f.fixed))
		}
		kind, data := "sca", map[string]any{"ruleId": "needle-rule", "title": "Needle title", "location": map[string]any{"file": "needle/main.go"}}
		if f.key != "" {
			kind, data["keyCheck"] = "secret", map[string]string{"status": f.key, "host": "api.github.com", "at": "2026-12-28T12:00:00Z"}
		}
		b, _ := json.Marshal(data)
		e.sql(`INSERT INTO findings (org_id, project_id, fingerprint, kind, severity, severity_rank, score, reachability, kev, fixable, search, data, status,
				ignored_by, ignore_until, first_seen, fixed_at, closed_at, sla_start)
			SELECT org_id, id, gen_random_uuid()::text, $2, $3, 1, 500, 'unknown', $4, false, '', $5::jsonb, $6::text,
				CASE WHEN $6::text = 'ignored' THEN 'user' ELSE '' END, CASE WHEN $7 THEN now() - interval '1 hour' END,
				$8, $9::timestamptz, CASE WHEN $6::text <> 'open' THEN coalesce($9::timestamptz, now()) END, CASE WHEN $10 THEN now() - interval '200 days' ELSE now() END
			FROM projects, generate_series(1, $11::int) WHERE id = $1`,
			project, kind, f.severity, f.kev, string(b), f.status, f.expired, end.Add(-f.seen), fixed, f.overdue, f.n)
	}
}

var (
	tableTag = regexp.MustCompile(`(?is)<table\b.*?</table>`)
	rowTag   = regexp.MustCompile(`(?is)<tr\b.*?</tr>`)
	cellTag  = regexp.MustCompile(`(?is)<t[hd]\b.*?</t[hd]>`)
	cspTag   = regexp.MustCompile(`(?i)<meta http-equiv="Content-Security-Policy"[^>]*>`)
)

func hasFold(s, part string) bool { return strings.Contains(strings.ToLower(s), strings.ToLower(part)) }

// tableWith returns the cells of the first table that has a cell with this text.
func tableWith(t *testing.T, body, word string) (rows [][]string) {
	t.Helper()
	for _, table := range tableTag.FindAllString(body, -1) {
		rows, found := [][]string{}, false
		for _, tr := range rowTag.FindAllString(table, -1) {
			var cells []string
			for _, td := range cellTag.FindAllString(tr, -1) {
				cells = append(cells, strings.Join(strings.Fields(htmlText(td)), " "))
				found = found || hasFold(cells[len(cells)-1], word)
			}
			rows = append(rows, cells)
		}
		if found {
			return rows
		}
	}
	t.Fatalf("no table with %q in the file", word)
	return nil
}

// at finds a cell by its two labels, whichever of them names the row.
func at(rows [][]string, a, b string) string {
	for _, row := range rows[1:] {
		for i, head := range rows[0] {
			if i > 0 && i < len(row) && (hasFold(head, a) && hasFold(row[0], b) || hasFold(head, b) && hasFold(row[0], a)) {
				return row[i]
			}
		}
	}
	return "missing"
}

// wantTotals checks the table by severity: critical, high, medium, low, unknown, total.
func (c *client) wantTotals(query string, want map[string]string) {
	c.Helper()
	_, body := c.file("/api/report" + query)
	rows := tableWith(c.T, body, "total")
	for metric, numbers := range want {
		var got []string
		for _, s := range []string{"critical", "high", "medium", "low", "unknown", "total"} {
			got = append(got, at(rows, metric, s))
		}
		if g := strings.Join(got, " "); g != numbers {
			c.Errorf("report%s: %s is %q, want %q", query, metric, g, numbers)
		}
	}
}

func hasNumber(text, n string) bool {
	return regexp.MustCompile(`\b` + n + `\b`).MatchString(text)
}

// ---- W1: the numbers

func TestW1NumbersBySeverity(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	p := c.oldProject("app", "", day)
	c.put(p, time.Now(),
		some{n: 2, severity: "critical", status: "open", seen: 100 * day},
		some{n: 2, severity: "high", status: "open", seen: 100 * day},
		some{n: 1, severity: "high", status: "ignored", seen: 100 * day, expired: true}, // open again
		some{n: 1, severity: "high", status: "ignored", seen: 100 * day},
		some{n: 3, severity: "medium", status: "open", seen: 100 * day},
		some{n: 1, severity: "medium", status: "open", seen: 30*day - time.Minute},
		some{n: 4, severity: "low", status: "open", seen: 100 * day, fixed: 2 * day}, // came back
		some{n: 1, severity: "low", status: "open", seen: 30*day + time.Minute},
		some{n: 1, severity: "unknown", status: "open", seen: time.Hour},
		some{n: 2, severity: "critical", status: "ignored", seen: 5 * day},
		some{n: 3, severity: "high", status: "fixed", seen: 20 * day, fixed: 10 * day},
		some{n: 6, severity: "low", status: "fixed", seen: 100 * day, fixed: 30*day - time.Minute},
		some{n: 1, severity: "low", status: "fixed", seen: 100 * day, fixed: 30*day + time.Minute},
	)
	const open = "2 3 4 5 1 15"
	month := map[string]string{"open": open, "new": "2 3 1 0 1 7", "fixed": "0 3 0 6 0 9"}
	c.wantTotals("", month)
	c.wantTotals("?days=30", month)
	c.wantTotals("?days=7", map[string]string{"open": open, "new": "2 0 0 0 1 3", "fixed": "0 0 0 0 0 0"})
	c.wantTotals("?days=90", map[string]string{"open": open, "new": "2 3 1 1 1 8", "fixed": "0 3 0 7 0 10"})
}

// ---- W2: the flag

func TestW2FlagIsOffByDefault(t *testing.T) {
	t.Parallel()
	slack := newWeeklySlack(t)
	c := newEnv(t, func(c *Config) { c.SlackWebhook = slack.hook }).login("acme", "a@example.com", "admin")
	check := func(when string, on bool) {
		t.Helper()
		var all map[string]any
		c.do("GET", "/api/features", nil, 200, &all)
		var me struct{ Features map[string]any }
		c.do("GET", "/api/me", nil, 200, &me)
		if all[weeklyFlag] != on || me.Features[weeklyFlag] != on {
			t.Errorf("%s: %v in /api/features and %v in /api/me, want %t", when, all[weeklyFlag], me.Features[weeklyFlag], on)
		}
	}
	check("at first", false)
	c.turn(true, weeklyFlag)
	check("turned on", true)
	c.turn(false, weeklyFlag)
	check("turned off", false)
	if got, want := c.audits("features.update"), []string{"weeklyReport: true -> false", "weeklyReport: false -> true"}; !slices.Equal(got, want) {
		t.Errorf("audit %q, want %q", got, want)
	}
}

func TestW2FlagNeedsTheWebhook(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, body := range []string{`{"weeklyReport":true}`, `{"weeklyReport":true,"packages":false}`} {
		var out struct{ Error string }
		c.do("PATCH", "/api/features", body, 409, &out)
		if want := "the weekly report needs WARDORI_SLACK_WEBHOOK to be set on the server"; out.Error != want {
			t.Errorf("PATCH %s: error %q, want %q", body, out.Error, want)
		}
	}
	c.wantFlags()
	c.turn(false, weeklyFlag)

	// The webhook was removed after the flag was turned on.
	c.sql(`INSERT INTO org_settings (org_id, flags) SELECT id, '{"weeklyReport":true}' FROM orgs ON CONFLICT (org_id) DO UPDATE SET flags = excluded.flags`)
	c.turn(false, "packages")
	c.turn(false, weeklyFlag)
}

// ---- W3: the schedule

func (c *client) wantSchedule(d, hour int) {
	c.Helper()
	var got map[string]any
	c.do("GET", schedulePath, nil, 200, &got)
	if want := map[string]any{"day": float64(d), "hour": float64(hour)}; !reflect.DeepEqual(got, want) {
		c.Errorf("GET %s: %v, want %v", schedulePath, got, want)
	}
}

func TestW3AdminChangesTheSchedule(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin") // the flag is off
	c.wantSchedule(1, 8)
	c.do("PUT", schedulePath, `{"day":7,"hour":23}`, 200, nil)
	c.wantSchedule(7, 23)
	if got := c.audits("report.update"); len(got) != 1 || got[0] == "" {
		t.Errorf("audit %q, want one entry with details", got)
	}
	c.do("PUT", schedulePath, `{"day":1,"hour":0}`, 200, nil)
	c.wantSchedule(1, 0)

	c.do("PUT", schedulePath, `{"day":4,"hour":15}`, 200, nil)
	c.turn(false, "packages")
	c.setStaleDays(30)
	c.wantSchedule(4, 15)
	c.wantFlags("packages")
	c.wantStaleDays(30)
}

func TestW3BadSchedules(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, body := range []string{
		`{"day":0,"hour":8}`, `{"day":8,"hour":8}`, `{"day":1,"hour":-1}`, `{"day":1,"hour":24}`,
		`{}`, `{"day":2}`, `{"hour":9}`, `{"day":null,"hour":9}`, `{"day":2,"hour":null}`,
		`{"day":"2","hour":9}`, `{"day":2,"hour":9.5}`, `{"day":2,"hour":9,"minute":5}`,
	} {
		if got := c.status("PUT", schedulePath, body); got != 400 {
			t.Errorf("PUT %s: status %d, want 400", body, got)
		}
	}
	if got := c.audits("report.update"); len(got) != 0 {
		t.Errorf("audit %q, want none", got)
	}
	c.wantSchedule(1, 8)
}

func TestW3OnlyAdminsUseTheSchedule(t *testing.T) {
	t.Parallel()
	_, c := weekly(t)
	m, _ := c.addUser("m@example.com", "member")
	for who, u := range map[string]struct {
		c    *client
		want int
	}{"member": {m, 403}, "token": {c.newToken(), 403}, "anonymous": {&client{env: c.env}, 401}} {
		for _, r := range [][2]string{{"GET", schedulePath}, {"PUT", schedulePath}, {"POST", testPath}} {
			if got := u.c.status(r[0], r[1], `{"day":2,"hour":9}`); got != u.want {
				t.Errorf("%s: %s %s: status %d, want %d", who, r[0], r[1], got, u.want)
			}
		}
	}
	c.wantSchedule(1, 8)
}

func TestW3Columns(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.login("acme", "a@example.com", "admin")
	e.wantCount(1, "schema_migrations WHERE name = 'migrations/014_weekly_report.sql'")
	for name, kind := range map[string]string{"report_day": "integer", "report_hour": "integer", "report_tries": "integer",
		"report_after": "timestamp with time zone", "report_retry_at": "timestamp with time zone"} {
		e.wantCount(1, "information_schema.columns WHERE table_schema = 'public' AND table_name = 'org_settings' AND column_name = $1 AND data_type = $2", name, kind)
	}
	e.sql("INSERT INTO org_settings (org_id) SELECT id FROM orgs")
	e.wantCount(1, "org_settings WHERE report_day = 1 AND report_hour = 8")
}

// ---- W4: when it is sent

func TestW4SentWithinADayOfTheSlot(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.oldProject("app", "", day, done(day))
	for _, hours := range []int{-2, 24, 26, 50, 74, 98, 122, 146} { // -2: later today or tomorrow
		c.schedule(hours)
		c.s.maintain(t.Context())
		slack.wantMessages(c.env, 0, fmt.Sprintf("slot %d hours ago", hours))
	}
	c.schedule(22)
	c.s.maintain(t.Context())
	c.wantReport(slack, 1, "slot 22 hours ago", quietWeek)
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 1, "the same slot again")
	c.schedule(0)
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 2, "slot in this hour")
}

func TestW4NothingUpToReportAfter(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.oldProject("app", "", day, done(day))
	slot := c.schedule(2)
	for _, tc := range []struct {
		after time.Duration
		want  int
	}{{time.Second, 0}, {0, 0}, {-time.Second, 1}} {
		c.sql("UPDATE org_settings SET report_after = $1", slot.Add(tc.after))
		c.s.maintain(t.Context())
		slack.wantMessages(c.env, tc.want, fmt.Sprintf("report_after is the slot plus %s", tc.after))
	}
}

func TestW4TurningOnSkipsThePastSlot(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	const justNow = "org_settings WHERE report_after BETWEEN now() - interval '1 minute' AND now()"
	c.wantCount(1, justNow)
	c.oldProject("app", "", day, done(day))
	c.turn(false, weeklyFlag)
	c.schedule(2)
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 0, "the flag is off")
	c.turn(true, weeklyFlag)
	c.wantCount(1, justNow)
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 0, "just turned on")
}

func TestW4NewScheduleSkipsThePastSlot(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.oldProject("app", "", day, done(day))
	other := c.schedule(2).Add(-time.Hour).UTC()
	c.do("PUT", schedulePath, map[string]int{"day": (int(other.Weekday())+6)%7 + 1, "hour": other.Hour()}, 200, nil)
	c.wantCount(1, "org_settings WHERE report_after BETWEEN now() - interval '1 minute' AND now()")
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 0, "new schedule with a slot 3 hours ago")
}

func TestW4OtherSettingsKeepTheSlot(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.oldProject("app", "", day, done(day))
	c.schedule(2)
	c.turn(false, "packages")
	c.setStaleDays(30)
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 1, "after changing other settings")
}

// ---- W5: once, with retries

func TestW5SeveralServersSendOnce(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	other := startEnv(t, c.db, func(cfg *Config) { cfg.SlackWebhook = slack.hook })
	c.oldProject("app", "", day, done(day))
	c.schedule(2)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() { []*env{c.env, other}[i%2].s.maintain(t.Context()) })
	}
	wg.Wait()
	slack.wantMessages(c.env, 1, "eight runs at once on two servers")
	c.nextWeek()
	other.s.maintain(t.Context())
	slack.wantMessages(c.env, 2, "the next week")
}

func TestW5SlackFails(t *testing.T) {
	t.Parallel()
	slack := newWeeklySlack(t)
	slack.code.Store(500)
	var log syncBuffer
	c := newEnv(t, func(c *Config) {
		c.SlackWebhook = slack.hook
		c.Logger = slog.New(slog.NewTextHandler(&log, nil))
	}).login("acme", "a@example.com", "admin")
	c.turn(true, weeklyFlag)
	c.oldProject("app", "", day, done(day))
	c.schedule(2)
	// The next attempt is planned, and visible to other servers, before the message goes out.
	slack.onPost = func() {
		c.wantCount(1, "org_settings WHERE report_retry_at BETWEEN now() + interval '59 minutes' AND now() + interval '61 minutes'")
	}
	run := func(n int, when string) {
		t.Helper()
		c.s.maintain(t.Context())
		slack.wantMessages(c.env, n, when)
	}
	before := len(log.String())
	run(1, "first attempt")
	if len(log.String()) == before {
		t.Error("the failure was not logged")
	}
	run(1, "right after a failure")
	c.retryReport("1 minute")
	run(1, "one minute before the next attempt")
	c.retryReport("-1 second")
	run(2, "second attempt")
	c.retryReport("-1 second")
	run(3, "third attempt")
	c.retryReport("-1 second")
	run(3, "no fourth attempt for one slot")

	c.nextWeek()
	run(4, "the next week")
	slack.code.Store(200)
	c.retryReport("-1 second")
	run(5, "second attempt of the next week")
	c.retryReport("-1 second")
	run(5, "after it was sent")
	if strings.Contains(log.String(), "s3cr3t") {
		t.Error("the log contains the webhook")
	}
}

func TestW5ServerStopsWhileSending(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.oldProject("app", "", day, done(day))
	c.schedule(2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	slack.onPost = cancel
	c.s.maintain(ctx)
	slack.wantMessages(c.env, 1, "the server stops")
	c.retryReport("-1 second")
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 1, "after the restart")
}

// ---- W6: the message

func TestW6Message(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.setFeatures(`{"sla":true}`)
	p := c.oldProject("zebra-service", "", 100*day, done(day))
	c.oldProject("dusty-one", "", 100*day, done(20*day))
	c.oldProject("dusty-two", "", 20*day)
	slot := c.schedule(2)
	c.put(p, slot, // the period ends at the slot, not now
		some{n: 2, severity: "critical", status: "open", seen: 100 * day, overdue: true},
		some{n: 1, severity: "high", status: "open", seen: 100 * day, overdue: true, kev: true},
		some{n: 1, severity: "high", status: "open", seen: 100 * day, key: "active"},
		some{n: 3, severity: "high", status: "open", seen: 100 * day, key: "refused"},
		some{n: 1, severity: "medium", status: "open", seen: 7*day + time.Minute},
		some{n: 1, severity: "medium", status: "open", seen: 7*day - time.Minute}, // new
		some{n: 1, severity: "medium", status: "open", seen: time.Minute},         // new
		some{n: 1, severity: "low", status: "open", seen: -time.Minute},
		some{n: 1, severity: "unknown", status: "open", seen: 100 * day, fixed: 2 * day},                       // came back
		some{n: 1, severity: "high", status: "ignored", seen: 2 * day, overdue: true, kev: true},               // new
		some{n: 1, severity: "high", status: "ignored", seen: 100 * day, key: "active"},                        // not open
		some{n: 1, severity: "low", status: "fixed", seen: 3 * day, fixed: time.Minute, kev: true},             // new, fixed
		some{n: 7, severity: "high", status: "fixed", seen: 100 * day, fixed: 3 * day, key: "active"},          // fixed
		some{n: 1, severity: "critical", status: "fixed", seen: 100 * day, fixed: 7*day - time.Minute},         // fixed
		some{n: 1, severity: "critical", status: "fixed", seen: 100 * day, fixed: 7*day + time.Minute},         // before
		some{n: 1, severity: "critical", status: "fixed", seen: 100 * day, fixed: -time.Minute, overdue: true}, // after
	)
	c.s.maintain(t.Context())
	c.wantReport(slack, 1, "all numbers", "Wardori weekly report: 12 open issues (2 critical, 5 high). Last 7 days: 4 new, 9 fixed. "+
		"3 past their fix deadline. 1 known to be exploited. 1 leaked key still works. 2 projects without a recent scan. https://ward.example/")

	c.turn(false, "sla", "staleProjects")
	c.nextWeek()
	c.s.maintain(t.Context())
	c.wantReport(slack, 2, "deadlines and stale projects are off", "Wardori weekly report: 12 open issues (2 critical, 5 high). Last 7 days: 4 new, 9 fixed. "+
		"1 known to be exploited. 1 leaked key still works. https://ward.example/")
}

func TestW6SingularAndPlural(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	p := c.oldProject("app", "", 100*day, done(20*day))
	c.schedule(2)
	c.put(p, time.Now(), some{n: 1, severity: "critical", status: "open", seen: 100 * day, key: "active"})
	c.s.maintain(t.Context())
	c.wantReport(slack, 1, "one of each", "Wardori weekly report: 1 open issue (1 critical, 0 high). Last 7 days: 0 new, 0 fixed. "+
		"1 leaked key still works. 1 project without a recent scan. https://ward.example/")
	c.put(p, time.Now(), some{n: 1, severity: "low", status: "open", seen: 100 * day, key: "active"})
	c.nextWeek()
	c.s.maintain(t.Context())
	c.wantReport(slack, 2, "two keys", "Wardori weekly report: 2 open issues (1 critical, 0 high). Last 7 days: 0 new, 0 fixed. "+
		"2 leaked keys still work. 1 project without a recent scan. https://ward.example/")
}

func TestW6NoProjects(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.schedule(2)
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 0, "no project")
	c.oldProject("app", "", day, done(day))
	c.retryReport("-1 second")
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 0, "a project was added after the slot was done")
	c.nextWeek()
	c.s.maintain(t.Context())
	c.wantReport(slack, 1, "the next week", quietWeek)
}

func TestW6EveryOrganisationHasItsNumbers(t *testing.T) {
	t.Parallel()
	slack, a := weekly(t)
	b, off := a.login("beta", "b@example.com", "admin"), a.login("gamma", "g@example.com", "admin")
	b.turn(true, weeklyFlag)
	off.setStaleDays(30) // has settings, but not the flag
	for i, c := range []*client{a, b, off} {
		c.put(c.oldProject("app", "", day, done(day)), time.Now(), some{n: i + 1, severity: "high", status: "open", seen: 100 * day})
	}
	a.schedule(2)
	a.s.maintain(t.Context())
	slack.wantMessages(a.env, 2, "two of three organisations want it")
	var got []string
	for _, m := range slack.msgs {
		got = append(got, numbers.FindString(m))
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"1", "2"}) {
		t.Errorf("open issues %q, want 1 and 2", got)
	}
}

// ---- W7: send one now

func TestW7SendOneNow(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	p := c.oldProject("app", "", day, done(day))
	c.schedule(2)
	c.put(p, time.Now(),
		some{n: 1, severity: "high", status: "open", seen: time.Minute}, // after the slot
		some{n: 2, severity: "low", status: "open", seen: 7*day + time.Minute})
	const state = "SELECT concat_ws(' ', report_day, report_hour, report_after, report_retry_at, report_tries) FROM org_settings"
	var before, after string
	c.value(&before, state)
	c.sendNow()
	c.wantReport(slack, 1, "send one now", "Wardori weekly report: 3 open issues (0 critical, 1 high). Last 7 days: 1 new, 0 fixed. https://ward.example/")
	if c.value(&after, state); after != before {
		t.Errorf("the schedule changed from %q to %q", before, after)
	}
	if got := c.audits("report.test"); len(got) != 1 {
		t.Errorf("audit %q, want one entry", got)
	}
	c.s.maintain(t.Context())
	slack.wantMessages(c.env, 2, "the scheduled message still goes out")
}

func TestW7Refused(t *testing.T) {
	t.Parallel()
	slack, c := weekly(t)
	c.oldProject("app", "", day, done(day))
	c.turn(false, weeklyFlag)
	c.refused("POST", testPath, nil)
	slack.wantMessages(c.env, 0, "the flag is off")

	without := startEnv(t, c.db, nil).session("a@example.com")
	c.turn(true, weeklyFlag)
	var out struct{ Error string }
	without.do("POST", testPath, nil, 409, &out)
	if out.Error == "" || out.Error == turnedOff {
		t.Errorf("without a webhook: error %q", out.Error)
	}
}

func TestW7SlackFails(t *testing.T) {
	t.Parallel()
	slack := newWeeklySlack(t)
	var log syncBuffer
	c := newEnv(t, func(c *Config) {
		c.SlackWebhook = slack.hook
		c.Logger = slog.New(slog.NewTextHandler(&log, nil))
	}).login("acme", "a@example.com", "admin")
	c.turn(true, weeklyFlag)
	c.oldProject("app", "", day, done(day))
	check := func(when string) {
		t.Helper()
		var out map[string]any
		c.do("POST", testPath, nil, 502, &out)
		if want := map[string]any{"error": "Slack did not accept the message"}; !reflect.DeepEqual(out, want) {
			t.Errorf("%s: %v, want %v", when, out, want)
		}
	}
	slack.code.Store(500)
	check("status 500")
	slack.Close()
	check("unreachable")
	if strings.Contains(log.String(), "s3cr3t") {
		t.Error("the log contains the webhook")
	}
}

func TestW7FiveInAQuarterOfAnHour(t *testing.T) {
	t.Parallel()
	slack, a := weekly(t)
	b := a.login("beta", "b@example.com", "admin")
	b.turn(true, weeklyFlag)
	a.oldProject("app", "", day, done(day))
	b.oldProject("app", "", day, done(day))
	second, _ := a.addUser("a2@example.com", "admin")
	for _, c := range []*client{a, a, a, second, second} {
		c.sendNow()
	}
	for _, c := range []*client{a, second} {
		if got := c.status("POST", testPath, ""); got != 429 {
			t.Errorf("sixth message: status %d, want 429", got)
		}
	}
	slack.wantMessages(a.env, 5, "after the limit")
	b.sendNow()
	slack.wantMessages(a.env, 6, "another organisation")
}

// ---- W8: the file

func TestW8File(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	v, _ := c.addUser("v@example.com", "viewer")
	c.oldProject("app", "", day)
	before := time.Now().UTC()
	h, body := v.file("/api/report")
	names := []string{}
	for _, at := range []time.Time{before, time.Now().UTC()} { // midnight may pass in between
		names = append(names, fmt.Sprintf(`attachment; filename="wardori-report-%s.html"`, at.Format(time.DateOnly)))
	}
	if got := h.Get("Content-Disposition"); !slices.Contains(names, got) {
		t.Errorf("Content-Disposition %q, want %q", got, names[0])
	}
	if got := h.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type %q", got)
	}
	_, export := v.file(exportHTML)
	if got, want := cspTag.FindString(body), cspTag.FindString(export); got == "" || got != want {
		t.Errorf("policy %q, want %q as in the export", got, want)
	}
	if m := activeTag.FindString(body) + external.FindString(body); m != "" {
		t.Errorf("the file has %q", m)
	}
	if !strings.Contains(body, "<style") {
		t.Error("the file has no style")
	}
}

func TestW8BadParameters(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	for _, q := range []string{"days=0", "days=1", "days=8", "days=29", "days=31", "days=91", "days=-7", "days=abc", "days=7.0", "environment=Not%20Valid"} {
		c.noFile("/api/report?"+q, 400)
	}
	for _, q := range []string{"days=7", "days=30", "days=90"} {
		c.file("/api/report?" + q)
	}
}

func TestW8WhoGetsTheFile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c, other := e.login("acme", "a@example.com", "admin"), e.login("evil", "e@example.com", "admin")
	(&client{env: e}).noFile("/api/report", 401)
	c.newToken().noFile("/api/report", 403)
	c.turn(false, "export")
	c.refused("GET", "/api/report", nil)
	other.file("/api/report")
}

func TestW8OnlyVisibleProjects(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	c, other := e.login("acme", "a@example.com", "admin"), e.login("evil", "e@example.com", "admin")
	for i, p := range []struct {
		c         *client
		name, env string
	}{{c, "seen-prod", "production"}, {c, "seen-staging", "staging"}, {c, "seen-bare", ""}, {c, "hidden", "production"}, {other, "foreign", "production"}} {
		p.c.put(p.c.oldProject(p.name, p.env, day), time.Now(), some{n: 1 << i, severity: "high", status: "open", seen: 100 * day})
	}
	u, id := c.addUser("u@example.com", "none")
	c.grant(id, "viewer", "seen-*", nil)
	for _, tc := range []struct {
		who         *client
		query, open string
		names       []string
	}{
		{c, "", "0 15 0 0 0 15", []string{"seen-prod", "seen-staging", "seen-bare", "hidden"}},
		{u, "", "0 7 0 0 0 7", []string{"seen-prod", "seen-staging", "seen-bare"}},
		{u, "?environment=production", "0 1 0 0 0 1", []string{"seen-prod"}},
		{c, "?environment=production&days=7", "0 9 0 0 0 9", []string{"seen-prod", "hidden"}},
		{c, "?environment=-", "0 4 0 0 0 4", []string{"seen-bare"}},
	} {
		tc.who.wantTotals(tc.query, map[string]string{"open": tc.open})
		_, body := tc.who.file("/api/report" + tc.query)
		for _, name := range []string{"seen-prod", "seen-staging", "seen-bare", "hidden", "foreign"} {
			if got, want := strings.Contains(htmlText(body), name), slices.Contains(tc.names, name); got != want {
				t.Errorf("report%s: project %s is there: %t, want %t", tc.query, name, got, want)
			}
		}
	}
}

// ---- W9: what is in the file

func TestW9OtherNumbers(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	p := c.oldProject("app", "", day)
	c.sql(`INSERT INTO projects (org_id, name, created_at) SELECT p.org_id, 'p' || i, now() - CASE WHEN i <= 106 THEN interval '100 days' ELSE interval '1 day' END
		FROM projects p, generate_series(1, 206) i`)
	c.put(p, time.Now(), // three digits, so that no date or time has the same number
		some{n: 103, severity: "medium", status: "open", seen: 100 * day, overdue: true},
		some{n: 104, severity: "high", status: "open", seen: 100 * day, kev: true},
		some{n: 105, severity: "low", status: "open", seen: 100 * day, key: "active"},
		some{n: 10, severity: "high", status: "open", seen: 100 * day, key: "refused"},
		some{n: 10, severity: "medium", status: "open", seen: 100 * day},
		some{n: 10, severity: "low", status: "open", seen: 100 * day},
		some{n: 1, severity: "high", status: "ignored", seen: 100 * day, kev: true, overdue: true},
		some{n: 1, severity: "high", status: "ignored", seen: 100 * day, key: "active"},
		some{n: 1, severity: "high", status: "fixed", seen: 45 * day, fixed: 40 * day}, // before the period
	)
	read := func() string {
		t.Helper()
		_, body := c.file("/api/report")
		return htmlText(body)
	}
	want := func(when, text string, numbers map[string]bool) {
		t.Helper()
		for n, there := range numbers {
			if hasNumber(text, n) != there {
				t.Errorf("%s: number %s is there: %t, want %t", when, n, !there, there)
			}
		}
	}
	text := read()
	want("sla is off", text, map[string]bool{"103": false, "104": true, "105": true, "106": true, "207": true})
	if hasFold(text, "average") || strings.Contains(text, "NaN") {
		t.Error("an average without fixed issues")
	}

	c.setFeatures(`{"sla":true,"staleProjects":false}`)
	c.put(p, time.Now(), // fixed after 120 and 126 days
		some{n: 1, severity: "high", status: "fixed", seen: 130 * day, fixed: 10 * day},
		some{n: 1, severity: "high", status: "fixed", seen: 136 * day, fixed: 10 * day})
	text = read()
	want("sla is on, stale projects are off", text, map[string]bool{"103": true, "104": true, "105": true, "106": false, "123": true, "207": true})
	if !hasFold(text, "average") {
		t.Error("no average time to fix")
	}
	if strings.Contains(text, "Not scanned lately") {
		t.Error("projects are marked while the flag is off")
	}
}

func TestW9Projects(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	add := func(name, environment string, created time.Duration, scans []pastScan, list ...some) {
		t.Helper()
		c.put(c.oldProject(name, environment, created, scans...), time.Now(), list...)
	}
	open := func(n int, severity string) some {
		return some{n: n, severity: severity, status: "open", seen: 100 * day}
	}
	fresh := []pastScan{done(day)}
	add("calm", "", day, nil)
	add("web", "", 100*day, fresh, open(1, "high"), open(3, "low"))
	add("ant", "", 100*day, fresh, open(1, "high"), open(3, "low"))
	add("xen", "", 100*day, fresh, open(1, "high"), open(1, "medium"))
	add("yam", "staging", 100*day, fresh, open(2, "high"), some{n: 4, severity: "low", status: "ignored", seen: day}, some{n: 5, severity: "low", status: "fixed", seen: 100 * day, fixed: day})
	add("zeta", "production", 100*day, []pastScan{done(20 * day)}, open(1, "critical"))

	_, body := c.file("/api/report")
	rows := tableWith(t, body, "yam")
	var order []string
	row := map[string]string{}
	for _, r := range rows[1:] {
		for _, name := range []string{"calm", "web", "ant", "xen", "yam", "zeta"} {
			if strings.HasPrefix(r[0], name) {
				order = append(order, name)
				row[name] = strings.Join(r, " | ")
			}
		}
	}
	if got := strings.Join(order, " "); got != "zeta yam xen ant web calm" {
		t.Errorf("projects %q, want zeta yam xen ant web calm", got)
	}
	for name, want := range map[string]string{"zeta": "1 0 0 0 0 0", "yam": "0 2 0 0 4 5", "xen": "0 1 1 0 0 0", "web": "0 1 0 3 0 0", "calm": "0 0 0 0 0 0"} {
		var got []string
		for _, col := range []string{"critical", "high", "medium", "low", "new", "fixed"} {
			got = append(got, at(rows, col, name))
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("project %s: %q, want %q", name, g, want)
		}
	}
	var scanned string
	c.value(&scanned, "SELECT to_char(s.finished_at AT TIME ZONE 'utc', 'YYYY-MM-DD') FROM scans s JOIN projects p ON p.id = s.project_id WHERE p.name = 'zeta'")
	for name, want := range map[string][]string{"zeta": {"production", scanned, "Not scanned lately"}, "yam": {"staging"}, "calm": {"Never"}} {
		for _, w := range want {
			if !strings.Contains(row[name], w) {
				t.Errorf("project %s: %q does not have %q", name, row[name], w)
			}
		}
	}
	for _, name := range []string{"yam", "calm"} {
		if strings.Contains(row[name], "Not scanned lately") {
			t.Errorf("project %s is marked: %q", name, row[name])
		}
	}
	if low := strings.ToLower(body); strings.Contains(low, "needle") {
		t.Error("the file has the title, rule or file of an issue")
	}
}

func TestW9Heading(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.oldProject("app", "staging", day)
	before := time.Now().UTC()
	_, body := c.file("/api/report?days=90&environment=staging")
	head, _, _ := strings.Cut(body, "<table")
	text := htmlText(head)
	if !strings.Contains(text, before.Format(time.DateOnly)) && !strings.Contains(text, time.Now().UTC().Format(time.DateOnly)) {
		t.Errorf("no date of the export in %q", text)
	}
	if !strings.Contains(text, "90 days") && !strings.Contains(text, before.Add(-90*day).Format(time.DateOnly)) {
		t.Errorf("no period in %q", text)
	}
	if !strings.Contains(text, "staging") {
		t.Errorf("no environment in %q", text)
	}
	if !strings.Contains(head, "<h1") || !strings.Contains(head, "<title>") {
		t.Error("the file has no title")
	}
}

func TestW9FiveHundredProjects(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.sql("INSERT INTO projects (org_id, name) SELECT o.id, 'p' || to_char(i, 'FM0000') FROM orgs o, generate_series(1, 503) i")
	_, body := c.file("/api/report")
	text := htmlText(body)
	if !strings.Contains(text, "p0500") || strings.Contains(text, "p0501") {
		t.Error("the file does not end with the 500th project")
	}
	if !strings.Contains(text, "and 3 more projects") {
		t.Error(`the file does not say "and 3 more projects"`)
	}
	c.sql("DELETE FROM projects WHERE name > 'p0500'")
	_, body = c.file("/api/report")
	if text = htmlText(body); !strings.Contains(text, "p0500") || strings.Contains(text, "more project") {
		t.Error("500 projects are not shown as the complete list")
	}
}

func TestW9NamesAreEscaped(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.oldProject("app", "", day)
	const evil = `"'><script>alert(1)</script><img src=x onerror=alert(1)>&amp;`
	c.sql("UPDATE projects SET name = $1", evil)
	_, body := c.file("/api/report")
	if low := strings.ToLower(body); strings.Contains(low, "<script") || strings.Contains(low, "<img") {
		t.Error("the name of a project is not escaped")
	}
	if !strings.Contains(htmlText(body), evil) {
		t.Error("the name of the project is not shown as text")
	}
}
