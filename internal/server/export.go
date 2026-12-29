package server

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const (
	maxExportRows  = 10_000
	maxExportBytes = 20 << 20
)

var (
	errExportTooLarge = fail(http.StatusRequestEntityTooLarge, "too many issues for one file, narrow the filters")
	errExportBusy     = &apiError{http.StatusTooManyRequests, "other exports are running, try again in a moment", 5}
)

// secretTitle names a secret by its rule. Titles from old clients may contain the secret.
func secretTitle(ruleID string) string {
	return "Hard-coded secret: " + strings.ReplaceAll(ruleID, "-", " ")
}

// exportRow has only what is in the file: no description, code or advice,
// because those may be long and may quote secrets.
type exportRow struct {
	id                        int64
	project, env, severity    string
	score                     int
	kind, rule, title         string
	pkg, version, fixed, file string
	line                      int64
	status                    string
	firstSeen                 time.Time
	dueAt                     *time.Time
	overdue                   bool
	reason, owner             string
}

const exportQuery = `SELECT f.id, p.name, p.environment, f.severity, f.score, f.kind, coalesce(f.data->>'ruleId', ''), coalesce(f.data->>'title', ''),
		coalesce(f.data->'package'->>'name', ''), coalesce(f.data->'package'->>'version', ''), coalesce(f.data->'package'->>'fixedVersion', ''),
		coalesce(f.data->'location'->>'file', ''), coalesce((f.data->'location'->>'startLine')::bigint, 0),
		` + effectiveStatusF + `, f.first_seen, ` + dueF + `, coalesce(` + dueF + ` <= now(), false),
		CASE WHEN ` + effectiveIgnoredF + ` THEN f.ignore_reason ELSE '' END, coalesce(u.email, '')
	FROM findings f JOIN projects p ON p.id = f.project_id` + joinSettings + joinOwner

func (s *server) exportFindings(w http.ResponseWriter, r *http.Request, c *caller) error {
	q := newQuery(r)
	if q.Get("status") == "" {
		q.Set("status", statusOpen) // like the page
	}
	var out bytes.Buffer
	format, contentType, row := q.Get("format"), "", (func(*bytes.Buffer, *exportRow))(nil)
	switch format {
	case "csv":
		contentType, row = "text/csv; charset=utf-8", csvRow
	case "html":
		contentType, row = "text/html; charset=utf-8", htmlRow
	default:
		q.reject("format")
	}
	var a args
	where, order, needs := c.findings(q, &a)
	if q.err != nil {
		return q.err
	}
	ctx := r.Context()
	release, err := s.exports.acquire(ctx, 0, 0) // files are built in memory
	if errors.Is(err, errBusy) {
		return errExportBusy
	} else if err != nil {
		return err
	}
	defer release()

	now := time.Now().UTC()
	err = s.db.readTx(ctx, func(tx pgx.Tx) error {
		out.Reset()
		if err := requireFlags(ctx, tx, c.org, append(needs, flagExport)); err != nil {
			return err
		}
		var total int
		if err := tx.QueryRow(ctx, fmt.Sprintf("SELECT count(*) FROM (SELECT 1 FROM findings f%s%s LIMIT %d) x", joinSettings, where, maxExportRows+1), a...).Scan(&total); err != nil {
			return err
		}
		if total > maxExportRows {
			return errExportTooLarge
		}
		if format == "csv" {
			out.WriteString(csvHead)
		} else {
			out.WriteString(htmlStart("Wardori issues", exportStyle))
			fmt.Fprintf(&out, htmlHead, total, now.Format("2006-01-02 15:04"))
		}
		rows, _ := tx.Query(ctx, exportQuery+where+" ORDER BY "+order, a...)
		var e exportRow
		_, err := pgx.ForEachRow(rows, []any{&e.id, &e.project, &e.env, &e.severity, &e.score, &e.kind, &e.rule, &e.title, &e.pkg, &e.version, &e.fixed,
			&e.file, &e.line, &e.status, &e.firstSeen, &e.dueAt, &e.overdue, &e.reason, &e.owner}, func() error {
			if e.kind == string(model.KindSecret) {
				e.title = secretTitle(e.rule)
			}
			row(&out, &e)
			if out.Len() > maxExportBytes {
				return errExportTooLarge
			}
			return nil
		})
		if format == "html" {
			out.WriteString(htmlTail)
		}
		return err
	})
	if err != nil {
		return err
	}
	if out.Len() > maxExportBytes {
		return errExportTooLarge
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wardori-issues-%s.%s"`, now.Format(time.DateOnly), format))
	h.Set("Content-Length", strconv.Itoa(out.Len()))
	_, err = w.Write(out.Bytes())
	return err
}

// Excel reads UTF-8 only after a byte order mark.
const csvHead = "\ufeffID,Project,Environment,Severity,Score,Type,Rule,Title,Package,Version,Fixed version,File,Line,Status,First seen,Fix by,Ignore reason,Owner\r\n"

// formula finds text that a spreadsheet would run at the start of a cell. Excel
// also splits at semicolons or tabs in some countries, whatever the quotes say.
var formula = regexp.MustCompile("(^|[;\\t\\r\\n])([\"' ]*[=+@-])")

// csvText quotes a cell if needed. encoding/csv would change line breaks inside of it.
func csvText(s string) string {
	s = formula.ReplaceAllString(s, "$1'$2")
	if s != "" && strings.ContainsRune("\t\r\n", rune(s[0])) {
		s = "'" + s
	}
	if !strings.ContainsAny(s, ",\"\r\n") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

func csvRow(b *bytes.Buffer, e *exportRow) {
	line, due := "", ""
	if e.line > 0 {
		line = strconv.FormatInt(e.line, 10)
	}
	if e.dueAt != nil {
		due = e.dueAt.UTC().Format(time.RFC3339)
	}
	b.WriteString(strings.Join([]string{
		strconv.FormatInt(e.id, 10), csvText(e.project), csvText(e.env), csvText(e.severity), strconv.Itoa(e.score), csvText(e.kind), csvText(e.rule),
		csvText(e.title), csvText(e.pkg), csvText(e.version), csvText(e.fixed), csvText(e.file), line, csvText(e.status),
		e.firstSeen.UTC().Format(time.RFC3339), due, csvText(e.reason), csvText(e.owner),
	}, ","))
	b.WriteString("\r\n")
}

const exportStyle = `td:is(:nth-child(2), :nth-child(8), :nth-child(9), :nth-child(10)) { overflow-wrap: normal; }
td:is(:nth-child(2), :nth-child(9), :nth-child(10)) { white-space: nowrap; }
`

// htmlStart is the start of every HTML file, up to its first heading. The files load nothing and run no scripts.
func htmlStart(title, css string) string {
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>` + title + `</title>
<style>
body { font: 14px/1.45 system-ui, sans-serif; color: #14282e; margin: 32px; }
h1 { font-size: 22px; margin: 0 0 4px; }
p { margin: 0 0 20px; color: #4c6067; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; vertical-align: top; padding: 7px 10px; border-bottom: 1px solid #d5dddf; overflow-wrap: anywhere; }
th { font-size: 12px; color: #4c6067; white-space: nowrap; }
small { overflow-wrap: anywhere; }
thead { display: table-header-group; }
tr { break-inside: avoid; }
small { display: block; color: #4c6067; }
.critical, .overdue { color: #a5002b; font-weight: 600; }
.high { color: #b33c00; font-weight: 600; }
@media print { body { margin: 0; font-size: 11px; } }
` + css + `</style>
</head>
<body>
`
}

const htmlHead = `<h1>Wardori issues</h1>
<p>Issues: %d. Exported on %s UTC.</p>
<table>
<thead><tr><th>ID</th><th>Severity</th><th>Score</th><th>Issue</th><th>Package</th><th>Place</th><th>Project</th><th>Status</th><th>First seen</th><th>Fix by</th></tr></thead>
<tbody>
`

const htmlTail = "</tbody>\n</table>\n</body>\n</html>\n"

func htmlRow(b *bytes.Buffer, e *exportRow) {
	small := func(label, s string) string {
		if s == "" {
			return ""
		}
		return "<small>" + label + html.EscapeString(s) + "</small>"
	}
	pkg, place := html.EscapeString(strings.TrimSpace(e.pkg+" "+e.version)), html.EscapeString(e.file)
	if e.line > 0 {
		place += ":" + strconv.FormatInt(e.line, 10)
	}
	due := ""
	if e.dueAt != nil {
		due = e.dueAt.UTC().Format(time.DateOnly)
		if e.overdue {
			due = `<span class="overdue">` + due + "</span>"
		}
	}
	severity := html.EscapeString(e.severity)
	fmt.Fprintf(b, `<tr><td>%d</td><td class="%s">%s</td><td>%d</td><td>%s%s</td><td>%s%s</td><td>%s</td><td>%s%s</td><td>%s%s%s</td><td>%s</td><td>%s</td></tr>`+"\n",
		e.id, severity, severity, e.score, html.EscapeString(e.title), small("", e.kind+", "+e.rule), pkg, small("Fixed in ", e.fixed), place,
		html.EscapeString(e.project), small("", e.env), html.EscapeString(e.status), small("Reason: ", e.reason), small("Owner: ", e.owner),
		e.firstSeen.UTC().Format(time.DateOnly), due)
}
