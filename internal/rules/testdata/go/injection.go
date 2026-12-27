package fixtures

import (
	"archive/tar"
	"archive/zip"
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

type store struct{ db *sql.DB }

func (s *store) list(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: wdr-go-sql-injection
	s.db.Query("SELECT id FROM users WHERE name = '" + name + "'")
	q := fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name)
	// ruleid: wdr-go-sql-injection
	s.db.QueryContext(r.Context(), q)
	// ok: wdr-go-sql-injection
	s.db.QueryContext(r.Context(), "SELECT id FROM users WHERE name = $1", name)
	// ok: wdr-go-sql-injection
	s.db.Query("SELECT id FROM users WHERE name = $1", name)
	id, _ := strconv.Atoi(r.FormValue("id"))
	// ok: wdr-go-sql-injection
	s.db.Query(fmt.Sprintf("SELECT id FROM users WHERE id = %d", id))
	order := r.FormValue("order")
	if !slices.Contains(columns, order) {
		http.Error(w, "bad order", 400)
		return
	}
	// ok: wdr-go-sql-injection
	s.db.Query("SELECT id FROM users ORDER BY " + order)
}

func (s *store) create(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	json.NewDecoder(r.Body).Decode(&in)
	// ruleid: wdr-go-sql-injection
	s.db.Exec("DELETE FROM users WHERE name = '" + in.Name + "'")
	// ok: wdr-go-sql-injection
	s.db.Exec("DELETE FROM users WHERE name = $1", in.Name)
}

func (s *store) ginExec(c *gin.Context) {
	ctx := c.Get("ctx")
	// ok: wdr-go-sql-injection
	db.Exec(ctx, "UPDATE users SET seen = 1 WHERE id = ?", 1)
	// ruleid: wdr-go-sql-injection
	db.Exec(ctx, "DELETE FROM users WHERE name = '"+c.Query("name")+"'")
}

func (s *store) ginList(c *gin.Context) {
	// ruleid: wdr-go-sql-injection
	s.db.Query("SELECT id FROM users WHERE name = '" + c.Query("name") + "'")
	s.find(c.Param("id"))
}

func (s *store) find(id string) {
	// ruleid: wdr-go-sql-injection
	s.db.QueryRow("SELECT id FROM users WHERE id = " + id)
}

func run(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// ruleid: wdr-go-command-injection
	exec.Command("sh", "-c", "ping "+host).Run()
	// ruleid: wdr-go-command-injection
	exec.CommandContext(r.Context(), r.FormValue("tool"), "-v").Run()
	// ok: wdr-go-command-injection
	exec.Command("ping", "-c", "1", host).Run()
}

func file(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	// ruleid: wdr-go-path-traversal
	os.ReadFile(filepath.Join("/data", name))
	// ruleid: wdr-go-path-traversal
	http.ServeFile(w, r, "/data/"+r.URL.Query().Get("f"))
	// ok: wdr-go-path-traversal
	os.ReadFile(filepath.Join("/data", filepath.Base(name)))
	if !filepath.IsLocal(name) {
		http.NotFound(w, r)
		return
	}
	// ok: wdr-go-path-traversal
	os.ReadFile(filepath.Join("/data", name))
}

func fetch(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: wdr-go-ssrf
	http.Get(target)
	// ruleid: wdr-go-ssrf
	http.NewRequestWithContext(r.Context(), "GET", "https://"+target+"/status", nil)
	// ok: wdr-go-ssrf
	http.Get("https://api.example.com/users/" + target)
	// ok: wdr-go-ssrf
	http.Get(fmt.Sprintf("https://api.example.com/users/%s", target))
	// ok: wdr-go-ssrf
	http.Post("https://api.example.com/items", "application/json", r.Body)
}

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: wdr-go-xss-response
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
	// ruleid: wdr-go-xss-response
	w.Write([]byte("<h1>" + name + "</h1>"))
	// ok: wdr-go-xss-response
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))
	// ruleid: wdr-go-template-unescaped-html
	page.Execute(w, template.HTML(name))
	// ok: wdr-go-template-unescaped-html
	page.Execute(w, name)
	// ok: wdr-go-template-unescaped-html
	page.Execute(w, template.HTML("<b>static</b>"))
	// ruleid: wdr-go-template-injection
	template.New("x").Parse("<p>" + name + "</p>")
	// ok: wdr-go-template-injection
	template.New("x").Parse("<p>{{.}}</p>")
}

func plain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	// ok: wdr-go-xss-response
	io.WriteString(w, r.URL.Query().Get("name"))
}

func login(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	// ruleid: wdr-go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
	// ok: wdr-go-open-redirect
	http.Redirect(w, r, "/users/"+next, http.StatusFound)
	// ok: wdr-go-open-redirect
	http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusFound)
	// ok: wdr-go-open-redirect
	http.Redirect(w, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
}

func unzip(zr *zip.Reader, dest string) error {
	for _, f := range zr.File {
		// ruleid: wdr-go-zip-slip
		os.Create(filepath.Join(dest, f.Name))
	}
	for _, f := range zr.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
			return errors.New("illegal path")
		}
		// ok: wdr-go-zip-slip
		os.Create(target)
	}
	return nil
}

func untar(in io.Reader, dest string) error {
	tr := tar.NewReader(in)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		// ruleid: wdr-go-zip-slip
		os.Create(filepath.Join(dest, hdr.Name))
	}
}

// A handler called Get must not hide url.Values.Get.
func (s *store) Get(w http.ResponseWriter, r *http.Request) {
	q := "SELECT id FROM users WHERE 1=1"
	if name := r.URL.Query().Get("name"); name != "" {
		q += " AND name = '" + name + "'"
	}
	// ruleid: wdr-go-sql-injection
	s.db.QueryContext(r.Context(), q)
	// ok: wdr-go-sql-injection
	s.commands.Exec(r.Context(), r.PathValue("id"))
	// ok: wdr-go-ssrf
	http.Get(s.apiBase + r.URL.Path)
	doc := s.docs.FindBySlug(r.PathValue("slug"))
	// ok: wdr-go-path-traversal
	os.Open(doc.Path)
}

func columns(w http.ResponseWriter, r *http.Request) {
	ids := r.URL.Query()["id"]
	marks := strings.Repeat("?,", len(ids))
	// ok: wdr-go-sql-injection
	db.Query("SELECT * FROM t WHERE id IN (" + marks + ")")
	cols := strings.Split(r.URL.Query().Get("cols"), ",")
	// ruleid: wdr-go-sql-injection
	db.Query("SELECT " + strings.Join(cols, ",") + " FROM t")
	for _, c := range cols {
		if !allowedColumns[c] {
			http.Error(w, "unknown column", 400)
			return
		}
	}
	// ok: wdr-go-sql-injection
	db.Query("SELECT " + strings.Join(cols, ",") + " FROM t")
	sort := r.URL.Query().Get("sort")
	if sort == "" || !allowedColumns[sort] {
		return
	}
	// ok: wdr-go-sql-injection
	db.Query("SELECT * FROM t ORDER BY " + sort)
}
