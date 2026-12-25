package server

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var dist embed.FS

func distFS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	return sub
}

const noBuildPage = `<!DOCTYPE html>
<html lang="en"><meta charset="utf-8"><title>Wardori</title>
<h1>Wardori is running, but this binary has no dashboard</h1>
<p>The web app was not built before the binary was compiled. Build it in <code>web/</code>, then compile again.</p>
<p>The REST API under <code>/api/</code> works.</p></html>
`

// serveSPA serves static files, and index.html for every client-side route.
func serveSPA(files fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if st, err := fs.Stat(files, name); err == nil && st.Mode().IsRegular() && name != "index.html" && !strings.HasPrefix(name, ".") {
			if strings.HasPrefix(name, "assets/") { // names contain a content hash
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			http.ServeFileFS(w, r, files, name)
			return
		}
		if strings.HasPrefix(name, "assets/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		index, err := fs.ReadFile(files, "index.html")
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			index = []byte(noBuildPage)
		}
		w.Write(index)
	}
}
