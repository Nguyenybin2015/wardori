package reach

import (
	"context"
	"path"
	"regexp"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// pythonModules maps normalised PyPI names to import names where they differ.
// Other packages are matched by their own name, which can only miss an import.
var pythonModules = map[string][]string{
	"attrs":                         {"attr", "attrs"},
	"beautifulsoup4":                {"bs4"},
	"biopython":                     {"Bio"},
	"discord-py":                    {"discord"},
	"django-allauth":                {"allauth"},
	"django-cors-headers":           {"corsheaders"},
	"django-debug-toolbar":          {"debug_toolbar"},
	"django-filter":                 {"django_filters"},
	"djangorestframework":           {"rest_framework"},
	"djangorestframework-simplejwt": {"rest_framework_simplejwt"},
	"dnspython":                     {"dns"},
	"docker-py":                     {"docker"},
	"elasticsearch-dsl":             {"elasticsearch_dsl"},
	"faiss-cpu":                     {"faiss"},
	"gitpython":                     {"git"},
	"google-api-python-client":      {"googleapiclient", "apiclient"},
	"google-auth":                   {"google.auth", "google.oauth2"},
	"google-generativeai":           {"google.generativeai"},
	"grpcio":                        {"grpc"},
	"ipython":                       {"IPython"},
	"jinja2":                        {"jinja2"},
	"jupyter-core":                  {"jupyter_core"},
	"kafka-python":                  {"kafka"},
	"levenshtein":                   {"Levenshtein"},
	"markdown":                      {"markdown"},
	"markupsafe":                    {"markupsafe"},
	"msgpack-python":                {"msgpack"},
	"mysql-connector-python":        {"mysql.connector"},
	"mysqlclient":                   {"MySQLdb"},
	"opencv-contrib-python":         {"cv2"},
	"opencv-python":                 {"cv2"},
	"opencv-python-headless":        {"cv2"},
	"paho-mqtt":                     {"paho.mqtt"},
	"pillow":                        {"PIL"},
	"protobuf":                      {"google.protobuf"},
	"psycopg2-binary":               {"psycopg2"},
	"py-bcrypt":                     {"bcrypt"},
	"pycryptodome":                  {"Crypto"},
	"pycryptodomex":                 {"Cryptodome"},
	"pyjwt":                         {"jwt"},
	"pymupdf":                       {"fitz", "pymupdf"},
	"pynacl":                        {"nacl"},
	"pyopenssl":                     {"OpenSSL"},
	"pyserial":                      {"serial"},
	"python-dateutil":               {"dateutil"},
	"python-docx":                   {"docx"},
	"python-dotenv":                 {"dotenv"},
	"python-gnupg":                  {"gnupg"},
	"python-jose":                   {"jose"},
	"python-jwt":                    {"python_jwt"},
	"python-ldap":                   {"ldap"},
	"python-magic":                  {"magic"},
	"python-multipart":              {"multipart", "python_multipart"},
	"python-pptx":                   {"pptx"},
	"python-slugify":                {"slugify"},
	"python-socketio":               {"socketio"},
	"python-engineio":               {"engineio"},
	"pywin32":                       {"win32api", "win32con", "win32com", "win32file", "pythoncom"},
	"pyyaml":                        {"yaml"},
	"pyzmq":                         {"zmq"},
	"ruamel-yaml":                   {"ruamel.yaml"},
	"scikit-image":                  {"skimage"},
	"scikit-learn":                  {"sklearn"},
	"sentry-sdk":                    {"sentry_sdk"},
	"setuptools":                    {"setuptools", "pkg_resources"},
	"streamlit":                     {"streamlit"},
	"tensorflow-cpu":                {"tensorflow"},
	"tensorflow-gpu":                {"tensorflow"},
	"torch":                         {"torch"},
	"typing-extensions":             {"typing_extensions"},
	"umap-learn":                    {"umap"},
	"websocket-client":              {"websocket"},
	"xgboost-cpu":                   {"xgboost"},
}

// pythonBackports share their name with a standard library module.
var pythonBackports = set("argparse asyncio configparser contextvars dataclasses distutils email enum " +
	"functools html http importlib ipaddress logging pathlib queue selectors ssl statistics tomllib " +
	"typing unittest uuid wsgiref xml zipfile zoneinfo")

var (
	pep503        = regexp.MustCompile(`[-_.]+`)
	pythonImport  = regexp.MustCompile(`^import\s+(.+)$`)
	pythonFrom    = regexp.MustCompile(`^from\s+([\w.]+)\s+import\s+(.+)$`)
	pythonDynamic = regexp.MustCompile(`\b(?:import_module|__import__)\(\s*["']([\w.]+)["']`)
	dottedName    = regexp.MustCompile(`^[^\W\d]\w*(\.[^\W\d]\w*)*$`)
)

func pythonNames(pkg string) []string {
	name := strings.ToLower(pep503.ReplaceAllString(pkg, "-"))
	if m, ok := pythonModules[name]; ok {
		return m
	}
	if pythonBackports[name] {
		return nil
	}
	if strings.HasPrefix(name, "google-cloud-") || strings.HasPrefix(name, "azure-") {
		return []string{strings.ReplaceAll(name, "-", ".")}
	}
	return []string{strings.ReplaceAll(name, "-", "_")}
}

// pythonFile has the names that a file uses, and its imports with their places.
type pythonFile struct{ uses, imports []model.Use }

// analyzePython only ever upgrades to "imported": distribution and module names
// are unrelated in Python, so a missing import proves nothing.
func analyzePython(ctx context.Context, t *tree, dirs map[string]bool, fs []*model.Finding) {
	imports := map[string]map[string]bool{} // file -> dotted names
	local := map[string]bool{}              // names of first-party modules and packages
	for _, name := range t.files {
		if ctx.Err() != nil {
			return
		}
		if !hasExt(name, ".py", ".pyi", ".pyx") {
			continue
		}
		if base := path.Base(name); base == "__init__.py" {
			local[path.Base(path.Dir(name))] = true
		} else {
			local[strings.TrimSuffix(base, path.Ext(base))] = true
		}
		if src := t.read(name); src != nil {
			imports[name] = pythonImports(string(src))
		}
	}
	perFile := map[string]pythonFile{}
	places := func(file string) pythonFile {
		p, done := perFile[file]
		if !done {
			p.uses, p.imports = pythonUses(file, string(t.read(file)))
			perFile[file] = p
		}
		return p
	}
	used := map[useKey][]model.Use{}
	for _, f := range fs {
		k := useKey{scopeOf(f), f.Package.Name}
		if _, done := used[k]; !done {
			used[k] = nil
			var all []model.Use
			for _, module := range pythonNames(f.Package.Name) {
				if top, _, _ := strings.Cut(module, "."); local[top] {
					continue // ambiguous: may be the repo's own module
				}
				for file, names := range imports {
					if ctx.Err() != nil {
						return
					}
					if !names[module] || !uses(dirs, k.scope, file) {
						continue
					}
					p := places(file)
					for _, u := range p.uses {
						if inModule(u.Name, module) {
							all = append(all, u)
						}
					}
					line := 0
					for _, u := range p.imports {
						if inModule(u.Name, module) {
							line = u.Line
							break
						}
					}
					all = append(all, model.Use{File: file, Line: line})
				}
			}
			if all != nil {
				used[k] = firstUses(all)
			}
		}
		if used[k] != nil {
			f.Reachability = model.ReachImported
			setUses(f, used[k], false)
		}
	}
}

// pythonImports returns every imported dotted name with all its prefixes.
func pythonImports(src string) map[string]bool {
	out := map[string]bool{}
	add := func(name string) {
		if !dottedName.MatchString(name) {
			return
		}
		for name != "" {
			out[name] = true
			name = name[:max(0, strings.LastIndexByte(name, '.'))]
		}
	}
	names := func(list string) []string {
		var out []string
		for item := range strings.SplitSeq(strings.Trim(list, "() \t"), ",") {
			if words := strings.Fields(item); len(words) > 0 {
				out = append(out, words[0])
			}
		}
		return out
	}
	for _, line := range pythonStatements(src) {
		if m := pythonImport.FindStringSubmatch(line); m != nil {
			for _, name := range names(m[1]) {
				add(name)
			}
		} else if m := pythonFrom.FindStringSubmatch(line); m != nil && !strings.HasPrefix(m[1], ".") {
			add(m[1])
			for _, name := range names(m[2]) {
				add(m[1] + "." + name)
			}
		}
		for _, m := range pythonDynamic.FindAllStringSubmatch(line, -1) {
			add(m[1])
		}
	}
	return out
}

// pythonStatements splits src into trimmed logical lines without comments and
// triple-quoted strings. Short strings are kept, so a ";" inside one is safe.
func pythonStatements(src string) []string {
	var (
		out   []string
		b     strings.Builder
		depth int
	)
	flush := func() {
		if s := strings.TrimSpace(b.String()); s != "" {
			out = append(out, s)
		}
		b.Reset()
	}
	for i := 0; i < len(src); i++ {
		switch c := src[i]; c {
		case '#':
			n := strings.IndexByte(src[i:], '\n')
			if n < 0 {
				flush()
				return out
			}
			i += n - 1
		case '"', '\'':
			quote := src[i : i+1]
			if strings.HasPrefix(src[i:], strings.Repeat(quote, 3)) {
				quote = strings.Repeat(quote, 3)
			}
			end := i + len(quote)
			for end < len(src) && !strings.HasPrefix(src[end:], quote) {
				if len(quote) == 1 && src[end] == '\n' {
					break
				}
				if src[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end, len(src))
			if len(quote) == 1 {
				b.WriteString(src[i:end])
				if end < len(src) && src[end] == '\n' {
					i = end - 1
					continue
				}
				b.WriteString(quote)
			} else {
				b.WriteString(`""`)
			}
			i = end + len(quote) - 1
		case '(', '[', '{':
			depth++
			b.WriteByte(c)
		case ')', ']', '}':
			depth = max(0, depth-1)
			b.WriteByte(c)
		case '\\':
			if i+1 < len(src) && src[i+1] == '\n' {
				i++
			}
			b.WriteByte(' ')
		case '\n':
			if depth > 0 {
				b.WriteByte(' ')
			} else {
				flush()
			}
		case ';':
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return out
}
