package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// This file finds the repositories that a shell command commits or pushes in.
// It reads as much of the shell as that takes; it does not run or expand
// anything. What it cannot follow keeps the current directory checked, except
// for a directory that only the shell knows: a commit or push there is an error.

const maxShellDepth = 8

var (
	assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)
	// Words after which the command is a later word.
	commandWrappers = []string{"env", "sudo", "doas", "command", "builtin", "exec", "nohup", "time", "nice", "ionice",
		"timeout", "stdbuf", "setsid", "xargs", "if", "then", "elif", "else", "while", "until", "do", "!", "{"}
	posixShells = []string{"bash", "sh", "zsh", "dash", "ksh"}
)

type shellWord struct {
	text    string
	dynamic bool // holds something that only the shell knows
}

var errUnknownDir = errors.New("cannot tell which repository the command commits or pushes in; write the path out")

type gitFinder struct {
	dir   string // where the next command runs; "" when only the shell knows
	dirs  []string
	depth int
	err   error
}

// publishDirs returns the directories to check for a command that may commit
// or push and is run in cwd.
func publishDirs(command, cwd string, powershell bool) ([]string, error) {
	f := &gitFinder{dir: cwd}
	f.script([]rune(command), 0, 0, powershell)
	if f.err != nil {
		return nil, f.err
	}
	if len(f.dirs) == 0 {
		return []string{cwd}, nil
	}
	return f.dirs, nil
}

func (f *gitFinder) add(dir string) {
	if dir == "" {
		f.err = errors.Join(f.err, errUnknownDir)
		return
	}
	if !slices.Contains(f.dirs, dir) {
		f.dirs = append(f.dirs, dir)
	}
}

// child reads a script that runs in its own shell: a cd in it stays in it.
func (f *gitFinder) child(src []rune, i int, end rune, powershell bool) int {
	if f.depth >= maxShellDepth {
		f.add(f.dir)
		return len(src)
	}
	dir := f.dir
	f.depth++
	i = f.script(src, i, end, powershell)
	f.depth--
	f.dir = dir
	return i
}

// script reads commands from src[i:] up to an unmatched end, and returns the
// index after it.
func (f *gitFinder) script(src []rune, i int, end rune, powershell bool) int {
	escape := '\\'
	if powershell {
		escape = '`'
	}
	var (
		words    []shellWord
		word     strings.Builder
		inWord   bool
		dynamic  bool
		skip     bool // the next word is the target of a redirect
		heredoc  bool // the next word ends a here-document
		heredocs []string
		parens   []string // directories to go back to
	)
	endWord := func() {
		switch {
		case !inWord:
			return
		case heredoc:
			heredocs, heredoc = append(heredocs, word.String()), false
		case skip:
			skip = false
		default:
			words = append(words, shellWord{word.String(), dynamic})
		}
		word.Reset()
		inWord, dynamic = false, false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			f.command(words, powershell)
			words = nil
		}
		skip = false
	}
	put := func(r rune) {
		word.WriteRune(r)
		inWord = true
	}
	// substitution reads $(...) or `...` at src[i] and reports whether there was one.
	substitution := func() bool {
		switch {
		case src[i] == '$' && i+1 < len(src) && src[i+1] == '(':
			i = f.child(src, i+2, ')', powershell) - 1
		case src[i] == '`' && !powershell:
			j := i + 1
			for j < len(src) && src[j] != '`' {
				j++
			}
			f.child(src[i+1:j], 0, 0, powershell)
			i = j
		default:
			return false
		}
		put('$')
		dynamic = true
		return true
	}

	for ; i < len(src); i++ {
		r := src[i]
		if substitution() {
			continue
		}
		switch r {
		case escape:
			if i+1 < len(src) {
				i++
				if src[i] == '\r' && i+1 < len(src) && src[i+1] == '\n' {
					i++
				}
				if src[i] != '\n' {
					put(src[i])
				}
			}
		case '\'':
			inWord = true
			for i++; i < len(src) && src[i] != '\''; i++ {
				put(src[i])
			}
		case '"':
			inWord = true
			for i++; i < len(src) && src[i] != '"'; i++ {
				switch {
				case substitution():
				case src[i] == escape && i+1 < len(src) && strings.ContainsRune("\"$`\\\n", src[i+1]):
					i++
					if src[i] != '\n' {
						put(src[i])
					}
				default:
					dynamic = dynamic || src[i] == '$'
					put(src[i])
				}
			}
		case ' ', '\t', '\r':
			endWord()
		case '#':
			if inWord {
				put(r)
				continue
			}
			for i+1 < len(src) && src[i+1] != '\n' {
				i++
			}
		case '\n':
			endCommand()
			// The bodies of here-documents are data, not commands.
			for _, delimiter := range heredocs {
				for i+1 < len(src) {
					j := i + 1
					for j < len(src) && src[j] != '\n' {
						j++
					}
					line := strings.TrimSpace(string(src[i+1 : j]))
					i = j
					if line == delimiter {
						break
					}
				}
			}
			heredocs = nil
		case ';', '&', '|':
			endCommand()
		case '<', '>':
			if inWord && strings.Trim(word.String(), "0123456789") == "" {
				word.Reset()
				inWord = false
			}
			endWord()
			op := string(r)
			for i+1 < len(src) && strings.ContainsRune("<>&|-", src[i+1]) {
				i++
				op += string(src[i])
			}
			if op == "<<" || op == "<<-" {
				heredoc = true
			} else {
				skip = true
			}
		case '(':
			endCommand()
			parens = append(parens, f.dir)
		case ')':
			endCommand()
			if n := len(parens); n > 0 {
				f.dir, parens = parens[n-1], parens[:n-1]
			} else if end == ')' {
				return i + 1
			}
		default:
			dynamic = dynamic || strings.ContainsRune("$*?[", r)
			put(r)
		}
	}
	endCommand()
	return i
}

// programName is the name of a command without its path and extension.
func programName(s string) string {
	s = s[strings.LastIndexAny(s, `/\`)+1:]
	return strings.TrimSuffix(strings.ToLower(s), ".exe")
}

// command looks at one simple command.
func (f *gitFinder) command(words []shellWord, powershell bool) {
	var text []string
	for _, w := range words {
		text = append(text, w.text)
	}
	mentions := publishesCode(strings.Join(text, " "))

	env := map[string]shellWord{}
	i := 0
	for ; i < len(words) && assignment.MatchString(words[i].text); i++ {
		name, value, _ := strings.Cut(words[i].text, "=")
		env[name] = shellWord{value, words[i].dynamic}
	}
	dir := f.dir
	// Wrappers can be chained, and each one has its own options.
	wrapper := ""
loop:
	for ; i < len(words); i++ {
		w := words[i]
		p := programName(w.text)
		if wrapper == "" {
			if !slices.Contains(commandWrappers, p) {
				break
			}
			wrapper = p
			continue
		}
		if name, value, ok := strings.Cut(w.text, "="); ok && assignment.MatchString(w.text) {
			env[name] = shellWord{value, w.dynamic}
			continue
		}
		if target, ok := chdirTarget(wrapper, words[i:]); ok {
			if target.text == words[i].text {
				i++
				target = words[i]
			}
			next, err := resolvePath(dir, target)
			if err != nil {
				f.err = errors.Join(f.err, err)
				return
			}
			dir = next
			continue
		}
		switch {
		// "sudo -u git git commit": the first of the two is a user.
		case p == "git" && (i+1 == len(words) || programName(words[i+1].text) != "git"),
			p == "eval", p == "cmd", p == "pwsh", p == "powershell", changesDir(p), slices.Contains(posixShells, p):
			break loop
		case slices.Contains(commandWrappers, p):
			wrapper = p
		}
	}
	if i >= len(words) {
		if mentions {
			f.add(dir)
		}
		return
	}

	name, args := programName(words[i].text), words[i+1:]
	join := func(ws []shellWord) []rune {
		var s []string
		for _, w := range ws {
			s = append(s, w.text)
		}
		return []rune(strings.Join(s, " "))
	}
	// nested reads a script that another shell runs in dir.
	nested := func(script []rune, powershell bool) {
		back := f.dir
		f.dir = dir
		f.child(script, 0, 0, powershell)
		f.dir = back
	}
	switch {
	case changesDir(name):
		// A target that only the shell knows makes the directory unknown. One
		// that is not there leaves it as it is: such a cd fails.
		args = slices.DeleteFunc(slices.Clone(args), func(w shellWord) bool { return strings.HasPrefix(w.text, "-") })
		if slices.ContainsFunc(args, func(w shellWord) bool { return w.dynamic }) {
			f.dir = ""
		} else if len(args) == 1 {
			if next, err := resolvePath(f.dir, args[0]); err == nil {
				if st, err := os.Stat(next); err == nil && st.IsDir() {
					f.dir = next
				}
			}
		}
		return
	case slices.Contains(posixShells, name):
		for j, w := range args {
			if strings.HasPrefix(w.text, "-") && !strings.HasPrefix(w.text, "--") && strings.Contains(w.text, "c") {
				rest := args[j+1:]
				for len(rest) > 0 && strings.HasPrefix(rest[0].text, "-") {
					rest = rest[1:]
				}
				if len(rest) > 0 {
					nested([]rune(rest[0].text), false)
					return
				}
			}
		}
	case name == "pwsh" || name == "powershell" || name == "cmd":
		for j, w := range args {
			flag := strings.ToLower(w.text)
			if flag == "-c" || flag == "-command" || name == "cmd" && (flag == "/c" || flag == "//c") {
				nested(join(args[j+1:]), true)
				return
			}
		}
	case name == "eval": // runs in this shell
		if f.depth < maxShellDepth {
			f.depth++
			f.script(join(args), 0, 0, powershell)
			f.depth--
			return
		}
	case name == "git":
		if f.git(dir, args, env) {
			return
		}
	}
	if mentions {
		f.add(dir)
	}
}

func changesDir(name string) bool {
	return name == "cd" || name == "pushd" || name == "set-location"
}

// chdirTarget reads the option of env or sudo that moves the command. The
// result is words[0] itself when the directory is the word after it.
func chdirTarget(wrapper string, words []shellWord) (shellWord, bool) {
	short := map[string]string{"env": "-C", "sudo": "-D"}[wrapper]
	if short == "" {
		return shellWord{}, false
	}
	w := words[0]
	if w.text == short || w.text == "--chdir" {
		return w, len(words) > 1
	}
	for _, prefix := range []string{"--chdir=", short} {
		if value, ok := strings.CutPrefix(w.text, prefix); ok && value != "" {
			return shellWord{value, w.dynamic}, true
		}
	}
	return shellWord{}, false
}

// git adds the repository of a git commit or push, and reports whether the
// command was one.
func (f *gitFinder) git(dir string, args []shellWord, env map[string]shellWord) bool {
	gitDir, workTree := env["GIT_DIR"], env["GIT_WORK_TREE"]
	var changes []shellWord // -C
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i].text, "-"); i++ {
		flag, value, joined := strings.Cut(args[i].text, "=")
		v := shellWord{value, args[i].dynamic}
		switch flag {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace":
			if !joined && i+1 < len(args) {
				i++
				v = args[i]
			}
		}
		switch flag {
		case "-C":
			changes = append(changes, v)
		case "--git-dir":
			gitDir = v
		case "--work-tree":
			workTree = v
		}
	}
	if i >= len(args) || args[i].text != "commit" && args[i].text != "push" {
		return false
	}
	var err error
	for _, c := range changes {
		if dir, err = resolvePath(dir, c); err != nil {
			break
		}
	}
	switch {
	case err != nil:
	case workTree.text != "":
		dir, err = resolvePath(dir, workTree)
	case gitDir.text != "":
		if dir, err = resolvePath(dir, gitDir); err == nil {
			if filepath.Base(dir) != ".git" {
				err = fmt.Errorf("cannot tell which files --git-dir %s commits; use git -C <directory>", gitDir.text)
			}
			dir = filepath.Dir(dir)
		}
	}
	if err != nil {
		f.err = errors.Join(f.err, err)
		return true
	}
	f.add(dir)
	return true
}

// resolvePath is the directory that a shell argument names, seen from dir.
func resolvePath(dir string, w shellWord) (string, error) {
	if w.dynamic {
		return "", fmt.Errorf("cannot tell which repository %q is; write the path out", w.text)
	}
	p := w.text
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		p = home + p[1:]
	}
	if runtime.GOOS == "windows" {
		p = fromGitBashPath(p)
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	if dir == "" {
		return "", errUnknownDir
	}
	return filepath.Join(dir, p), nil
}

// fromGitBashPath undoes gitBashPath: Git Bash writes C:\ as /c/.
func fromGitBashPath(p string) string {
	if len(p) > 2 && p[0] == '/' && p[2] == '/' {
		return p[1:2] + ":" + p[2:]
	}
	return p
}
