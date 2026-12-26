package fix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"golang.org/x/mod/modfile"
)

// goEnv keeps the go command on the installed toolchain, away from go.work and
// vendor directories, and from running git in the scanned repository.
var goEnv = []string{"GOFLAGS=-mod=mod -buildvcs=false", "GOTOOLCHAIN=local", "GOWORK=off", "CGO_ENABLED=0"}

func applyGo(ctx context.Context, dir, file string, ups []Upgrade) (changed []string, err error) {
	sum := path.Join(path.Dir(file), "go.sum")
	if exists(dir, path.Join(path.Dir(file), "vendor", "modules.txt")) {
		return nil, errors.New("module has a vendor directory; run go get and go mod vendor by hand")
	}
	modPath, err := resolvePath(dir, file)
	if err != nil {
		return nil, err
	}
	modInfo, err := os.Lstat(modPath)
	if err != nil {
		return nil, err
	}
	modMode := modInfo.Mode().Perm()
	oldMod, err := readFile(dir, file)
	if err != nil {
		return nil, err
	}
	oldSum, err := readFile(dir, sum)
	hadSum := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	sumMode := fs.FileMode(0o644)
	if hadSum {
		if sumInfo, statErr := os.Lstat(filepath.Join(filepath.Dir(modPath), "go.sum")); statErr == nil {
			sumMode = sumInfo.Mode().Perm()
		}
	}
	mod, err := modfile.Parse(file, oldMod, nil)
	if err != nil {
		return nil, err
	}

	required := make(map[string]version, len(mod.Require))
	for _, req := range mod.Require {
		if v, ok := parseVersion("go", req.Mod.Version); ok {
			if prev, exists := required[req.Mod.Path]; !exists || v.compare(prev) > 0 {
				required[req.Mod.Path] = v
			}
		}
	}

	args := []string{"get"}
	for _, u := range ups {
		for _, r := range mod.Replace {
			if r.Old.Path == u.Name || r.New.Path == u.Name {
				return nil, fmt.Errorf("%s has a replace directive", u.Name)
			}
		}
		query, ok := goQuery(u)
		if !ok {
			return nil, fmt.Errorf("invalid module %q", u.Name)
		}
		cur, ok := required[u.Name]
		if !ok {
			return nil, fmt.Errorf("%s is not required in %s", u.Name, file)
		}
		to, ok := parseVersion("go", u.To)
		if !ok || cur.compare(to) >= 0 {
			return nil, fmt.Errorf("%s is already at %s (>= %s)", u.Name, cur.sem, u.To)
		}
		args = append(args, query)
	}

	modDir := filepath.Dir(modPath)
	sumPath := filepath.Join(modDir, "go.sum")
	defer func() {
		if err == nil {
			return
		}
		changed = nil
		err = errors.Join(err, writeFileAtomic(modPath, oldMod, modMode))
		if hadSum {
			err = errors.Join(err, writeFileAtomic(sumPath, oldSum, sumMode))
		} else if rmErr := os.Remove(sumPath); !errors.Is(rmErr, fs.ErrNotExist) {
			err = errors.Join(err, rmErr)
		}
	}()

	if _, err := run(ctx, modDir, goEnv, "go", args...); err != nil {
		return nil, err
	}
	// Loading all packages records the checksums of modules that go get raised
	// along the way; without them the next build would fail.
	if _, err := run(ctx, modDir, goEnv, "go", "list", "-e", "-deps", "-test", "./..."); err != nil {
		return nil, err
	}
	if err := verifyGo(ctx, modDir, ups); err != nil {
		return nil, err
	}

	newMod, err := os.ReadFile(modPath)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(oldMod, newMod) {
		changed = append(changed, file)
	}
	newSum, err := os.ReadFile(sumPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if !bytes.Equal(oldSum, newSum) {
		changed = append(changed, sum)
	}
	return changed, nil
}

func verifyGo(ctx context.Context, modDir string, ups []Upgrade) error {
	args := []string{"list", "-m", "-json", "--"}
	for _, u := range ups {
		args = append(args, u.Name)
	}
	out, err := run(ctx, modDir, goEnv, "go", args...)
	if err != nil {
		return err
	}
	selected := map[string]string{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var m struct{ Path, Version string }
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		selected[m.Path] = m.Version
	}
	for _, u := range ups {
		got, ok := parseVersion("go", selected[u.Name])
		want, _ := parseVersion("go", u.To)
		if !ok || got.compare(want) < 0 {
			return fmt.Errorf("go selected %s %q after the upgrade", u.Name, selected[u.Name])
		}
	}
	return nil
}
