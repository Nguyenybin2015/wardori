package forge

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errLocked = errors.New("locked")

// lockRepo waits for the other runs on this machine that work on repo, so that
// two of them cannot both pass the weekly quota check. It fails closed when no
// lock can be taken.
//
// The weekly limit is therefore enforced per host and user cache: runs on other
// machines, or with another cache directory, do not see this lock and can pass
// the check at the same time. Only the forge's pull request list, read to the
// end or refused, bounds them; a strict limit across hosts would need a central
// coordinator.
func lockRepo(ctx context.Context, repo Repo) (unlock func(), err error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, fmt.Errorf("lock the repository: %w", err)
	}
	dir := filepath.Join(cache, "wardori", "locks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("lock the repository: %w", err)
	}
	name := filepath.Join(dir, shortHash([]string{strings.ToLower(repo.Host + "/" + repo.Owner + "/" + repo.Name)})+".lock")
	for {
		unlock, err := tryLock(name)
		if !errors.Is(err, errLocked) {
			if err != nil {
				err = fmt.Errorf("lock the repository: %w", err)
			}
			return unlock, err
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("wait for another wardori run on this repository: %w", ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}
