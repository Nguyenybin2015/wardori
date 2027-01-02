package admit

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	cacheName   = "admit-cache.json"
	maxCache    = 16 << 20
	ttlKnown    = 24 * time.Hour
	ttlNotFound = 10 * time.Minute // it may be published at any moment
	ttlYoung    = time.Hour
)

type entry struct {
	Facts  facts     `json:"facts"`
	Stored time.Time `json:"stored"`
}

// cache keeps facts, not verdicts, so that policy and weights apply anew. It is
// an optimisation: a read or write problem only costs a lookup. Nothing that
// could not be checked is ever put in it.
type cache struct {
	mu      sync.Mutex
	entries map[string]entry
	dirty   bool
}

func cacheKey(e Ecosystem, name, version string) string {
	return string(e) + "/" + name + "@" + version
}

func cacheDir() (string, error) {
	if CacheDir != "" {
		return CacheDir, nil
	}
	dir, err := os.UserCacheDir()
	return filepath.Join(dir, "wardori", "admit"), err
}

func loadCache() *cache {
	c := &cache{entries: map[string]entry{}}
	dir, err := cacheDir()
	if err != nil {
		return c
	}
	f, err := os.Open(filepath.Join(dir, cacheName))
	if err != nil {
		return c
	}
	defer f.Close()
	var stored map[string]entry
	if data, err := io.ReadAll(io.LimitReader(f, maxCache)); err == nil && json.Unmarshal(data, &stored) == nil && stored != nil {
		c.entries = stored
	}
	return c
}

func (c *cache) get(key string, minAgeDays int) (facts, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return facts{}, false
	}
	ttl := ttlKnown
	switch first := e.Facts.FirstPublished; {
	case !e.Facts.Exists:
		ttl = ttlNotFound
	case !first.IsZero() && now().Sub(first) < time.Duration(minAgeDays)*24*time.Hour:
		ttl = ttlYoung
	}
	age := now().Sub(e.Stored)
	return e.Facts, age >= 0 && age < ttl
}

func (c *cache) put(key string, f facts) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = entry{f, now().UTC()}
	c.dirty = true
}

func (c *cache) save() {
	if !c.dirty {
		return
	}
	for k, e := range c.entries {
		if now().Sub(e.Stored) > ttlKnown {
			delete(c.entries, k)
		}
	}
	data, err := json.Marshal(c.entries)
	if err != nil || len(data) > maxCache {
		return
	}
	dir, err := cacheDir()
	if err != nil || os.MkdirAll(dir, 0o700) != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, cacheName+".*") // mode 0600
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil && cerr == nil {
		_ = os.Rename(tmp.Name(), filepath.Join(dir, cacheName))
	}
}
