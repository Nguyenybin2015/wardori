package server

import (
	"context"
	"net/http"
	"sync"
	"time"
)

var errBusy = &apiError{code: http.StatusServiceUnavailable, msg: "the server is busy with another change, try again in a moment", retry: 5}

// slots limits how many things run at once per key, such as an organisation.
type slots struct {
	size int
	mu   sync.Mutex
	m    map[int64]chan struct{}
}

func newSlots(size int) *slots { return &slots{size: size, m: map[int64]chan struct{}{}} }

// acquire waits up to the given time for a slot. The caller must call release.
func (s *slots) acquire(ctx context.Context, key int64, wait time.Duration) (release func(), err error) {
	s.mu.Lock()
	ch := s.m[key]
	if ch == nil {
		ch = make(chan struct{}, s.size)
		s.m[key] = ch
	}
	s.mu.Unlock()
	release = func() { <-ch }
	select {
	case ch <- struct{}{}:
		return release, nil
	default:
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case ch <- struct{}{}:
		return release, nil
	case <-t.C:
		return nil, errBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
