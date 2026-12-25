package server

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const maxLimiterKeys = 100_000

type window struct {
	n     int
	reset time.Time
}

// limiter counts attempts per key in fixed windows.
type limiter struct {
	mu     sync.Mutex
	period time.Duration
	m      map[string]*window
	sweep  time.Time
}

func newLimiter(period time.Duration) *limiter {
	return &limiter{period: period, m: map[string]*window{}}
}

// allow counts an attempt and reports whether key is still within max.
func (l *limiter) allow(key string, max int) bool { return l.count(key, max) <= max }

// count counts an attempt, up to one more than max, and returns the number so far.
func (l *limiter) count(key string, max int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.After(l.sweep) {
		for k, w := range l.m {
			if now.After(w.reset) {
				delete(l.m, k)
			}
		}
		l.sweep = now.Add(time.Minute)
	}
	w := l.m[key]
	if w == nil || now.After(w.reset) {
		if w == nil && len(l.m) >= maxLimiterKeys {
			for k := range l.m { // forgetting some counter beats growing or refusing everybody
				delete(l.m, k)
				break
			}
		}
		w = &window{reset: now.Add(l.period)}
		l.m[key] = w
	}
	if w.n <= max {
		w.n++
	}
	return w.n
}

// forgive takes back one attempt, after it turned out to be a success.
func (l *limiter) forgive(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w := l.m[key]; w != nil && w.n > 0 {
		w.n--
	}
}

func parseProxies(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range list {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy %q: want an address or CIDR", v)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Addr().Is4In6() {
			return nil, errors.New("trusted proxies must be plain IPv4 or IPv6 addresses")
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// origin is where a request comes from, for rate limits and the audit log.
type origin struct {
	ip string
	// shared means that the address may stand for many users: it is that of a
	// local peer, which is probably a proxy that was not declared as trusted.
	shared bool
}

func (c origin) limit(n int) int {
	if c.shared {
		return n * 5
	}
	return n
}

func (s *server) origin(r *http.Request) origin {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return origin{r.RemoteAddr, false}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return origin{host, false}
	}
	ip = ip.Unmap().WithZone("")
	trusted := func(ip netip.Addr) bool {
		for _, p := range s.proxies {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	c := origin{}
	if hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ","); trusted(ip) {
		// Each proxy appends its peer, so the client is the last hop that is not a trusted proxy.
		for i := len(hops) - 1; i >= 0 && trusted(ip); i-- {
			next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			ip = next.Unmap().WithZone("")
		}
	} else {
		c.shared = ip.IsLoopback() || ip.IsPrivate()
		if r.Header.Get("X-Forwarded-For") != "" {
			s.proxyWarning.Do(func() {
				s.log.Warn("X-Forwarded-For from an untrusted address is ignored, so all users behind it share one rate limit; "+
					"if it is your reverse proxy, add it to WARDORI_TRUSTED_PROXIES", "peer", ip.String())
			})
		}
	}
	if c.ip = ip.String(); ip.Is6() { // one customer usually owns a whole /64
		p, _ := ip.Prefix(64)
		c.ip = p.String()
	}
	return c
}
