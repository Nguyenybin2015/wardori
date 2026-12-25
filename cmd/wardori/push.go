package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

type pusher struct{ endpoint, token string }

type pushResult struct {
	New   int    `json:"new"`
	Fixed int    `json:"fixed"`
	Open  int    `json:"open"`
	URL   string `json:"url"`
}

func newPusher() (*pusher, error) {
	base, token := os.Getenv("WARDORI_URL"), os.Getenv("WARDORI_TOKEN")
	if base == "" || token == "" {
		return nil, errors.New("--push needs WARDORI_URL and WARDORI_TOKEN")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, errors.New("WARDORI_URL is not a valid URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (isLoopback(u.Hostname()) || os.Getenv("WARDORI_ALLOW_HTTP") == "1")) {
		return nil, errors.New("WARDORI_URL must use https (set WARDORI_ALLOW_HTTP=1 to send the token unencrypted)")
	}
	return &pusher{strings.TrimRight(base, "/") + "/api/ingest", token}, nil
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// maxPushTries and maxRetryWait bound how long a busy server is waited for.
const (
	maxPushTries = 6
	maxRetryWait = 30 * time.Second
)

func (p *pusher) send(ctx context.Context, r *model.Report) (*pushResult, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	for try := 1; ; try++ {
		res, wait, err := p.post(ctx, body)
		if wait == 0 || try == maxPushTries {
			return res, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// post returns a wait above zero when the server is busy and asks to retry.
// Sending the same report twice is harmless.
func (p *pusher) post(ctx context.Context, body []byte) (res *pushResult, wait time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout:       6 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode/100 != 2 {
		if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
			seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			wait = min(max(time.Duration(seconds)*time.Second, time.Second), maxRetryWait)
		}
		var e struct{ Error string }
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return nil, wait, fmt.Errorf("%s: %s", resp.Status, e.Error)
		}
		return nil, wait, errors.New(resp.Status)
	}
	res = &pushResult{}
	return res, 0, json.Unmarshal(data, res)
}
