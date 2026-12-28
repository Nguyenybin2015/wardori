package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

func allowPrivateSlack() bool { return os.Getenv("WARDORI_ALLOW_PRIVATE_SLACK") == "1" }

var slackClient = newPublicClient("the Slack webhook", 10*time.Second, allowPrivateSlack)

// newPublicClient connects only to public addresses, unless allowPrivate. The
// address is checked when dialling, because a name can change after any earlier check.
func newPublicClient(what string, timeout time.Duration, allowPrivate func() bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || (!allowPrivate() && !publicAddr(ap.Addr())) {
				return errors.New(what + " is not on the public internet")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{ // no Proxy: it would dial past the address check
			DialContext:            dialer.DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  timeout,
			MaxResponseHeaderBytes: 64 << 10,
			MaxIdleConnsPerHost:    2,
			IdleConnTimeout:        time.Minute,
			ForceAttemptHTTP2:      true,
		},
	}
}

// notifySlack reports new critical and high findings in the background. It
// sends only counts and a link, so no vulnerability details leave the server.
func (s *server) notifySlack(res ingestResult) {
	c, h := res.urgent.Critical, res.urgent.High
	if s.cfg.SlackWebhook == "" || c+h == 0 {
		return
	}
	if s.notifySem != nil {
		select {
		case s.notifySem <- struct{}{}:
		default:
			s.log.Warn("slack notification dropped: too many in flight")
			return
		}
	}
	text := fmt.Sprintf("Wardori: %d new critical and %d new high findings. %s", c, h, res.URL)
	s.notify.Go(func() {
		if s.notifySem != nil {
			defer func() { <-s.notifySem }()
		}
		if err := postSlack(s.cfg.SlackWebhook, text); err != nil {
			s.log.Error("slack notification failed", "err", err)
		}
	})
}

func postSlack(webhook, text string) error {
	u, err := url.Parse(strings.TrimSpace(webhook))
	allowPrivate := allowPrivateSlack()
	switch {
	case err != nil || u.Host == "" || u.User != nil:
		return errors.New("invalid webhook URL")
	case !allowPrivate && u.Scheme != "https":
		return errors.New("invalid webhook URL: only https:// is supported")
	case u.Scheme != "http" && u.Scheme != "https":
		return errors.New("invalid webhook URL")
	}
	if err := validateHost(u, allowPrivate); err != nil {
		return errors.New("invalid webhook URL: " + err.Error())
	}
	body, _ := json.Marshal(map[string]string{"text": text})
	ctx, cancel := context.WithTimeout(context.Background(), slackClient.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := slackClient.Do(req)
	if err != nil {
		// The webhook URL is a secret, and url.Error would print it.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}
