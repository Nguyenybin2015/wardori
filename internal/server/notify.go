package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

var slackClient = &http.Client{Timeout: 10 * time.Second}

// notifySlack reports new critical and high findings in the background. It
// sends only counts and a link, so no vulnerability details leave the server.
func (s *server) notifySlack(res ingestResult) {
	c, h := res.urgent.Critical, res.urgent.High
	if s.cfg.SlackWebhook == "" || c+h == 0 {
		return
	}
	text := fmt.Sprintf("Wardori: %d new critical and %d new high findings. %s", c, h, res.URL)
	s.notify.Go(func() {
		if err := postSlack(s.cfg.SlackWebhook, text); err != nil {
			s.log.Error("slack notification failed", "err", err)
		}
	})
}

func postSlack(webhook, text string) error {
	body, _ := json.Marshal(map[string]string{"text": text})
	ctx, cancel := context.WithTimeout(context.Background(), slackClient.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(body))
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
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}
