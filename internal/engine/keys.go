package engine

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/keycheck"
	"github.com/Nguyenybin2015/wardori/internal/model"
)

// checkKeys records for the secrets in fs whether they still work. secrets has
// the text of each by its hash.
func checkKeys(ctx context.Context, client *http.Client, fs []model.Finding, secrets map[[32]byte]string) error {
	var keys []keycheck.Key
	var of []*model.Finding
	for i := range fs {
		if f := &fs[i]; f.Kind == model.KindSecret && keycheck.Supported(f.RuleID) {
			keys = append(keys, keycheck.Key{Rule: f.RuleID, Secret: secrets[f.SecretSum]})
			of = append(of, f)
		}
	}
	results, failed := keycheck.Check(ctx, client, keys)
	now := time.Now().UTC().Truncate(time.Second)
	for i, res := range results {
		if res.Status != "" {
			of[i].KeyCheck = &model.KeyCheck{Status: res.Status, Host: res.Host, At: now}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d key(s) could not be checked", failed)
	}
	return nil
}
