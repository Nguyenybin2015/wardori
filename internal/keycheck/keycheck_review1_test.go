package keycheck

import (
	"testing"
)

// A block of the caller's address or country says nothing about the key.
func TestForbiddenForTheCaller(t *testing.T) {
	for _, rule := range []string{"openai-api-key", "gitlab-pat", "stripe-access-token"} {
		for body, status := range map[string]string{
			"<!DOCTYPE html><title>Access denied</title>": "",
			`{"error":{"code":"unsupported_country_region_territory","message":"Country, region, or territory not supported"}}`: "",
			`{"error":{"message":"Your IP address is not allowed"}}`:                                                            "",
			`{"error":"insufficient_scope","scope":"api read_api"}`:                                                             Active,
			`{"error":{"message":"You have insufficient permissions for this operation. Missing scopes: api.model.read"}}`:      Active,
		} {
			got, failed := checkOne(t, always(403, body), Key{rule, "k_1"})
			want(t, rule+" "+body, got, failed, status)
		}
	}
}

func TestGitHubUserTokenOfAnApp(t *testing.T) {
	n := always(200, "{}")
	checkOne(t, n, Key{"github-app-token", "ghu_1"})
	if len(n.sent) != 1 || n.sent[0].URL.String() != "https://api.github.com/user" {
		t.Errorf("%v", n.sent)
	}
}
