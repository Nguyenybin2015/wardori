package server

// Test of docs/specs/feature-flags-existing.md, G13b, after its review.

import (
	"fmt"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestG13bFailedScannerKeepsPackages(t *testing.T) {
	t.Parallel()
	for scanner, kind := range map[string]model.Kind{"osv-scanner": model.KindSCA, "grype": model.KindContainer} {
		t.Run(scanner, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			c := e.login("acme", "a@example.com", "admin")
			tok := c.newToken()
			path := fmt.Sprintf("/api/projects/%d/packages", tok.push(testReport()).ProjectID)

			r := testReport()
			r.Scanners = []model.ScannerRun{
				{Name: "trivy", Status: "ok", Kinds: []model.Kind{kind, model.KindLicense}},
				{Name: scanner, Status: "error", Error: "boom", Kinds: []model.Kind{kind}},
			}
			r.Packages = []model.Package{{Name: "express", Version: "4.0.0", Ecosystem: "npm"}}
			tok.push(r)

			var pk page[model.Package]
			c.do("GET", path, nil, 200, &pk)
			if len(pk.Items) != 1 || pk.Items[0].Name != "lodash" {
				t.Errorf("packages %+v, want the earlier list with lodash", pk.Items)
			}
		})
	}
}
