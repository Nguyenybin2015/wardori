package engine

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

func TestV5ReviewMergeCrossScannerOverlap(t *testing.T) {
	e := sca("osv-scanner", "CVE-1", "p", "0.1.7", "CVE-2")
	b := sca("trivy", "CVE-2", "p", "0.1.7")
	a := sca("trivy", "CVE-1", "p", "0.1.7")
	d := sca("osv-scanner", "CVE-2", "p", "0.1.7")

	out := Merge([]model.Finding{e, b, a, d})
	if len(out) != 2 {
		t.Fatalf("Merge([e, b, a, d]) returned %d findings, want 2: %+v", len(out), out)
	}

	var ids []string
	for _, f := range out {
		ids = append(ids, f.RuleID)
	}
	slices.Sort(ids)
	if !reflect.DeepEqual(ids, []string{"CVE-1", "CVE-2"}) {
		t.Fatalf("rule IDs = %v, want [CVE-1 CVE-2]", ids)
	}

	for _, tc := range []struct {
		ignoreID string
		wantOpen string
	}{
		{ignoreID: "CVE-1", wantOpen: "CVE-2"},
		{ignoreID: "CVE-2", wantOpen: "CVE-1"},
	} {
		t.Run("ignore "+tc.ignoreID, func(t *testing.T) {
			pol := &policy.Policy{Ignore: []policy.IgnoreRule{{ID: tc.ignoreID, Reason: "r"}}}
			applied := pol.Apply(out, nil, time.Now())
			ignored, open := 0, 0
			for _, f := range applied {
				if f.Ignored {
					ignored++
					if f.RuleID != tc.ignoreID {
						t.Errorf("unexpected ignored finding: %s (aliases=%v)", f.RuleID, f.Aliases)
					}
				} else {
					open++
					if f.RuleID != tc.wantOpen {
						t.Errorf("unexpected open finding: %s (aliases=%v)", f.RuleID, f.Aliases)
					}
				}
			}
			if ignored != 1 || open != 1 {
				t.Errorf("ignore %s: ignored=%d open=%d, want 1 and 1", tc.ignoreID, ignored, open)
			}
		})
	}
}
