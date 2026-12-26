package policy

import (
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV16PolicyApplySetsIgnoreUntil(t *testing.T) {
	f := model.Finding{
		Fingerprint: "fp1",
		Kind:        model.KindSCA,
		RuleID:      "CVE-1",
		Severity:    model.High,
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	t.Run("with_expires", func(t *testing.T) {
		p := Default()
		p.Ignore = []IgnoreRule{{ID: "CVE-1", Reason: "wait", Expires: "2026-12-25"}}
		out := p.Apply([]model.Finding{f}, nil, now)
		if len(out) != 1 {
			t.Fatalf("len(out) = %d, want 1", len(out))
		}
		if !out[0].Ignored {
			t.Fatalf("out[0].Ignored = false, want true")
		}
		want := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
		if out[0].IgnoreUntil == nil || !out[0].IgnoreUntil.Equal(want) {
			t.Errorf("out[0].IgnoreUntil = %v, want %v", out[0].IgnoreUntil, want)
		}
	})

	t.Run("without_expires", func(t *testing.T) {
		p := Default()
		p.Ignore = []IgnoreRule{{ID: "CVE-1", Reason: "wait"}}
		out := p.Apply([]model.Finding{f}, nil, now)
		if len(out) != 1 {
			t.Fatalf("len(out) = %d, want 1", len(out))
		}
		if !out[0].Ignored {
			t.Fatalf("out[0].Ignored = false, want true")
		}
		if out[0].IgnoreUntil != nil {
			t.Errorf("out[0].IgnoreUntil = %v, want nil", out[0].IgnoreUntil)
		}
	})
}
