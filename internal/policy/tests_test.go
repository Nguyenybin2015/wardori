package policy

import (
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestFailOnTests(t *testing.T) {
	fs := []model.Finding{
		{RuleID: "test", Kind: model.KindCode, Severity: model.Critical, Test: true},
		{RuleID: "shipped", Kind: model.KindCode, Severity: model.High},
		{RuleID: "secret", Kind: model.KindSecret, Severity: model.High},
	}
	if v := Default().Violations(fs); len(v) != 2 || v[0].RuleID != "shipped" || v[1].RuleID != "secret" {
		t.Errorf("default: %+v", v)
	}
	if v := (&Policy{FailOn: model.High, FailOnTests: true}).Violations(fs); len(v) != 3 {
		t.Errorf("fail_on_tests: %+v", v)
	}
}
