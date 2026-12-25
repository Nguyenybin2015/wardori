package policy

import "testing"

func TestV26MatchGlobNormalization(t *testing.T) {
	for _, tt := range []struct {
		pattern, path string
		want          bool
	}{
		{"./", "a", true},
		{"./", "a/x", true},
		{"././a/*", "a/x", true},
		{"././a/*", "a/x/y", false},
		{"a/./b", "a/b", true},
		{"a/./b", "a/c", false},
		{"a//b", "a/b", true},
		{"a//b", "a/c", false},
	} {
		if got := MatchGlob(tt.pattern, tt.path); got != tt.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}
