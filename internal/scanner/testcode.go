package scanner

import (
	"path"
	"slices"
	"strings"
)

// Names that mark test code by the conventions of a language or test runner.
// Vaguer ones, such as "integration" or "spec", are also used for shipped
// code, whose findings must keep failing the build.
var (
	testDirs  = []string{"test", "tests", "__tests__", "testdata", "__mocks__", "fixtures", "e2e"}
	testFiles = []string{
		"*_test.go", "test_*.py", "*_test.py", "conftest.py", "*_test.rb", "*_spec.rb",
		"*.test.js", "*.test.jsx", "*.test.ts", "*.test.tsx", "*.test.mjs", "*.test.cjs", "*.test.mts", "*.test.cts",
		"*.spec.js", "*.spec.jsx", "*.spec.ts", "*.spec.tsx", "*.spec.mjs", "*.spec.cjs", "*.spec.mts", "*.spec.cts",
	}
)

// IsTestPath reports whether file, relative to the scan target, is test code.
func IsTestPath(file string) bool {
	dir, base := path.Split(file)
	for part := range strings.SplitSeq(dir, "/") {
		if slices.Contains(testDirs, part) {
			return true
		}
	}
	return slices.ContainsFunc(testFiles, func(glob string) bool { ok, _ := path.Match(glob, base); return ok })
}

// testExcludes are the opengrep flags that skip what IsTestPath matches.
func testExcludes() []string {
	var args []string
	for _, dir := range testDirs {
		args = append(args, "--exclude="+dir+"/")
	}
	for _, glob := range testFiles {
		args = append(args, "--exclude="+glob)
	}
	return args
}
