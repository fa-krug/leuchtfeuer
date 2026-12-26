package normalize

// TestPatterns recognize test files by name: test directories and the naming conventions of
// pytest, Go, Jest/Vitest/Mocha and RSpec.
var TestPatterns = []string{
	"**/test/**", "**/tests/**", "**/__tests__/**", "**/spec/**",
	"**/test_*.py", "**/*_test.py", "**/conftest.py",
	"**/*_test.go",
	"**/*.test.*", "**/*.spec.*", "**/*_spec.rb",
}

// TestFileRules are the rules (by tool) whose results are dropped in test files: what they flag is
// the way tests are written there. Bandit's B101 and Ruff's S101 report every assert, which
// Python's optimized mode would strip; in a test the assert is the test framework's API.
var TestFileRules = map[string]map[string]bool{
	"bandit": {"B101": true},
	"ruff":   {"S101": true},
}

// IsTestFile reports whether a repository-relative path is a test file (TestPatterns).
func IsTestFile(uri string) bool {
	return Excluded(uri, TestPatterns)
}

// testOnly reports whether a result is one of TestFileRules in a test file.
func (n *normalizer) testOnly(ruleID, uri string) bool {
	return TestFileRules[n.opts.Tool][ruleID] && IsTestFile(uri)
}
