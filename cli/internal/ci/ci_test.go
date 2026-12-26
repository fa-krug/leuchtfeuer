package ci

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

func envMap(m map[string]string) Env { return func(k string) string { return m[k] } }

func TestGitLabMergeRequest(t *testing.T) {
	m := Detect(context.Background(), t.TempDir(), envMap(map[string]string{
		"GITLAB_CI":                           "true",
		"CI_COMMIT_SHA":                       "1111111111111111111111111111111111111111",
		"CI_COMMIT_REF_NAME":                  "feature/x",
		"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "feature/x",
		"CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
		"CI_MERGE_REQUEST_DIFF_BASE_SHA":      "2222222222222222222222222222222222222222",
		"CI_MERGE_REQUEST_IID":                "17",
		"CI_PIPELINE_ID":                      "123456",
		"CI_PIPELINE_URL":                     "https://gitlab.example.com/g/p/-/pipelines/123456",
		"CI_DEFAULT_BRANCH":                   "main",
		"CI_PROJECT_URL":                      "https://gitlab.example.com/g/p",
	}))
	if m.Provider != GitLab || m.CommitSHA != "1111111111111111111111111111111111111111" || m.Branch != "feature/x" {
		t.Fatalf("%+v", m)
	}
	if *m.TargetBranch != "main" || *m.MergeBaseSHA != "2222222222222222222222222222222222222222" || *m.MRID != "17" || *m.PipelineID != "123456" {
		t.Fatalf("%+v", m)
	}
	if !m.IsMergeRequest() || m.IsDefaultBranch() {
		t.Fatal("MR pipeline expected")
	}
}

func TestGitLabDefaultBranch(t *testing.T) {
	m := Detect(context.Background(), t.TempDir(), envMap(map[string]string{
		"GITLAB_CI": "true", "CI_COMMIT_SHA": "abc", "CI_COMMIT_REF_NAME": "main", "CI_DEFAULT_BRANCH": "main", "CI_PIPELINE_ID": "9",
	}))
	if m.TargetBranch != nil || m.MRID != nil || m.MergeBaseSHA != nil || !m.IsDefaultBranch() {
		t.Fatalf("%+v", m)
	}
}

func TestGitHubPullRequest(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(ev, []byte(`{"number": 42, "pull_request": {"number": 42, "base": {"ref": "main"}}, "repository": {"default_branch": "main"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m := Detect(context.Background(), t.TempDir(), envMap(map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_SHA": "3333333333333333333333333333333333333333", "GITHUB_REF_NAME": "42/merge",
		"GITHUB_HEAD_REF": "feature/y", "GITHUB_BASE_REF": "main", "GITHUB_EVENT_PATH": ev, "GITHUB_RUN_ID": "987",
		"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/app",
	}))
	if m.Provider != GitHub || m.Branch != "feature/y" || *m.TargetBranch != "main" || *m.MRID != "42" || m.DefaultBranch != "main" {
		t.Fatalf("%+v", m)
	}
	if *m.PipelineURL != "https://github.com/acme/app/actions/runs/987" || *m.PipelineID != "987" {
		t.Fatalf("%+v", *m.PipelineURL)
	}
}

func TestGitHubPush(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "event.json")
	_ = os.WriteFile(ev, []byte(`{"ref": "refs/heads/main", "repository": {"default_branch": "main"}}`), 0o644)
	m := Detect(context.Background(), t.TempDir(), envMap(map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_SHA": "abc", "GITHUB_REF_NAME": "main", "GITHUB_EVENT_PATH": ev,
	}))
	if m.MRID != nil || m.TargetBranch != nil || !m.IsDefaultBranch() {
		t.Fatalf("%+v", m)
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestLocalGitFallbackAndChangedLines(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write := func(name, content string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.py", "1\n2\n3\n4\n5\n")
	write("gone.py", "x\n")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "init")
	git(t, dir, "checkout", "-qb", "feature")
	write("a.py", "1\nTWO\n3\n4\n5\n6\n7\n")
	write("src/new file.py", "a\nb\n")
	git(t, dir, "rm", "-q", "gone.py")
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-qm", "change")

	m := Detect(context.Background(), dir, envMap(map[string]string{}))
	if m.Provider != Local || m.Branch != "feature" || len(m.CommitSHA) != 40 || m.TargetBranch != nil {
		t.Fatalf("%+v", m)
	}
	g := Git{Dir: dir}
	mb := g.MergeBase(context.Background(), "main", false)
	if len(mb) != 40 {
		t.Fatalf("merge base %q", mb)
	}
	lines, err := g.ChangedLines(context.Background(), mb)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][][2]int{"a.py": {{2, 2}, {6, 7}}, "src/new file.py": {{1, 2}}}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("changed lines %v", lines)
	}
	if !g.IsRepo(context.Background()) || g.IsShallow(context.Background()) {
		t.Fatal("repo checks")
	}
}

func TestParseDiff(t *testing.T) {
	diff := `diff --git a/x.go b/x.go
--- a/x.go
+++ b/x.go
@@ -3 +3 @@ func a() {
-old
+new
@@ -10,0 +11,3 @@
+a
+b
+c
@@ -20,2 +23,0 @@
-gone
-gone
@@ -30 +14 @@
+adjacent
diff --git a/old.txt b/old.txt
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-x
diff --git "a/sp ace.txt" "b/sp ace.txt"
--- "a/sp ace.txt"
+++ "b/sp ace.txt"
@@ -0,0 +1 @@
+y
`
	got := ParseDiff(diff)
	want := map[string][][2]int{"x.go": {{3, 3}, {11, 14}}, "sp ace.txt": {{1, 1}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if stripCredentials("https://user:tok@gitlab.com/a/b.git") != "https://gitlab.com/a/b.git" {
		t.Fatal("credentials not stripped")
	}
}

func TestTrigger(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"explicit", map[string]string{"LEUCHTFEUER_TRIGGER": "schedule", "CI_PIPELINE_SOURCE": "push"}, TriggerSchedule},
		{"invalid explicit is ignored", map[string]string{"LEUCHTFEUER_TRIGGER": "nightly", "CI_PIPELINE_SOURCE": "schedule"}, TriggerSchedule},
		{"gitlab merge request", map[string]string{"CI_PIPELINE_SOURCE": "merge_request_event"}, TriggerMergeRequest},
		{"gitlab web", map[string]string{"CI_PIPELINE_SOURCE": "web"}, TriggerPush},
		{"github schedule", map[string]string{"GITHUB_EVENT_NAME": "schedule"}, TriggerSchedule},
		{"github pull request", map[string]string{"GITHUB_EVENT_NAME": "pull_request"}, TriggerMergeRequest},
		{"github manual run", map[string]string{"GITHUB_EVENT_NAME": "workflow_dispatch"}, TriggerSchedule},
		{"local", map[string]string{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Trigger(func(k string) string { return tt.env[k] }); got != tt.want {
				t.Fatalf("%q, want %q", got, tt.want)
			}
		})
	}
}
