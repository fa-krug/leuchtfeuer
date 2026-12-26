// Package ci detects the CI environment (GitLab CI, GitHub Actions or a local checkout) and
// computes Git metadata: commit, branches, merge base and changed lines.
package ci

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Providers.
const (
	GitLab = "gitlab"
	GitHub = "github"
	Local  = "local"
)

// Metadata describes the commit being scanned. Optional values are nil when unknown.
type Metadata struct {
	Provider      string  `json:"provider"`
	CommitSHA     string  `json:"commit_sha"`
	Branch        string  `json:"branch"`
	TargetBranch  *string `json:"target_branch"`
	MergeBaseSHA  *string `json:"merge_base_sha"`
	MRID          *string `json:"mr_id"`
	PipelineID    *string `json:"pipeline_id"`
	PipelineURL   *string `json:"pipeline_url"`
	DefaultBranch string  `json:"default_branch,omitempty"`
	RepositoryURL string  `json:"repository_url,omitempty"`
	// DiffBaseSHA is the commit the MR diff is computed against (GitLab provides it directly).
	DiffBaseSHA string `json:"-"`
}

// IsMergeRequest reports whether this is an MR/PR pipeline.
func (m *Metadata) IsMergeRequest() bool { return m.TargetBranch != nil && *m.TargetBranch != "" }

// IsDefaultBranch reports whether the scanned branch is the default branch.
func (m *Metadata) IsDefaultBranch() bool {
	return !m.IsMergeRequest() && m.DefaultBranch != "" && m.Branch == m.DefaultBranch
}

// Env abstracts environment lookup for tests.
type Env func(string) string

// Detect reads the CI environment and fills gaps from Git. root is the repository root.
func Detect(ctx context.Context, root string, env Env) *Metadata {
	if env == nil {
		env = os.Getenv
	}
	var m *Metadata
	switch {
	case env("GITLAB_CI") == "true" || env("CI_COMMIT_SHA") != "":
		m = fromGitLab(env)
	case env("GITHUB_ACTIONS") == "true" || env("GITHUB_SHA") != "":
		m = fromGitHub(env)
	default:
		m = &Metadata{Provider: Local}
	}
	g := Git{Dir: root}
	if m.CommitSHA == "" {
		m.CommitSHA, _ = g.Output(ctx, "rev-parse", "HEAD")
	}
	if m.Branch == "" {
		if b, err := g.Output(ctx, "rev-parse", "--abbrev-ref", "HEAD"); err == nil && b != "HEAD" {
			m.Branch = b
		}
	}
	if m.DefaultBranch == "" {
		if ref, err := g.Output(ctx, "symbolic-ref", "--short", "refs/remotes/origin/HEAD"); err == nil {
			m.DefaultBranch = strings.TrimPrefix(ref, "origin/")
		}
	}
	if m.RepositoryURL == "" {
		if u, err := g.Output(ctx, "config", "--get", "remote.origin.url"); err == nil {
			m.RepositoryURL = stripCredentials(u)
		}
	}
	if m.IsMergeRequest() {
		base := m.DiffBaseSHA
		if base == "" {
			base = g.MergeBase(ctx, *m.TargetBranch, m.Provider != Local)
		}
		if base != "" {
			m.MergeBaseSHA = &base
		}
	}
	return m
}

// EnvTrigger may name what started the pipeline (the generated GitLab schedule sets it).
const EnvTrigger = "LEUCHTFEUER_TRIGGER"

// Triggers.
const (
	TriggerPush         = "push"
	TriggerMergeRequest = "merge_request"
	TriggerSchedule     = "schedule"
)

// ValidTrigger reports whether t is push, merge_request or schedule.
func ValidTrigger(t string) bool {
	return t == TriggerPush || t == TriggerMergeRequest || t == TriggerSchedule
}

// Trigger names what started the pipeline: LEUCHTFEUER_TRIGGER, else GitLab's CI_PIPELINE_SOURCE or
// GitHub's GITHUB_EVENT_NAME (a manual workflow_dispatch counts as schedule); "" when unknown (a local run).
func Trigger(env Env) string {
	if env == nil {
		env = os.Getenv
	}
	if t := strings.TrimSpace(env(EnvTrigger)); ValidTrigger(t) {
		return t
	}
	switch env("CI_PIPELINE_SOURCE") {
	case "schedule":
		return TriggerSchedule
	case "merge_request_event", "external_pull_request_event":
		return TriggerMergeRequest
	case "":
	default:
		return TriggerPush
	}
	switch env("GITHUB_EVENT_NAME") {
	case "schedule", "workflow_dispatch": // a manual run runs like the scheduled one
		return TriggerSchedule
	case "pull_request", "pull_request_target":
		return TriggerMergeRequest
	case "":
	default:
		return TriggerPush
	}
	return ""
}

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func fromGitLab(env Env) *Metadata {
	m := &Metadata{
		Provider:      GitLab,
		CommitSHA:     env("CI_COMMIT_SHA"),
		Branch:        firstNonEmpty(env("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"), env("CI_COMMIT_BRANCH"), env("CI_COMMIT_REF_NAME")),
		TargetBranch:  ptr(env("CI_MERGE_REQUEST_TARGET_BRANCH_NAME")),
		MRID:          ptr(env("CI_MERGE_REQUEST_IID")),
		PipelineID:    ptr(env("CI_PIPELINE_ID")),
		PipelineURL:   ptr(env("CI_PIPELINE_URL")),
		DefaultBranch: env("CI_DEFAULT_BRANCH"),
		RepositoryURL: env("CI_PROJECT_URL"),
		DiffBaseSHA:   env("CI_MERGE_REQUEST_DIFF_BASE_SHA"),
	}
	if m.DiffBaseSHA != "" {
		m.MergeBaseSHA = ptr(m.DiffBaseSHA)
	}
	return m
}

func fromGitHub(env Env) *Metadata {
	m := &Metadata{
		Provider:     GitHub,
		CommitSHA:    env("GITHUB_SHA"),
		Branch:       firstNonEmpty(env("GITHUB_HEAD_REF"), env("GITHUB_REF_NAME")),
		TargetBranch: ptr(env("GITHUB_BASE_REF")),
		PipelineID:   ptr(env("GITHUB_RUN_ID")),
	}
	server, repo := env("GITHUB_SERVER_URL"), env("GITHUB_REPOSITORY")
	if server != "" && repo != "" {
		m.RepositoryURL = server + "/" + repo
		if id := env("GITHUB_RUN_ID"); id != "" {
			m.PipelineURL = ptr(fmt.Sprintf("%s/%s/actions/runs/%s", server, repo, id))
		}
	}
	if p := env("GITHUB_EVENT_PATH"); p != "" {
		if ev, err := readGitHubEvent(p); err == nil {
			if ev.number() > 0 {
				m.MRID = ptr(strconv.Itoa(ev.number()))
			}
			m.DefaultBranch = ev.Repository.DefaultBranch
			if m.TargetBranch == nil && ev.PullRequest != nil && ev.PullRequest.Base.Ref != "" {
				m.TargetBranch = ptr(ev.PullRequest.Base.Ref)
			}
		}
	}
	return m
}

type githubEvent struct {
	Number      int `json:"number"`
	PullRequest *struct {
		Number int `json:"number"`
		Base   struct {
			Ref string `json:"ref"`
		} `json:"base"`
	} `json:"pull_request"`
	Repository struct {
		DefaultBranch string `json:"default_branch"`
	} `json:"repository"`
}

func (e *githubEvent) number() int {
	if e.PullRequest != nil && e.PullRequest.Number > 0 {
		return e.PullRequest.Number
	}
	if e.PullRequest != nil {
		return e.Number
	}
	return 0
}

func readGitHubEvent(p string) (*githubEvent, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var ev githubEvent
	if err := json.Unmarshal(b, &ev); err != nil {
		return nil, err
	}
	return &ev, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

var credRe = regexp.MustCompile(`^(\w+://)[^@/]+@`)

func stripCredentials(u string) string { return credRe.ReplaceAllString(u, "$1") }

// Git runs git commands in Dir.
type Git struct {
	Dir string
}

// Output runs git and returns trimmed stdout.
func (g Git) Output(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = g.Dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// IsRepo reports whether Dir is inside a Git work tree.
func (g Git) IsRepo(ctx context.Context) bool {
	out, err := g.Output(ctx, "rev-parse", "--is-inside-work-tree")
	return err == nil && out == "true"
}

// IsShallow reports whether the clone is shallow.
func (g Git) IsShallow(ctx context.Context) bool {
	out, err := g.Output(ctx, "rev-parse", "--is-shallow-repository")
	return err == nil && out == "true"
}

// RemoteHeads lists the branches of the remote origin (git ls-remote --heads, with the credentials
// the CI checkout left), sorted as git prints them.
func (g Git) RemoteHeads(ctx context.Context) ([]string, error) {
	out, err := g.Output(ctx, "ls-remote", "--heads", "origin")
	if err != nil {
		return nil, err
	}
	var heads []string
	for _, line := range strings.Split(out, "\n") {
		_, ref, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if name, found := strings.CutPrefix(ref, "refs/heads/"); ok && found && name != "" {
			heads = append(heads, name)
		}
	}
	return heads, nil
}

// MergeBase returns the merge base of HEAD and the target branch, trying origin/<target> and
// <target>. With fetch=true (CI), a missing target ref is fetched once.
func (g Git) MergeBase(ctx context.Context, target string, fetch bool) string {
	try := func() string {
		for _, ref := range []string{"origin/" + target, target} {
			if mb, err := g.Output(ctx, "merge-base", "HEAD", ref); err == nil && mb != "" {
				return mb
			}
		}
		return ""
	}
	if mb := try(); mb != "" {
		return mb
	}
	if !fetch {
		return ""
	}
	_, _ = g.Output(ctx, "fetch", "--no-tags", "--quiet", "origin", "+refs/heads/"+target+":refs/remotes/origin/"+target)
	if mb := try(); mb != "" {
		return mb
	}
	if g.IsShallow(ctx) {
		_, _ = g.Output(ctx, "fetch", "--no-tags", "--quiet", "--deepen=500", "origin")
		return try()
	}
	return ""
}

// ChangedLines returns the added/modified line ranges per file between base and the work tree
// (`git diff -U0 <base>`), with paths relative to Dir.
func (g Git) ChangedLines(ctx context.Context, base string) (map[string][][2]int, error) {
	out, err := g.Output(ctx, "-c", "core.quotepath=off", "diff", "-U0", "--no-color", "--no-ext-diff", "--relative", base)
	if err != nil {
		return nil, err
	}
	return ParseDiff(out), nil
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@`)

// ParseDiff parses unified diff output with zero context into changed line ranges of the new
// files. Deleted files and pure deletions produce no ranges.
func ParseDiff(diff string) map[string][][2]int {
	out := map[string][][2]int{}
	var file string
	sc := bufio.NewScanner(strings.NewReader(diff))
	sc.Buffer(make([]byte, 1024*1024), 64*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "+++ "):
			p := strings.TrimRight(strings.TrimPrefix(line, "+++ "), "\t")
			if p == "/dev/null" {
				file = ""
				continue
			}
			p = strings.TrimPrefix(unquote(p), "b/")
			file = p
		case strings.HasPrefix(line, "@@ ") && file != "":
			m := hunkRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			start, _ := strconv.Atoi(m[1])
			count := 1
			if m[2] != "" {
				count, _ = strconv.Atoi(m[2])
			}
			if count == 0 {
				continue
			}
			out[file] = append(out[file], [2]int{start, start + count - 1})
		}
	}
	for f, r := range out {
		out[f] = mergeRanges(r)
	}
	return out
}

func unquote(p string) string {
	if strings.HasPrefix(p, `"`) {
		if s, err := strconv.Unquote(p); err == nil {
			return s
		}
	}
	return p
}

func mergeRanges(r [][2]int) [][2]int {
	sort.Slice(r, func(i, j int) bool { return r[i][0] < r[j][0] })
	var out [][2]int
	for _, x := range r {
		if n := len(out); n > 0 && x[0] <= out[n-1][1]+1 {
			if x[1] > out[n-1][1] {
				out[n-1][1] = x[1]
			}
			continue
		}
		out = append(out, x)
	}
	return out
}
