package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// Environment of `leuchtfeuer report-failure`.
const (
	EnvGitLabToken = "LEUCHTFEUER_GITLAB_TOKEN"
	EnvFailedJobs  = "LEUCHTFEUER_FAILED_JOBS"

	maxFailedJobs = 50
	maxCIFile     = 2_000_000
	// maxLogDownload bounds what is read of one job log (only its tail is kept).
	maxLogDownload = 64 << 20
)

type failureOpts struct {
	dir, ciFile string
	jobs        []string
	tail        int
	asJSON      bool
}

func newReportFailureCmd(g *globalOpts) *cobra.Command {
	o := &failureOpts{}
	cmd := &cobra.Command{
		Use:   "report-failure",
		Short: "Report a failed pipeline: its failed jobs with their log tails and the CI file",
		Long: `report-failure runs in the pipeline's last job when an earlier one failed. It collects the failed
jobs with the end of their logs and the committed CI file and sends them to the server, which diagnoses each job and raises pipeline_failed with a fix prompt
(a pipeline that only failed on the quality gate raises nothing here).

  GitHub Actions  jobs and logs from the Actions API with GITHUB_TOKEN (permissions: actions: read)
  GitLab CI       jobs and traces from the API with LEUCHTFEUER_GITLAB_TOKEN (read_api) when set;
                  else the failed jobs' names only (CI_JOB_TOKEN), or LEUCHTFEUER_FAILED_JOBS / --job;
                  jobs with allow_failure are sent too, marked (the server decides what counts)

Log tails are masked (tokens, keys, passwords, the values of secret-looking variables) and cut to
--tail bytes per job before they leave the runner.`,
		Example: `  leuchtfeuer report-failure
  leuchtfeuer report-failure --job build --job test`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return reportFailure(cmd.Context(), g, o) },
	}
	f := cmd.Flags()
	f.StringVarP(&o.dir, "dir", "C", ".", "repository root")
	f.StringVar(&o.ciFile, "ci-file", "", "the CI file (default: the running workflow, or CI_CONFIG_PATH / .gitlab-ci.yml)")
	f.StringArrayVar(&o.jobs, "job", nil, "a failed job's name when the CI API is not available (repeatable)")
	f.IntVar(&o.tail, "tail", 16<<10, "bytes of each job's log to send")
	addJSONFlag(cmd, &o.asJSON)
	return cmd
}

func reportFailure(ctx context.Context, g *globalOpts, o *failureOpts) error {
	root, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	cfg, cfgPath, err := loadConfig(root, "")
	if err != nil {
		g.logf("! %v (ignored)", err)
		cfg, cfgPath = nil, ""
	}
	s, err := g.ciServer(cfg, cfgPath)
	if err != nil {
		return err
	}
	base, token := s.URL, s.Token
	if base == "" || token == "" {
		return exitWith(ExitError, fmt.Errorf("%s and %s (the repository's CI token) must be set", upload.EnvURL, upload.EnvToken))
	}
	meta := ci.Detect(ctx, root, nil)
	if meta.Provider == ci.Local {
		return exitWith(ExitError, errors.New("report-failure runs in GitHub Actions or GitLab CI"))
	}
	f := &failureCollector{http: &http.Client{Timeout: 60 * time.Second, CheckRedirect: dropCredentialsOnRedirect},
		env: os.Getenv, tail: max(o.tail, 1024), logf: g.logf}
	var jobs []upload.FailedJob
	if meta.Provider == ci.GitHub {
		jobs, err = f.github(ctx)
	} else {
		jobs, err = f.gitlab(ctx)
	}
	if err != nil {
		g.logf("! %v", err)
	}
	if len(jobs) == 0 {
		jobs = namedJobs(append(o.jobs, splitList([]string{os.Getenv(EnvFailedJobs)})...), deref(meta.PipelineURL))
	}
	if len(jobs) == 0 {
		hint := "GITHUB_TOKEN with actions: read"
		if meta.Provider == ci.GitLab {
			hint = EnvGitLabToken
		}
		jobs = []upload.FailedJob{{Name: "pipeline", Status: "failed", URL: deref(meta.PipelineURL),
			LogTail: "The failed jobs are unknown: give report-failure " + hint + "."}}
	}
	if len(jobs) > maxFailedJobs {
		jobs = jobs[:maxFailedJobs]
	}
	mask := newMasker(os.Environ())
	for i := range jobs {
		jobs[i].LogTail = mask.apply(jobs[i].LogTail)
	}
	req := &upload.FailureRequest{System: meta.Provider, Branch: orDash(meta.Branch), PipelineID: meta.PipelineID,
		PipelineURL: meta.PipelineURL, Jobs: jobs, ScanReceived: scanReceived(root)}
	if shaPattern.MatchString(meta.CommitSHA) {
		req.CommitSHA = &meta.CommitSHA
	}
	if p := ciFilePath(o.ciFile, meta.Provider, os.Getenv); p != "" {
		if b, err := readCIFile(root, p); err == nil {
			s := mask.apply(string(b))
			req.CIPath, req.CIContent = &p, &s
		} else {
			g.logf("! CI file %s: %v", p, err)
		}
	}
	client, err := g.ciClient(base, token)
	if err != nil {
		return err
	}
	res, err := client.ReportFailure(ctx, req)
	if err != nil {
		return exitWith(ExitError, fmt.Errorf("report the failure: %w", err))
	}
	if o.asJSON {
		return printJSON(g.stdout, res)
	}
	for _, d := range res.Diagnosis {
		line := fmt.Sprintf("%s: %s", d.Name, orDash(d.Cause))
		if d.Detail != "" {
			line += " (" + oneLine(d.Detail, 120) + ")"
		}
		fmt.Fprintln(g.stdout, line)
	}
	if ids := upload.EventIDs(res.Events); len(ids) > 0 {
		fmt.Fprintf(g.stdout, "Reported to Leuchtfeuer: event %s (leuchtfeuer prompt <id> prints the fix prompt)\n", strings.Join(ids, ", "))
	} else {
		fmt.Fprintln(g.stdout, "Reported to Leuchtfeuer: no new problem.")
	}
	return nil
}

var shaPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

func namedJobs(names []string, pipelineURL string) []upload.FailedJob {
	var out []upload.FailedJob
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, upload.FailedJob{Name: clipString(n, 300), Status: "failed", URL: pipelineURL})
	}
	return out
}

// scanReceived reports whether this pipeline's `leuchtfeuer run` uploaded its scan (its report.json,
// when this job sees it).
func scanReceived(root string) bool {
	rep, err := readRunReport(filepath.Join(root, ".leuchtfeuer"))
	return err == nil && rep.Uploaded
}

// ciFilePath is the CI file of the failed pipeline: --ci-file, else GitHub's running workflow
// (GITHUB_WORKFLOW_REF) or GitLab's CI_CONFIG_PATH (default .gitlab-ci.yml).
func ciFilePath(flag, provider string, env func(string) string) string {
	if flag != "" {
		return filepath.ToSlash(flag)
	}
	if provider == ci.GitHub {
		// owner/repo/.github/workflows/leuchtfeuer.yml@refs/heads/main
		ref := env("GITHUB_WORKFLOW_REF")
		if i := strings.Index(ref, "/.github/workflows/"); i >= 0 {
			p := ref[i+1:]
			if at := strings.LastIndex(p, "@"); at >= 0 {
				p = p[:at]
			}
			return p
		}
		return ".github/workflows/leuchtfeuer.yml"
	}
	if p := env("CI_CONFIG_PATH"); p != "" && !strings.Contains(p, "@") && !strings.Contains(p, "://") {
		return p
	}
	return ".gitlab-ci.yml"
}

func readCIFile(root, rel string) ([]byte, error) {
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return nil, errors.New("not inside the repository")
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxCIFile {
		return nil, fmt.Errorf("larger than %d bytes", maxCIFile)
	}
	return os.ReadFile(p)
}

// dropCredentialsOnRedirect removes the CI system's token when a redirect leaves the API's host
// and port (GitHub sends job logs from a storage host).
func dropCredentialsOnRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if req.URL.Host != via[0].URL.Host || req.URL.Scheme != via[0].URL.Scheme {
		for _, h := range []string{"Authorization", "Private-Token", "Job-Token"} {
			req.Header.Del(h)
		}
	}
	return nil
}

// failureCollector reads the failed jobs from the CI system's API.
type failureCollector struct {
	http *http.Client
	env  func(string) string
	tail int
	logf func(string, ...any)
}

func (f *failureCollector) request(ctx context.Context, rawURL string, header http.Header, out any, tail bool) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header = header.Clone()
	req.Header.Set("User-Agent", "leuchtfeuer-cli/"+version.Version)
	resp, err := f.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return "", fmt.Errorf("%s: HTTP %d", redactURL(rawURL), resp.StatusCode)
	}
	if tail {
		return readTail(io.LimitReader(resp.Body, maxLogDownload), f.tail)
	}
	return "", json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}

// readTail keeps the last n bytes of r (from a line start when possible).
func readTail(r io.Reader, n int) (string, error) {
	buf := make([]byte, 0, 2*n)
	chunk := make([]byte, 32<<10)
	for {
		k, err := r.Read(chunk)
		buf = append(buf, chunk[:k]...)
		if len(buf) > 2*n {
			buf = append(buf[:0], buf[len(buf)-n:]...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	if len(buf) > n {
		buf = buf[len(buf)-n:]
		if i := strings.IndexByte(string(buf), '\n'); i >= 0 && i < len(buf)/4 {
			buf = buf[i+1:]
		}
	}
	return strings.ToValidUTF8(string(buf), "�"), nil
}

// github lists the failed jobs of this workflow run (this attempt) with their logs.
func (f *failureCollector) github(ctx context.Context) ([]upload.FailedJob, error) {
	token, repo, run := f.env("GITHUB_TOKEN"), f.env("GITHUB_REPOSITORY"), f.env("GITHUB_RUN_ID")
	if token == "" {
		return nil, errors.New("GITHUB_TOKEN is not set: the failed jobs are unknown (give the job GITHUB_TOKEN with actions: read)")
	}
	if repo == "" || run == "" {
		return nil, errors.New("GITHUB_REPOSITORY or GITHUB_RUN_ID is not set")
	}
	api := strings.TrimRight(f.env("GITHUB_API_URL"), "/")
	if api == "" {
		api = "https://api.github.com"
	}
	if err := checkAPIURL(api); err != nil {
		return nil, err
	}
	h := http.Header{"Authorization": {"Bearer " + token}, "Accept": {"application/vnd.github+json"}, "X-Github-Api-Version": {"2022-11-28"}}
	attempt := f.env("GITHUB_RUN_ATTEMPT")
	if attempt == "" {
		attempt = "1"
	}
	var page struct {
		Jobs []struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			Conclusion string `json:"conclusion"`
			HTMLURL    string `json:"html_url"`
		} `json:"jobs"`
	}
	u := fmt.Sprintf("%s/repos/%s/actions/runs/%s/attempts/%s/jobs?per_page=100", api, repo, url.PathEscape(run), url.PathEscape(attempt))
	if _, err := f.request(ctx, u, h, &page, false); err != nil {
		return nil, fmt.Errorf("list the run's jobs: %w", err)
	}
	var out []upload.FailedJob
	for _, j := range page.Jobs {
		if j.Conclusion != "failure" && j.Conclusion != "timed_out" {
			continue
		}
		job := upload.FailedJob{Name: clipString(j.Name, 300), Status: j.Conclusion, URL: j.HTMLURL}
		// The logs answer with a redirect to the storage host; the client does not forward the
		// Authorization header to another host.
		logURL := fmt.Sprintf("%s/repos/%s/actions/jobs/%d/logs", api, repo, j.ID)
		if text, err := f.request(ctx, logURL, h, nil, true); err == nil {
			job.LogTail = text
		} else {
			f.logf("! log of %s: %v", j.Name, err)
		}
		out = append(out, job)
	}
	return out, nil
}

// gitlab lists the failed jobs of this pipeline: with LEUCHTFEUER_GITLAB_TOKEN with their traces,
// else with the job token (names only, where the instance allows it).
func (f *failureCollector) gitlab(ctx context.Context) ([]upload.FailedJob, error) {
	api, project, pipeline := strings.TrimRight(f.env("CI_API_V4_URL"), "/"), f.env("CI_PROJECT_ID"), f.env("CI_PIPELINE_ID")
	if api == "" || project == "" || pipeline == "" {
		return nil, errors.New("CI_API_V4_URL, CI_PROJECT_ID or CI_PIPELINE_ID is not set")
	}
	if err := checkAPIURL(api); err != nil {
		return nil, err
	}
	h := http.Header{}
	token := f.env(EnvGitLabToken)
	switch {
	case token != "":
		h.Set("PRIVATE-TOKEN", token)
	case f.env("CI_JOB_TOKEN") != "":
		h.Set("JOB-TOKEN", f.env("CI_JOB_TOKEN"))
	}
	var jobs []struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		Stage  string `json:"stage"`
		Status string `json:"status"`
		WebURL string `json:"web_url"`
		// AllowFailure jobs do not fail the pipeline; they are sent too (a failed scanner job may be
		// allowed to fail), marked, and the server decides what counts.
		AllowFailure bool `json:"allow_failure"`
	}
	u := fmt.Sprintf("%s/projects/%s/pipelines/%s/jobs?scope[]=failed&per_page=100", api, url.PathEscape(project), url.PathEscape(pipeline))
	if _, err := f.request(ctx, u, h, &jobs, false); err != nil {
		if token == "" {
			return nil, fmt.Errorf("list the pipeline's jobs (set %s, a token with read_api, for names and logs): %w", EnvGitLabToken, err)
		}
		return nil, fmt.Errorf("list the pipeline's jobs: %w", err)
	}
	sort.SliceStable(jobs, func(i, j int) bool { return jobs[i].ID < jobs[j].ID })
	var out []upload.FailedJob
	for _, j := range jobs {
		job := upload.FailedJob{Name: clipString(j.Name, 300), Status: j.Status, URL: j.WebURL, AllowFailure: &j.AllowFailure}
		if token != "" {
			trace := fmt.Sprintf("%s/projects/%s/jobs/%s/trace", api, url.PathEscape(project), strconv.FormatInt(j.ID, 10))
			if text, err := f.request(ctx, trace, h, nil, true); err == nil {
				job.LogTail = text
			} else {
				f.logf("! trace of %s: %v", j.Name, err)
			}
		}
		out = append(out, job)
	}
	return out, nil
}

// checkAPIURL refuses to send a token over plain HTTP to anything but the local machine.
func checkAPIURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid API URL %q", raw)
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("refusing to send a token to %s over %s", u.Host, u.Scheme)
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func clipString(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// ---------------------------------------------------------------- masking

// masker hides secrets in log text: the values of secret-looking environment variables and
// well-known token shapes.
type masker struct{ values []string }

var secretEnvName = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|PASS$|_KEY$|^KEY$|APIKEY|API_KEY|PRIVATE|CREDENTIAL|AUTH|COOKIE|SESSION|DSN|WEBHOOK)`)

// secretPatterns are token shapes masked wherever they appear.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`\blf(?:p|ci|i)_[A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`),
	regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{16,}`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9\-]{10,}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{12,}`),
	regexp.MustCompile(`(?i)(://[^/\s:@]+:)[^@\s/]+@`),
	regexp.MustCompile(`(?i)\b((?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)`),
}

func newMasker(environ []string) *masker {
	m := &masker{}
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || len(v) < 6 || !secretEnvName.MatchString(k) {
			continue
		}
		m.values = append(m.values, v)
	}
	// Longer values first, so a value containing another is masked whole.
	sort.Slice(m.values, func(i, j int) bool { return len(m.values[i]) > len(m.values[j]) })
	return m
}

func (m *masker) apply(s string) string {
	for _, v := range m.values {
		s = strings.ReplaceAll(s, v, "[masked]")
	}
	for i, re := range secretPatterns {
		switch i {
		case len(secretPatterns) - 2: // URL credentials: keep the user
			s = re.ReplaceAllString(s, "${1}[masked]@")
		case len(secretPatterns) - 1: // key=value: keep the key
			s = re.ReplaceAllString(s, "${1}[masked]")
		case len(secretPatterns) - 3: // Bearer/Basic: keep the scheme
			s = re.ReplaceAllString(s, "${1} [masked]")
		default:
			s = re.ReplaceAllString(s, "[masked]")
		}
	}
	return s
}
