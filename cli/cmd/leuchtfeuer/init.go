package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/precommit"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// Init's names and limits.
const (
	// EnvGitLabAPIToken is the caller's GitLab token for the daily pipeline schedule (api scope).
	EnvGitLabAPIToken = "GITLAB_TOKEN"
	scheduleName      = "Leuchtfeuer daily checks"
	githubCIFile      = ".github/workflows/leuchtfeuer.yml"
	gitlabCIFile      = ".gitlab-ci.yml"
	configFile        = ".leuchtfeuer.yml"
	maxCurrentCIFile  = 2_000_000
	// The agent skill for coding agents, the same file twice: Claude Code reads .claude/skills, other
	// agents .agents/skills (the profile's developer_hooks.agent_skill decides whether the server
	// sends it).
	claudeSkillFile = ".claude/skills/leuchtfeuer/SKILL.md"
	agentsSkillFile = ".agents/skills/leuchtfeuer/SKILL.md"
)

// isAgentSkillFile reports whether p is one of the agent skill's paths.
func isAgentSkillFile(p string) bool {
	return p == claudeSkillFile || p == agentsSkillFile
}

type initOpts struct {
	dir, remote, ci, project, repoPath string
	services                           []string
	force, offline, asJSON             bool
	noToken, noSecrets, noSchedule     bool
	// detectOnly prints the detection and writes nothing (--detect, or --json alone for now).
	detectOnly bool
}

// initDeps are init's ways out of the process, replaceable in tests.
type initDeps struct {
	lookPath func(string) (string, error)
	// run executes a program with explicit arguments (never a shell) and stdin.
	run  func(ctx context.Context, bin string, args []string, stdin string) (string, error)
	http *http.Client
	env  func(string) string
}

func defaultInitDeps() *initDeps {
	return &initDeps{lookPath: exec.LookPath, run: runProgram, http: &http.Client{Timeout: 30 * time.Second}, env: os.Getenv}
}

func runProgram(ctx context.Context, bin string, args []string, stdin string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func newInitCmd(g *globalOpts) *cobra.Command {
	o := &initOpts{}
	deps := defaultInitDeps()
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Register the repository and write its Leuchtfeuer pipeline, config and CI token",
		Long: `init sets a repository up for Leuchtfeuer, with a personal token of scope write (or admin):

  1. detects the stack (languages, package managers, Dockerfiles, IaC …)
  2. finds the repository by its provider and path (from the Git remote; a registered clone keeps
     its project unless --project names another) or registers it, with its web URL, in the project
     (--project, default: the repository's name; created when missing)
  3. asks the server for the pipeline and writes it:
     GitHub .github/workflows/leuchtfeuer.yml (with its daily schedule), GitLab the merged
     .gitlab-ci.yml (your jobs stay), the pre-commit hook .githooks/pre-commit, the agent skill
     for coding agents .claude/skills/leuchtfeuer/SKILL.md and .agents/skills/leuchtfeuer/SKILL.md
     (the same file; the profile's developer_hooks.agent_skill, on by default), plus
     .leuchtfeuer.yml; an existing .leuchtfeuer.yml goes along, and its dast.target adds the
     scheduled DAST job
  4. creates a CI token and stores it: GitHub with gh (secret LEUCHTFEUER_TOKEN, variable
     LEUCHTFEUER_URL), GitLab with glab (masked variable); the token is not shown then. Without
     the tool it prints the token once, with the commands that store it
  5. GitLab: creates the daily pipeline schedule (variable LEUCHTFEUER_TRIGGER=schedule) with your
     GITLAB_TOKEN (api scope), or prints how

Running init again updates Leuchtfeuer's own files: the CI file (merged with yours), the hook
(when it is Leuchtfeuer's, any version), the agent skill while its frontmatter has the line
"generated-by: leuchtfeuer init" (delete it to keep your own edits) and .leuchtfeuer.yml when
it holds only what init generates (the generated header, no settings of your own; comments do
not count). A .leuchtfeuer.yml with your settings stays, and init names them; --force
overwrites it, and your own skill too.

With Prettier in the repository (a .prettierignore, or a Prettier config and a prettier or
format:check script), init adds .github/workflows/leuchtfeuer.yml, .leuchtfeuer.yml and the
agent skill to .prettierignore once, so "prettier --check" passes.

It never commits or pushes: it lists every file it created, updated or kept and prints what to
commit. --services sets the project's log service names (leuchtfeuer logs arcane,
OpenTelemetry). --offline only writes a commented .leuchtfeuer.yml from the local detection.
--detect only prints the detection as JSON and writes nothing.

--json prints what init did as JSON (project, repository, files, warnings, commands still to do,
and the CI token when it could not be stored). For now --json alone still means --detect, as it
did before; pass --json --detect=false for a real init with JSON output.`,
		Example: `  leuchtfeuer init
  leuchtfeuer init --project shop --services 'shop/*'
  leuchtfeuer init --detect
  leuchtfeuer init --offline`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.asJSON && !cmd.Flags().Changed("detect") {
				// Until the next release --json alone keeps its old meaning: detect only.
				g.logf("! init --json only detects, as before; use --detect for that (from the next release --json prints the result of a real init: --json --detect=false does now)")
				o.detectOnly = true
			}
			return initRepo(cmd.Context(), g, o, deps)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&o.dir, "dir", "C", ".", "repository root")
	f.StringVar(&o.ci, "ci", "", "CI system: github or gitlab (default: from the Git remote)")
	f.StringVarP(&o.project, "project", "p", "", "project name or id (default: the repository's name)")
	f.StringVarP(&o.repoPath, "repo", "r", "", "repository path owner/repo or group/sub/repo, or its pasted web or clone URL (default: from the Git remote)")
	f.StringVar(&o.remote, "remote", "origin", "Git remote to read the repository from")
	f.StringSliceVar(&o.services, "services", nil, "the project's OpenTelemetry service names (comma-separated; <compose project>/* for all its services)")
	f.BoolVar(&o.force, "force", false, "also overwrite files with your own changes (a .leuchtfeuer.yml with your settings, a foreign hook, your own agent skill)")
	f.BoolVar(&o.noToken, "no-token", false, "do not create a CI token")
	f.BoolVar(&o.noSecrets, "no-secrets", false, "do not call gh/glab: print the commands instead")
	f.BoolVar(&o.noSchedule, "no-schedule", false, "GitLab: do not create the daily pipeline schedule")
	f.BoolVar(&o.offline, "offline", false, "only write a commented .leuchtfeuer.yml from the local detection (no server)")
	f.BoolVar(&o.detectOnly, "detect", false, "only print the detected stack as JSON; write nothing, ask no server")
	f.BoolVar(&o.asJSON, "json", false, "print the result as JSON (alone, for now: like --detect)")
	completeProjectFlag(g, cmd)
	completeListFlag(cmd, "ci", []string{ci.GitHub, ci.GitLab})
	return cmd
}

// repoInfo is the repository as the Git remote names it.
type repoInfo struct {
	Provider string `json:"provider"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	WebURL   string `json:"web_url"`
	Default  string `json:"default_branch"`
}

// initSummary is what init did, for the next steps it prints.
type initSummary struct {
	Project    *api.Project    `json:"project"`
	Repository *api.Repository `json:"repository"`
	Files      []fileChange    `json:"files"`
	Warnings   []string        `json:"warnings"`
	Token      string          `json:"-"`
	TokenStore string          `json:"token_store"`
	Schedule   string          `json:"schedule"`
	Commands   []string        `json:"commands"`
}

// initResult is init's JSON output: the summary, the files to commit and the CI token when it
// could not be stored (shown only now).
type initResult struct {
	*initSummary
	Commit  []string `json:"commit"`
	CIToken string   `json:"ci_token,omitempty"`
}

// result is the summary as init --json prints it.
func (s *initSummary) result() *initResult {
	r := &initResult{initSummary: s, Commit: []string{}}
	for _, ch := range s.Files {
		if ch.Action == fileCreated || ch.Action == fileUpdated {
			r.Commit = append(r.Commit, ch.Path)
		}
	}
	if s.Token != "" && strings.HasPrefix(s.TokenStore, "manual") {
		r.CIToken = s.Token
	}
	if r.Files == nil {
		r.Files = []fileChange{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	if r.Commands == nil {
		r.Commands = []string{}
	}
	return r
}

// initProject finds the project init registers the repository in (--project, default the
// repository's name) or creates it with the services; created tells which.
func initProject(ctx context.Context, g *globalOpts, c *api.Client, name, repoPath string, services []string) (*api.Project, bool, error) {
	if name == "" {
		name = path.Base(repoPath)
	}
	project, err := c.ResolveProject(ctx, name)
	switch {
	case err == nil:
		g.logf("Project: %s (%s)", project.Name, project.ID)
		return project, false, nil
	case api.IsUUID(name):
		return nil, false, apiErr("project", err)
	}
	var apiE *upload.APIError
	if errors.As(err, &apiE) {
		return nil, false, apiErr("find the project", err)
	}
	if project, err = c.CreateProject(ctx, &api.ProjectIn{Name: name, Services: services}); err != nil {
		return nil, false, apiErr("create the project", err)
	}
	g.logf("Created project %s (%s)", project.Name, project.ID)
	return project, true, nil
}

func initRepo(ctx context.Context, g *globalOpts, o *initOpts, deps *initDeps) error {
	if o.ci != "" {
		systems, err := checkEnum("--ci", []string{o.ci}, []string{ci.GitHub, ci.GitLab})
		if err != nil {
			return err
		}
		o.ci = systems[0]
	}
	root, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	stack, err := detect.Detect(root, detect.Options{CountLines: true})
	if err != nil {
		return exitWith(ExitError, err)
	}
	if o.detectOnly {
		return printJSON(g.stdout, stack)
	}
	if o.offline {
		return writeLocalConfig(g, root, stack, o.force)
	}
	c, settings, err := g.apiClient()
	if err != nil {
		return err
	}
	repo, err := repositoryFromGit(ctx, root, o)
	if err != nil {
		return exitWith(ExitError, err)
	}
	g.logf("Detected: %s", languagesLine(stack))
	g.logf("Repository: %s %s (%s)", repo.Provider, repo.Path, orDash(repo.WebURL))
	sum := &initSummary{}

	// Project and repository: a clone that is registered already keeps its repository (and, without
	// --project, its project).
	known, err := c.FindRepositories(ctx, repo.Path, repo.Provider)
	if err != nil {
		return apiErr("find the repository", err)
	}
	services := splitList(o.services)
	var project *api.Project
	created := false
	if o.project == "" && len(known) > 0 {
		if project, err = c.Project(ctx, known[0].ProjectID); err != nil {
			return apiErr("project", err)
		}
		g.logf("Project: %s (%s)", project.Name, project.ID)
	} else if project, created, err = initProject(ctx, g, c, o.project, repo.Path, services); err != nil {
		return err
	}
	if !created && o.services != nil {
		if project, err = c.UpdateProject(ctx, project.ID, &api.ProjectUpdate{Services: &services}); err != nil {
			return apiErr("set the project's services", err)
		}
	}
	sum.Project = project
	for i := range known {
		if known[i].ProjectID == project.ID {
			sum.Repository = &known[i]
			break
		}
	}
	if sum.Repository == nil {
		if len(known) > 0 {
			g.logf("! %s is registered in another project too (%s); registering it in %s", repo.Path, known[0].ProjectID, project.Name)
		}
		in := &api.RepositoryIn{Path: repo.Path, Provider: repo.Provider, DefaultBranch: repo.Default, Languages: stack.Languages}
		if repo.WebURL != "" {
			in.URL = &repo.WebURL
		}
		if sum.Repository, err = c.CreateRepository(ctx, project.ID, in); err != nil {
			return apiErr("register the repository", err)
		}
		g.logf("Registered repository %s (%s)", sum.Repository.Path, sum.Repository.ID)
	} else {
		g.logf("Repository already registered (%s)", sum.Repository.ID)
	}

	// The pipeline.
	stackJSON, err := json.Marshal(stack)
	if err != nil {
		return exitWith(ExitError, err)
	}
	ciPath := githubCIFile
	if repo.Provider == ci.GitLab {
		ciPath = gitlabCIFile
	}
	req := &api.PipelineRequest{CI: repo.Provider, Stack: stackJSON}
	if b, err := readLocal(root, ciPath, maxCurrentCIFile); err == nil {
		req.Current = &api.File{Path: ciPath, Content: string(b)}
	} else if !errors.Is(err, os.ErrNotExist) {
		return exitWith(ExitError, fmt.Errorf("%s: %w", ciPath, err))
	}
	if p := config.Find(root); p != "" {
		b, err := readLocal(filepath.Dir(p), filepath.Base(p), maxConfigFile)
		if err != nil {
			return exitWith(ExitError, fmt.Errorf("%s: %w", p, err))
		}
		s := string(b)
		req.Config = &s
	}
	gen, err := c.Pipeline(ctx, sum.Repository.ID, req)
	if err != nil {
		var ae *upload.APIError
		if errors.As(err, &ae) && ae.Status == http.StatusConflict {
			return exitWith(ExitError, fmt.Errorf("the server cannot merge into %s: %s; fix the file (or move it away) and run init again", ciPath, orDash(ae.Detail)))
		}
		return apiErr("generate the pipeline", err)
	}
	cfgPath := configFile
	if p := config.Find(root); p != "" {
		cfgPath = filepath.Base(p)
	}
	files := append([]api.File{}, gen.Files...)
	if strings.TrimSpace(gen.Config) != "" {
		files = append(files, api.File{Path: cfgPath, Content: gen.Config})
	}
	for _, f := range files {
		ch, err := writeFile(root, f, fileRule(f, ciPath, cfgPath, o.force))
		if err != nil {
			return exitWith(ExitError, err)
		}
		sum.Files = append(sum.Files, ch)
	}
	// Prettier must not check the generated files (GitLab's CI file is the team's own file too; it
	// reformats the skill's Markdown as well).
	var ignore []string
	for _, ch := range sum.Files {
		if (ch.Path == githubCIFile || ch.Path == cfgPath || isAgentSkillFile(ch.Path)) && ch.Action != fileKept {
			ignore = append(ignore, ch.Path)
		}
	}
	if ch, ok, err := updatePrettierIgnore(root, ignore); err != nil {
		return exitWith(ExitError, fmt.Errorf(".prettierignore: %w", err))
	} else if ok {
		sum.Files = append(sum.Files, ch)
	}
	sum.Warnings = append(sum.Warnings, gen.Warnings...)

	// The CI token and where it goes.
	if !o.noToken {
		tok, err := c.CreateCIToken(ctx, sum.Repository.ID, &api.CITokenIn{Name: "CI token (leuchtfeuer init)"})
		if err != nil {
			return apiErr("create the CI token", err)
		}
		sum.Token = tok.Value
		storeToken(ctx, g, deps, repo, settings.URL, tok.Value, o.noSecrets, sum)
	}
	if repo.Provider == ci.GitLab && !o.noSchedule {
		createSchedule(ctx, g, deps, repo, sum.Repository.ID, sum)
	}
	if o.asJSON {
		return printJSON(g.stdout, sum.result())
	}
	printNextSteps(g, repo, sum)
	return nil
}

// fileRule says when init replaces an existing file that differs from the generated one: the CI
// file always (the server merged the team's version into it), the pre-commit hook when it is
// Leuchtfeuer's, .leuchtfeuer.yml when it holds only generated settings, the agent skill while its
// frontmatter has the generated-by line, others only with --force.
func fileRule(f api.File, ciPath, cfgPath string, force bool) overwriteRule {
	switch {
	case f.Path == ciPath:
		return alwaysOverwrite("merged with your version")
	case force:
		return alwaysOverwrite("--force")
	case f.Path == precommit.CommittedHookPath:
		return hookRule
	case f.Path == cfgPath:
		return configRule(f.Content)
	case isAgentSkillFile(f.Path):
		return skillRule
	}
	return neverOverwrite("it differs from the generated one")
}

// writeLocalConfig writes a commented .leuchtfeuer.yml from the local detection.
func writeLocalConfig(g *globalOpts, root string, stack *detect.Result, force bool) error {
	target := filepath.Join(root, configFile)
	if existing := config.Find(root); existing != "" && !force {
		return exitWith(ExitError, fmt.Errorf("%s already exists (use --force to overwrite)", existing))
	}
	content := renderConfig(root, stack)
	if err := config.Validate([]byte(content)); err != nil {
		return exitWith(ExitError, fmt.Errorf("internal error: generated config is invalid: %w", err))
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		return exitWith(ExitError, err)
	}
	g.logf("Detected: %s", languagesLine(stack))
	g.logf("Wrote %s", target)
	return nil
}

// repositoryFromGit reads provider, path, web URL and default branch from the Git remote; flags win.
func repositoryFromGit(ctx context.Context, root string, o *initOpts) (*repoInfo, error) {
	git := ci.Git{Dir: root}
	info, err := remoteRepository(ctx, root, o.remote)
	if err != nil {
		return nil, err
	}
	if info == nil {
		info = &repoInfo{}
	}
	if o.repoPath != "" {
		r, err := repoFromFlag(o.repoPath, o.ci)
		if err != nil {
			return nil, err
		}
		info.Path = r.Path
		if r.Host != "" { // a pasted URL also says where the repository lives
			info.Host, info.WebURL = r.Host, r.WebURL
		}
	}
	if info.Path == "" {
		return nil, fmt.Errorf("no Git remote %q: pass --repo <owner/repo> and --ci", o.remote)
	}
	switch {
	case o.ci != "":
		info.Provider = o.ci
	case info.Host == "github.com" || strings.Contains(info.Host, "github"):
		info.Provider = ci.GitHub
	case strings.Contains(info.Host, "gitlab"):
		info.Provider = ci.GitLab
	case fileExists(filepath.Join(root, gitlabCIFile)):
		info.Provider = ci.GitLab
	case fileExists(filepath.Join(root, ".github", "workflows")):
		info.Provider = ci.GitHub
	default:
		return nil, fmt.Errorf("cannot tell whether %s is on GitHub or GitLab: pass --ci github|gitlab", orDash(info.Host))
	}
	if ref, err := git.Output(ctx, "symbolic-ref", "--short", "refs/remotes/"+o.remote+"/HEAD"); err == nil {
		info.Default = strings.TrimPrefix(ref, o.remote+"/")
	} else if b, err := git.Output(ctx, "rev-parse", "--abbrev-ref", "HEAD"); err == nil && b != "HEAD" {
		info.Default = b
	}
	if info.Default == "" {
		info.Default = "main"
	}
	return info, nil
}

// remoteRepository reads host, path and web URL of the repository a Git remote of root names (the
// provider stays unknown); nil when root has no such remote.
func remoteRepository(ctx context.Context, root, remote string) (*repoInfo, error) {
	raw, err := ci.Git{Dir: root}.Output(ctx, "remote", "get-url", remote)
	if err != nil || raw == "" {
		return nil, nil // no such remote, or no Git: the caller asks for --repo
	}
	return parseRemote(raw)
}

// parseRemote reads a Git remote URL: https://host/owner/repo(.git), git@host:owner/repo.git or
// ssh://git@host[:port]/group/sub/repo.git. Credentials in the URL are dropped.
func parseRemote(raw string) (*repoInfo, error) {
	raw = strings.TrimSpace(raw)
	var host, p, scheme string
	switch {
	case strings.Contains(raw, "://"):
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("cannot read the Git remote %q", redactURL(raw))
		}
		scheme, host, p = u.Scheme, u.Host, u.Path
		if scheme != "http" && scheme != "https" {
			host = u.Hostname()
		}
	case strings.Contains(raw, ":") && !strings.HasPrefix(raw, "/"):
		// scp-like: [user@]host:path
		at := strings.LastIndex(raw[:strings.Index(raw, ":")], "@")
		hostPart := raw[at+1:]
		h, rest, _ := strings.Cut(hostPart, ":")
		host, p = h, rest
	default:
		return nil, fmt.Errorf("the Git remote %q is a local path: pass --repo and --ci", raw)
	}
	p = strings.TrimSuffix(strings.Trim(p, "/"), ".git")
	if p == "" || host == "" || strings.Contains(p, "..") {
		return nil, fmt.Errorf("cannot read the Git remote %q", redactURL(raw))
	}
	web := "https://" + host + "/" + p
	if scheme == "http" {
		web = "http://" + host + "/" + p
	}
	return &repoInfo{Host: strings.ToLower(hostOnly(host)), Path: p, WebURL: web}, nil
}

// repoFromFlag reads --repo: a path (owner/repo, group/sub/repo) or a pasted web or clone URL
// (read like a Git remote, parseRemote), so that the lookup GET /repositories?path= finds what the
// server stores for the same URL instead of creating a duplicate. Like the server
// (split_repository_url in backend/app/api/schemas.py), pages of the repository are cut off:
// GitLab's /-/… always, GitHub's /tree/…, /pulls … (the path is owner/repo) on github.com, or with
// --ci github on a host that is not recognisably GitLab.
func repoFromFlag(raw, provider string) (*repoInfo, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") && !isSCPRemote(raw) {
		p := strings.TrimSuffix(strings.Trim(raw, "/"), ".git")
		if p == "" || strings.Contains(p, ":") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t") {
			return nil, fmt.Errorf("--repo %q: give the repository's path, like owner/repo or group/sub/repo, or its web URL", raw)
		}
		return &repoInfo{Path: p}, nil
	}
	r, err := parseRemote(raw)
	if err != nil {
		return nil, fmt.Errorf("--repo: %w", err)
	}
	gitlabPage := strings.Contains("/"+r.Path+"/", "/-/")
	if i := strings.Index("/"+r.Path+"/", "/-/"); i >= 0 {
		r.Path = strings.Trim(r.Path[:max(i-1, 0)], "/")
	}
	github := r.Host == "github.com" ||
		(r.Host != "gitlab.com" && provider == ci.GitHub && !strings.Contains(r.Host, "gitlab") && !gitlabPage)
	if parts := strings.Split(r.Path, "/"); github && len(parts) > 2 {
		r.Path = strings.Join(parts[:2], "/")
	}
	r.Path = strings.Trim(strings.TrimSuffix(r.Path, ".git"), "/")
	if r.Path == "" {
		return nil, fmt.Errorf("--repo %q names no repository", redactURL(raw))
	}
	base := r.WebURL[:strings.Index(r.WebURL, "://")+3]
	rest := strings.TrimPrefix(r.WebURL, base)
	host, _, _ := strings.Cut(rest, "/")
	r.WebURL = base + host + "/" + r.Path
	return r, nil
}

// isSCPRemote reports whether raw is an scp-like Git address ([user@]host:path) rather than a
// path: the part before the colon is a host name (has a dot, or is localhost).
func isSCPRemote(raw string) bool {
	userHost, _, ok := strings.Cut(raw, ":")
	if !ok || strings.HasPrefix(raw, "/") {
		return false
	}
	host := userHost[strings.LastIndex(userHost, "@")+1:]
	return strings.Contains(host, ".") || host == "localhost"
}

func hostOnly(h string) string {
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func readLocal(root, rel string, limit int64) ([]byte, error) {
	p := filepath.Join(root, filepath.FromSlash(rel))
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return os.ReadFile(p)
}

// storeToken stores the CI token (and the server URL) in the CI system with gh or glab, or records
// the commands to do it by hand.
func storeToken(ctx context.Context, g *globalOpts, deps *initDeps, repo *repoInfo, serverURL, token string, noSecrets bool, sum *initSummary) {
	var tool string
	var tokenArgs, urlArgs []string
	switch repo.Provider {
	case ci.GitHub:
		target := repo.Path
		if repo.Host != "" && repo.Host != "github.com" {
			target = repo.Host + "/" + repo.Path
		}
		tool = "gh"
		tokenArgs = []string{"secret", "set", upload.EnvToken, "--repo", target}
		urlArgs = []string{"variable", "set", upload.EnvURL, "--body", serverURL, "--repo", target}
	default:
		target := repo.WebURL
		if target == "" {
			target = repo.Path
		}
		tool = "glab"
		tokenArgs = []string{"variable", "set", upload.EnvToken, "--masked", "--repo", target}
		urlArgs = []string{"variable", "set", upload.EnvURL, "--value", serverURL, "--repo", target}
	}
	manual := func(why string) {
		sum.TokenStore = "manual: " + why
		sum.Commands = append(sum.Commands,
			tool+" "+strings.Join(quoteArgs(tokenArgs), " ")+"   # paste the CI token above when asked (or pipe it in)",
			tool+" "+strings.Join(quoteArgs(urlArgs), " "))
	}
	if noSecrets {
		manual("--no-secrets")
		return
	}
	bin, err := deps.lookPath(tool)
	if err != nil {
		manual(tool + " is not installed")
		return
	}
	// The token goes in on stdin, never as an argument.
	if out, err := deps.run(ctx, bin, tokenArgs, token); err != nil {
		g.logf("! %s %s failed: %v %s", tool, strings.Join(tokenArgs[:3], " "), err, oneLine(out, 200))
		manual(tool + " failed")
		return
	}
	if out, err := deps.run(ctx, bin, urlArgs, ""); err != nil {
		g.logf("! %s %s failed: %v %s", tool, strings.Join(urlArgs[:3], " "), err, oneLine(out, 200))
		sum.Commands = append(sum.Commands, tool+" "+strings.Join(quoteArgs(urlArgs), " "))
	}
	sum.TokenStore = tool
	g.logf("Stored %s and %s with %s", upload.EnvToken, upload.EnvURL, tool)
}

func quoteArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t'\"$`\\|&;<>*?()[]{}!#~") {
			out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		} else {
			out[i] = a
		}
	}
	return out
}

// scheduleCron is the repository's daily schedule: a minute and an hour from 02:00 to 05:59 UTC
// derived from its id, so a server's repositories don't all start at once.
func scheduleCron(repoID string) string {
	sum := sha256.Sum256([]byte(repoID))
	n := binary.BigEndian.Uint32(sum[:4])
	return fmt.Sprintf("%d %d * * *", n%60, 2+(n/60)%4)
}

// createSchedule creates the GitLab pipeline schedule of the daily checks with the caller's
// GITLAB_TOKEN, or records how.
func createSchedule(ctx context.Context, g *globalOpts, deps *initDeps, repo *repoInfo, repoID string, sum *initSummary) {
	cron := scheduleCron(repoID)
	manual := func(why string) {
		sum.Schedule = "manual: " + why
		sum.Commands = append(sum.Commands, fmt.Sprintf(
			"GitLab → %s → Build → Pipeline schedules → New: description %q, cron %q (UTC), target branch %s, variable LEUCHTFEUER_TRIGGER=schedule",
			orDash(repo.WebURL), scheduleName, cron, repo.Default))
	}
	token := strings.TrimSpace(deps.env(EnvGitLabAPIToken))
	if token == "" {
		manual(EnvGitLabAPIToken + " is not set")
		return
	}
	apiBase, err := gitlabAPI(repo.WebURL)
	if err != nil {
		manual(err.Error())
		return
	}
	gl := &gitlabClient{base: apiBase, token: token, http: deps.http}
	project := url.PathEscape(repo.Path)
	var existing []struct {
		ID          int64  `json:"id"`
		Description string `json:"description"`
	}
	if err := gl.do(ctx, http.MethodGet, "/projects/"+project+"/pipeline_schedules?per_page=100", nil, &existing); err != nil {
		g.logf("! GitLab pipeline schedules: %v", err)
		manual("the GitLab API failed")
		return
	}
	for _, s := range existing {
		if s.Description == scheduleName {
			sum.Schedule = "exists"
			g.logf("The daily pipeline schedule exists already (id %d)", s.ID)
			return
		}
	}
	var created struct {
		ID int64 `json:"id"`
	}
	body := map[string]any{"description": scheduleName, "ref": repo.Default, "cron": cron, "cron_timezone": "UTC", "active": true}
	if err := gl.do(ctx, http.MethodPost, "/projects/"+project+"/pipeline_schedules", body, &created); err != nil {
		g.logf("! create the pipeline schedule: %v", err)
		manual("the GitLab API failed")
		return
	}
	variable := map[string]any{"key": "LEUCHTFEUER_TRIGGER", "value": ci.TriggerSchedule, "variable_type": "env_var"}
	if err := gl.do(ctx, http.MethodPost, fmt.Sprintf("/projects/%s/pipeline_schedules/%d/variables", project, created.ID), variable, nil); err != nil {
		g.logf("! the schedule's variable LEUCHTFEUER_TRIGGER: %v", err)
	}
	sum.Schedule = "created: " + cron + " UTC"
	g.logf("Created the daily pipeline schedule (%s UTC)", cron)
}

// gitlabAPI is the API v4 base of the GitLab instance that hosts webURL (https only, or http to the
// local machine: the token must not travel in the clear).
func gitlabAPI(webURL string) (string, error) {
	u, err := url.Parse(webURL)
	if err != nil || u.Host == "" {
		return "", errors.New("the repository's web URL is unknown")
	}
	if err := checkAPIURL(u.Scheme + "://" + u.Host); err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host + "/api/v4", nil
}

type gitlabClient struct {
	base, token string
	http        *http.Client
}

func (c *gitlabClient) do(ctx context.Context, method, p string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+p, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", c.token)
	req.Header.Set("User-Agent", "leuchtfeuer-cli/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *c.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: HTTP %d %s", method, strings.SplitN(p, "?", 2)[0], resp.StatusCode, oneLine(string(data), 200))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func printNextSteps(g *globalOpts, repo *repoInfo, sum *initSummary) {
	w := g.stdout
	for _, warn := range sum.Warnings {
		fmt.Fprintf(w, "! %s\n", warn)
	}
	var commit []string
	if len(sum.Files) > 0 {
		fmt.Fprintln(w, "\nFiles:")
		var table bytes.Buffer
		tw := newTable(&table)
		for _, ch := range sum.Files {
			detail := ch.Detail
			switch {
			case ch.Action == fileKept:
				detail = "because " + detail + " (--force overwrites)"
			case detail != "":
				detail = "(" + detail + ")"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", ch.Action, ch.Path, detail)
			if ch.Action == fileCreated || ch.Action == fileUpdated {
				commit = append(commit, ch.Path)
			}
		}
		_ = tw.Flush()
		for line := range strings.Lines(table.String()) {
			fmt.Fprintln(w, strings.TrimRight(line, " \n"))
		}
	}
	switch {
	case sum.Token == "":
	case !strings.HasPrefix(sum.TokenStore, "manual"):
		fmt.Fprintf(w, "\nThe CI token is stored as %s with %s (it is not shown).\n", upload.EnvToken, sum.TokenStore)
	default:
		fmt.Fprintf(w, "\nCI token (shown once and stored nowhere: set it as %s with the commands below):\n%s\n", upload.EnvToken, sum.Token)
	}
	if len(sum.Commands) > 0 {
		fmt.Fprintln(w, "\nStill to do:")
		for _, c := range sum.Commands {
			fmt.Fprintf(w, "  %s\n", c)
		}
	}
	if len(commit) > 0 {
		fmt.Fprintln(w, "\nCommit and push the pipeline (init never does):")
		fmt.Fprintf(w, "  git add %s\n", strings.Join(quoteArgs(commit), " "))
		fmt.Fprintln(w, "  git commit -m \"Add the Leuchtfeuer pipeline\" && git push")
	} else {
		fmt.Fprintln(w, "\nThe pipeline files are up to date: nothing to commit.")
	}
	fmt.Fprintln(w, "\nThe next pipeline uploads the first scan; leuchtfeuer status shows the grades.")
	if repo.Provider == ci.GitHub {
		fmt.Fprintln(w, "The workflow's schedule runs the daily checks (vulnerabilities, dependencies, DAST).")
	}
	hook, skill := false, false
	for _, ch := range sum.Files {
		hook = hook || (ch.Path == precommit.CommittedHookPath && ch.Action != fileKept)
		skill = skill || (isAgentSkillFile(ch.Path) && ch.Action != fileKept)
	}
	if hook {
		fmt.Fprintf(w, "Each developer activates the pre-commit hook once per clone: sh %s install\n", precommit.CommittedHookPath)
	}
	if skill {
		fmt.Fprintf(w, "Coding agents find the Leuchtfeuer skill once it is committed (%s for Claude Code, %s for other agents).\n", claudeSkillFile, agentsSkillFile)
	}
}

// renderConfig is the commented .leuchtfeuer.yml of `init --offline`.
func renderConfig(root string, stack *detect.Result) string {
	cat := catalog.Default()
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	w("# Leuchtfeuer configuration, generated by `leuchtfeuer init` (CLI %s, catalog %s).\n", version.Version, cat.CatalogVersion)
	w("# Schema: https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/contracts/leuchtfeuer-config.schema.json\n")
	w("# Quality gates, thresholds and severities live on the server; this file only says what to\n")
	w("# scan and where reports are. Check it with `leuchtfeuer doctor`.\n")
	w("version: 1\n\n")
	w("# Server URL. The CI/CD variable LEUCHTFEUER_URL overrides it; the token always comes from\n")
	w("# LEUCHTFEUER_TOKEN (never put it into this file).\n")
	w("# server: https://leuchtfeuer.example.com\n\n")

	w("# Detected stack: %s\n", languagesLine(stack))
	if len(stack.Markers) > 0 {
		shown := stack.Markers
		if len(shown) > 12 {
			shown = shown[:12]
		}
		w("# Markers: %s", strings.Join(shown, ", "))
		if len(stack.Markers) > len(shown) {
			w(", … (%d more)", len(stack.Markers)-len(shown))
		}
		w("\n")
	}
	w("# Tools not listed here follow the server's measurement profile. Uncomment to override.\n")
	w("# tools:\n")
	ids := make([]string, 0, len(cat.Tools))
	for _, t := range cat.Tools {
		if t.SARIF == "none" || detect.ServerSide[t.ID] || t.ID == "sarif-import" {
			continue
		}
		applies := false
		for _, l := range t.Languages {
			if stack.Has(l) {
				applies = true
			}
		}
		if applies {
			ids = append(ids, t.ID)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		t, _ := cat.Get(id)
		state := "true "
		note := "default"
		if !t.DefaultEnabled {
			state, note = "false", "optional"
		}
		w("#   %-14s {enabled: %s}  # %s %s, %s (%s)\n", id+":", state, t.Name, t.Version, t.Category, note)
	}
	w("#   ruff:\n#     args: [\"--select\", \"E,F,S\"]   # appended to the pinned command line\n")
	w("#     config: pyproject.toml           # tool config file inside the repository\n")
	w("#     paths: [src]                     # limit the tool to these paths\n\n")

	w("paths:\n")
	w("  include: [\".\"]\n")
	w("  # Excluded from every tool and from the upload (doublestar globs).\n")
	excludes := defaultExcludes(root)
	if len(excludes) == 0 {
		w("  exclude: []\n")
	} else {
		w("  exclude:\n")
		for _, e := range excludes {
			w("    - %q\n", e)
		}
	}
	w("\n# Repository-level suppressions. A reason is mandatory; every suppression is visible in the\n")
	w("# finding list and the audit log. Inline alternative on (or above) the flagged line:\n")
	w("#   # leuchtfeuer:ignore ruff:S101 asserts are fine in tests\n")
	w("# ignore:\n")
	w("#   - rule: \"ruff:S101\"\n#     paths: [\"tests/**\"]\n#     reason: asserts are fine in tests\n\n")

	w("# Test and coverage reports produced by earlier CI jobs (uploaded as raw files).\n")
	w("# reports:\n#   junit: [\"reports/junit*.xml\"]\n#   coverage:\n")
	switch {
	case stack.Has(detect.Python):
		w("#     - {format: cobertura, path: coverage.xml}\n")
	case stack.Has(detect.Go):
		w("#     - {format: go, path: coverage.out}\n")
	case stack.Has(detect.JavaScript) || stack.Has(detect.TypeScript):
		w("#     - {format: lcov, path: coverage/lcov.info}\n")
	default:
		w("#     - {format: cobertura, path: coverage.xml}\n")
	}
	w("\n# SARIF 2.1.0 files from tools outside the catalog.\n")
	w("# sarif_import:\n#   - {tool: my-scanner, path: build/my-scanner.sarif, category: sast}\n\n")
	w("secrets:\n  # Scan the full Git history (useful once, on the first scan). Default: only the MR diff.\n  full_history: false\n\n")
	w("sbom:\n  # Upload a CycloneDX SBOM of the source tree on default-branch scans.\n  enabled: true\n\n")
	w("wait:\n  # How long `leuchtfeuer run` waits for the quality gate (0 = do not wait).\n  timeout_seconds: 300\n")
	return b.String()
}

// defaultExcludes proposes excludes for common generated directories that exist in the repo.
func defaultExcludes(root string) []string {
	var out []string
	for _, d := range []string{"dist", "build", "coverage", "third_party", "generated"} {
		if st, err := os.Stat(filepath.Join(root, d)); err == nil && st.IsDir() {
			out = append(out, d+"/**")
		}
	}
	return out
}
