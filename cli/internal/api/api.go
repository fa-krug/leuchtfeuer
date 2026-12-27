// Package api holds the requests of the result and administration commands (status, findings, triage,
// inbox, prompt, event, project, token, subscribe, deps, init, login, logout, whoami): typed calls of the Leuchtfeuer API
// (contracts/openapi.json) over upload.Client.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// Client sends the requests.
type Client struct{ C *upload.Client }

// New wraps c.
func New(c *upload.Client) *Client { return &Client{C: c} }

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return c.C.Do(ctx, http.MethodGet, path, nil, out)
}

func esc(id string) string { return url.PathEscape(id) }

// ---------------------------------------------------------------- identity

// WhoAmI is GET /api/v1/whoami: the session or token behind the request (kind session, personal,
// admin, ci or ingest) and its user (nil when it has none).
type WhoAmI struct {
	Name      string      `json:"name"`
	Kind      string      `json:"kind"`
	Scopes    []string    `json:"scopes"`
	Actor     *string     `json:"actor"`
	ExpiresAt *string     `json:"expires_at"`
	User      *WhoAmIUser `json:"user"`
	// StandIn is set (by the CLI, never by the server) when GET /api/v1/whoami failed and this was
	// built from a login's answer: User then knows no memberships.
	StandIn bool `json:"-"`
}

// WhoAmIUser is the user behind a session or personal token, with the projects they are a member of.
type WhoAmIUser struct {
	ID                 string       `json:"id"`
	Username           string       `json:"username"`
	DisplayName        string       `json:"display_name"`
	Email              *string      `json:"email"`
	IsAdmin            bool         `json:"is_admin"`
	MustChangePassword bool         `json:"must_change_password"`
	Memberships        []Membership `json:"memberships"`
}

// Membership is a user's role in one project (viewer or maintainer).
type Membership struct {
	ProjectID   string `json:"project_id"`
	ProjectName string `json:"project_name"`
	Role        string `json:"role"`
}

// WhoAmI calls GET /api/v1/whoami (personal and admin tokens).
func (c *Client) WhoAmI(ctx context.Context) (*WhoAmI, error) {
	var w WhoAmI
	return &w, c.get(ctx, "/api/v1/whoami", nil, &w)
}

// TokenLoginIn is POST /api/v1/auth/token: a user's name and password for a new personal token
// named Name; NewPassword only while the user must change the password.
type TokenLoginIn struct {
	Username    string  `json:"username"`
	Password    string  `json:"password"`
	Name        string  `json:"name,omitempty"`
	NewPassword *string `json:"new_password,omitempty"`
}

// TokenLogin calls POST /api/v1/auth/token (no token needed): the new personal token, its value
// in Value (returned only now).
func (c *Client) TokenLogin(ctx context.Context, in *TokenLoginIn) (*Token, error) {
	var t Token
	return &t, c.C.Do(ctx, http.MethodPost, "/api/v1/auth/token", in, &t)
}

// CliTokenIn is POST /api/v1/auth/cli/token: the browser login's one-time code with the PKCE
// verifier of its code_challenge and the same redirect_uri.
type CliTokenIn struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
}

// CliToken calls POST /api/v1/auth/cli/token (no token needed): the personal token of a browser
// login, its value in Value. A code works once: 400 invalid_grant otherwise.
func (c *Client) CliToken(ctx context.Context, in *CliTokenIn) (*Token, error) {
	var t Token
	return &t, c.C.Do(ctx, http.MethodPost, "/api/v1/auth/cli/token", in, &t)
}

// CliDevice is the answer of POST /api/v1/auth/cli/device: a device login to show and poll.
type CliDevice struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// StartCliDevice calls POST /api/v1/auth/cli/device (no token needed): a new device login for a
// token named name.
func (c *Client) StartCliDevice(ctx context.Context, name string) (*CliDevice, error) {
	var d CliDevice
	return &d, c.C.Do(ctx, http.MethodPost, "/api/v1/auth/cli/device", map[string]string{"name": name}, &d)
}

// CliDeviceToken calls POST /api/v1/auth/cli/device/token (no token needed): the personal token
// once the user allowed the device login, else 400 authorization_pending, slow_down,
// access_denied, expired_token or invalid_grant.
func (c *Client) CliDeviceToken(ctx context.Context, deviceCode string) (*Token, error) {
	var t Token
	return &t, c.C.Do(ctx, http.MethodPost, "/api/v1/auth/cli/device/token", map[string]string{"device_code": deviceCode}, &t)
}

// MyTokens calls GET /api/v1/tokens: the caller's active personal tokens, newest first.
func (c *Client) MyTokens(ctx context.Context) ([]Token, error) {
	var out []Token
	return out, c.get(ctx, "/api/v1/tokens", nil, &out)
}

// RevokeMyToken calls DELETE /api/v1/tokens/{id}: revokes one of the caller's personal tokens.
func (c *Client) RevokeMyToken(ctx context.Context, id string) error {
	return c.C.Do(ctx, http.MethodDelete, "/api/v1/tokens/"+esc(id), nil, nil)
}

// ---------------------------------------------------------------- users

// User is UserOut (GET /api/v1/admin/users).
type User struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	IsAdmin     bool   `json:"is_admin"`
	Disabled    bool   `json:"disabled"`
}

// Users calls GET /api/v1/admin/users (admin only).
func (c *Client) Users(ctx context.Context) ([]User, error) {
	var out []User
	return out, c.get(ctx, "/api/v1/admin/users", nil, &out)
}

// ResolveUser finds a user by id or user name (exact, then case-insensitive when unique; admin
// only).
func (c *Client) ResolveUser(ctx context.Context, ref string) (*User, error) {
	all, err := c.Users(ctx)
	if err != nil {
		return nil, err
	}
	var folded []User
	for i := range all {
		if all[i].Username == ref || strings.EqualFold(all[i].ID, ref) {
			return &all[i], nil
		}
		if strings.EqualFold(all[i].Username, ref) {
			folded = append(folded, all[i])
		}
	}
	switch len(folded) {
	case 1:
		return &folded[0], nil
	case 0:
		return nil, fmt.Errorf("no user %q (the web UI's administration lists them)", ref)
	}
	return nil, fmt.Errorf("user %q is ambiguous: use the exact spelling", ref)
}

// ---------------------------------------------------------------- projects and repositories

// KPI is one graded KPI.
type KPI struct {
	Key    *string        `json:"key"`
	Label  string         `json:"label"`
	Grade  *string        `json:"grade"`
	Value  *float64       `json:"value"`
	Counts map[string]int `json:"counts"`
}

// Project is ProjectOut.
type Project struct {
	ID                     string         `json:"id"`
	Name                   string         `json:"name"`
	Owner                  string         `json:"owner"`
	Description            string         `json:"description"`
	Services               []string       `json:"services"`
	CreatedAt              string         `json:"created_at"`
	RepositoryCount        int            `json:"repository_count"`
	KPIs                   map[string]KPI `json:"kpis"`
	LastGateStatus         *string        `json:"last_gate_status"`
	LastGateAt             *string        `json:"last_gate_at"`
	LastGateScanID         *string        `json:"last_gate_scan_id"`
	LastGateRepositoryPath *string        `json:"last_gate_repository_path"`
	// DefaultBranchScanned tells whether a scan of a repository's default branch exists (nil: the
	// server does not say; status then asks the repositories).
	DefaultBranchScanned  *bool `json:"default_branch_scanned,omitempty"`
	FailedImageCount      int   `json:"failed_image_count"`
	PipelineDivergedCount int   `json:"pipeline_diverged_count"`
}

// ProjectIn is POST /api/v1/projects.
type ProjectIn struct {
	Name        string   `json:"name"`
	Owner       string   `json:"owner,omitempty"`
	Description string   `json:"description,omitempty"`
	Services    []string `json:"services,omitempty"`
}

// ProjectUpdate is PATCH /api/v1/projects/{id}; nil fields stay as they are.
type ProjectUpdate struct {
	Name        *string   `json:"name,omitempty"`
	Owner       *string   `json:"owner,omitempty"`
	Description *string   `json:"description,omitempty"`
	Services    *[]string `json:"services,omitempty"`
}

// Projects calls GET /api/v1/projects.
func (c *Client) Projects(ctx context.Context) ([]Project, error) {
	var out []Project
	return out, c.get(ctx, "/api/v1/projects", nil, &out)
}

// Project calls GET /api/v1/projects/{id}.
func (c *Client) Project(ctx context.Context, id string) (*Project, error) {
	var p Project
	return &p, c.get(ctx, "/api/v1/projects/"+esc(id), nil, &p)
}

// CreateProject calls POST /api/v1/projects.
func (c *Client) CreateProject(ctx context.Context, in *ProjectIn) (*Project, error) {
	var p Project
	return &p, c.C.Do(ctx, http.MethodPost, "/api/v1/projects", in, &p)
}

// UpdateProject calls PATCH /api/v1/projects/{id}.
func (c *Client) UpdateProject(ctx context.Context, id string, in *ProjectUpdate) (*Project, error) {
	var p Project
	return &p, c.C.Do(ctx, http.MethodPatch, "/api/v1/projects/"+esc(id), in, &p)
}

// ScanSummary is a scan in lists.
type ScanSummary struct {
	ID             string  `json:"id"`
	RepositoryID   string  `json:"repository_id"`
	RepositoryPath *string `json:"repository_path"`
	CommitSHA      string  `json:"commit_sha"`
	Branch         string  `json:"branch"`
	IsDefault      bool    `json:"is_default_branch"`
	Kind           string  `json:"kind"`
	Status         string  `json:"status"`
	GateStatus     string  `json:"gate_status"`
	CreatedAt      string  `json:"created_at"`
	NewCount       int     `json:"new_count"`
	FixedCount     int     `json:"fixed_count"`
}

// RepositoryScanState says whether a repository's default branch was scanned yet.
type RepositoryScanState struct {
	RepositoryID            string  `json:"repository_id"`
	Path                    string  `json:"path"`
	DefaultBranch           string  `json:"default_branch"`
	DefaultBranchScanned    bool    `json:"default_branch_scanned"`
	LastDefaultBranchScanAt *string `json:"last_default_branch_scan_at"`
}

// ProjectKPIs is GET /api/v1/projects/{id}/kpis. Repositories is nil when the server does not send
// it.
type ProjectKPIs struct {
	KPIs         []KPI                  `json:"kpis"`
	RecentScans  []ScanSummary          `json:"recent_scans"`
	Repositories *[]RepositoryScanState `json:"repositories"`
}

// ProjectKPIs calls GET /api/v1/projects/{id}/kpis.
func (c *Client) ProjectKPIs(ctx context.Context, id string) (*ProjectKPIs, error) {
	var k ProjectKPIs
	return &k, c.get(ctx, "/api/v1/projects/"+esc(id)+"/kpis", nil, &k)
}

// Repository is RepositoryOut.
type Repository struct {
	ID            string         `json:"id"`
	ProjectID     string         `json:"project_id"`
	Provider      string         `json:"provider_kind"`
	Path          string         `json:"path"`
	URL           string         `json:"url"`
	DefaultBranch string         `json:"default_branch"`
	Languages     map[string]int `json:"languages"`
	CreatedAt     string         `json:"created_at"`
	LastScan      *ScanSummary   `json:"last_scan"`
}

// RepositoryIn is POST /api/v1/projects/{id}/repositories.
type RepositoryIn struct {
	Path          string         `json:"path"`
	Provider      string         `json:"provider"`
	URL           *string        `json:"url,omitempty"`
	DefaultBranch string         `json:"default_branch,omitempty"`
	Languages     map[string]int `json:"languages,omitempty"`
}

// Repositories calls GET /api/v1/projects/{id}/repositories.
func (c *Client) Repositories(ctx context.Context, projectID string) ([]Repository, error) {
	var out []Repository
	return out, c.get(ctx, "/api/v1/projects/"+esc(projectID)+"/repositories", nil, &out)
}

// FindRepositories calls GET /api/v1/repositories: the repositories with this provider path
// (case-insensitive) in every project, oldest first; provider "" matches any.
func (c *Client) FindRepositories(ctx context.Context, path, provider string) ([]Repository, error) {
	q := url.Values{"path": {path}}
	if provider != "" {
		q.Set("provider", provider)
	}
	var out []Repository
	return out, c.get(ctx, "/api/v1/repositories", q, &out)
}

// Repository calls GET /api/v1/repositories/{id}.
func (c *Client) Repository(ctx context.Context, id string) (*Repository, error) {
	var r Repository
	return &r, c.get(ctx, "/api/v1/repositories/"+esc(id), nil, &r)
}

// CreateRepository calls POST /api/v1/projects/{id}/repositories.
func (c *Client) CreateRepository(ctx context.Context, projectID string, in *RepositoryIn) (*Repository, error) {
	var r Repository
	return &r, c.C.Do(ctx, http.MethodPost, "/api/v1/projects/"+esc(projectID)+"/repositories", in, &r)
}

// LatestScan returns the newest CI scan of branch in a repository (nil: none).
func (c *Client) LatestScan(ctx context.Context, repoID, branch string) (*ScanSummary, error) {
	var page struct {
		Items []ScanSummary `json:"items"`
	}
	q := url.Values{"branch": {branch}, "kind": {"ci"}, "page_size": {"1"}}
	if err := c.get(ctx, "/api/v1/repositories/"+esc(repoID)+"/scans", q, &page); err != nil {
		return nil, err
	}
	if len(page.Items) == 0 {
		return nil, nil
	}
	return &page.Items[0], nil
}

// File is a file of the generated pipeline.
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// PipelineRequest is POST /api/v1/repositories/{id}/pipeline: the CI system, the detected stack, the
// repository's current CI file and its .leuchtfeuer.yml (nil: none; a dast.target adds the DAST job).
type PipelineRequest struct {
	CI      string          `json:"ci"`
	Stack   json.RawMessage `json:"stack"`
	Current *File           `json:"current"`
	Config  *string         `json:"config,omitempty"`
}

// PipelineResponse is the generated pipeline: the files to write, warnings and .leuchtfeuer.yml.
type PipelineResponse struct {
	Files    []File   `json:"files"`
	Warnings []string `json:"warnings"`
	Config   string   `json:"config"`
}

// Pipeline calls POST /api/v1/repositories/{id}/pipeline.
func (c *Client) Pipeline(ctx context.Context, repoID string, in *PipelineRequest) (*PipelineResponse, error) {
	var r PipelineResponse
	return &r, c.C.Do(ctx, http.MethodPost, "/api/v1/repositories/"+esc(repoID)+"/pipeline", in, &r)
}

// ---------------------------------------------------------------- tokens

// Token is ApiTokenOut (Value only right after creation).
type Token struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	Prefix       string   `json:"prefix"`
	Scopes       []string `json:"scopes"`
	RepositoryID *string  `json:"repository_id"`
	Username     *string  `json:"username"`
	CreatedBy    *string  `json:"created_by"`
	CreatedAt    string   `json:"created_at"`
	ExpiresAt    *string  `json:"expires_at"`
	LastUsedAt   *string  `json:"last_used_at"`
	RevokedAt    *string  `json:"revoked_at"`
	Value        string   `json:"token,omitempty"`
}

// TokenIn is POST /api/v1/admin/tokens. UserID (personal tokens) is the user the token acts as
// (default: the caller).
type TokenIn struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	UserID    *string  `json:"user_id,omitempty"`
	ExpiresAt *string  `json:"expires_at,omitempty"`
}

// CITokenIn is POST /api/v1/repositories/{id}/ci-tokens.
type CITokenIn struct {
	Name      string  `json:"name,omitempty"`
	ExpiresAt *string `json:"expires_at,omitempty"`
}

// Tokens calls GET /api/v1/admin/tokens.
func (c *Client) Tokens(ctx context.Context, kind string, includeRevoked bool) ([]Token, error) {
	q := url.Values{}
	if kind != "" {
		q.Set("kind", kind)
	}
	if includeRevoked {
		q.Set("include_revoked", "true")
	}
	var out []Token
	return out, c.get(ctx, "/api/v1/admin/tokens", q, &out)
}

// CreateToken calls POST /api/v1/admin/tokens.
func (c *Client) CreateToken(ctx context.Context, in *TokenIn) (*Token, error) {
	var t Token
	return &t, c.C.Do(ctx, http.MethodPost, "/api/v1/admin/tokens", in, &t)
}

// CreateCIToken calls POST /api/v1/repositories/{id}/ci-tokens.
func (c *Client) CreateCIToken(ctx context.Context, repoID string, in *CITokenIn) (*Token, error) {
	var t Token
	return &t, c.C.Do(ctx, http.MethodPost, "/api/v1/repositories/"+esc(repoID)+"/ci-tokens", in, &t)
}

// CITokens calls GET /api/v1/repositories/{id}/ci-tokens: the repository's CI tokens (maintainers).
func (c *Client) CITokens(ctx context.Context, repoID string) ([]Token, error) {
	var out []Token
	return out, c.get(ctx, "/api/v1/repositories/"+esc(repoID)+"/ci-tokens", nil, &out)
}

// RevokeToken calls DELETE /api/v1/admin/tokens/{id} (or /ci-tokens/{id} for ci).
func (c *Client) RevokeToken(ctx context.Context, id string, ci bool) error {
	p := "/api/v1/admin/tokens/" + esc(id)
	if ci {
		p = "/api/v1/ci-tokens/" + esc(id)
	}
	return c.C.Do(ctx, http.MethodDelete, p, nil, nil)
}

// ---------------------------------------------------------------- findings and triage

// Finding is FindingOut.
type Finding struct {
	ID             string  `json:"id"`
	RepositoryID   string  `json:"repository_id"`
	RepositoryPath *string `json:"repository_path"`
	ProjectID      *string `json:"project_id"`
	Fingerprint    string  `json:"fingerprint"`
	Tool           string  `json:"tool"`
	RuleID         string  `json:"rule_id"`
	Severity       string  `json:"severity"`
	Category       string  `json:"category"`
	KPI            string  `json:"kpi"`
	Message        string  `json:"message"`
	File           string  `json:"file"`
	StartLine      *int    `json:"start_line"`
	Route          *string `json:"route"`
	Status         string  `json:"status"`
	FixedReason    *string `json:"fixed_reason"`
	OnDefault      bool    `json:"on_default_branch"`
	Suppressed     bool    `json:"suppressed"`
	AcceptedUntil  *string `json:"accepted_until"`
	FirstSeenAt    string  `json:"first_seen_at"`
	LastSeenAt     string  `json:"last_seen_at"`
}

// FindingQuery filters GET /api/v1/findings. IDPrefix (id_prefix) matches the findings whose id
// starts with it; IncludeFixed (include_fixed) lists fixed findings too.
type FindingQuery struct {
	ProjectID, RepositoryID, ScanID, IDPrefix string
	Status, Severity, KPI, Tool               []string
	NewOnly, IncludeFixed                     bool
	Page, PageSize                            int
}

// FindingsPage is one page of findings.
type FindingsPage struct {
	Items    []Finding `json:"items"`
	Total    int       `json:"total"`
	Page     int       `json:"page"`
	PageSize int       `json:"page_size"`
}

// Findings calls GET /api/v1/findings.
func (c *Client) Findings(ctx context.Context, f FindingQuery) (*FindingsPage, error) {
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	set("project_id", f.ProjectID)
	set("repository_id", f.RepositoryID)
	set("scan_id", f.ScanID)
	set("id_prefix", f.IDPrefix)
	for k, vs := range map[string][]string{"status": f.Status, "severity": f.Severity, "kpi": f.KPI, "tool": f.Tool} {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	if f.NewOnly {
		q.Set("new_only", "true")
	}
	if f.IncludeFixed {
		q.Set("include_fixed", "true")
	}
	if f.Page > 0 {
		q.Set("page", strconv.Itoa(f.Page))
	}
	if f.PageSize > 0 {
		q.Set("page_size", strconv.Itoa(f.PageSize))
	}
	var p FindingsPage
	return &p, c.get(ctx, "/api/v1/findings", q, &p)
}

// TriageIn is POST /api/v1/findings/triage.
type TriageIn struct {
	FindingIDs    []string `json:"finding_ids"`
	Status        *string  `json:"status,omitempty"`
	Justification *string  `json:"justification,omitempty"`
	ExpiresAt     *string  `json:"expires_at,omitempty"`
}

// Triage calls POST /api/v1/findings/triage and returns how many findings changed.
func (c *Client) Triage(ctx context.Context, in *TriageIn) (int, error) {
	var r struct {
		Updated int `json:"updated"`
	}
	err := c.C.Do(ctx, http.MethodPost, "/api/v1/findings/triage", in, &r)
	return r.Updated, err
}

// ---------------------------------------------------------------- events

// EventProject is the project (and repository) of an event.
type EventProject struct {
	ID         string  `json:"id"`
	Name       *string `json:"name"`
	Repository *string `json:"repository"`
	Provider   *string `json:"provider"`
	WebURL     *string `json:"web_url"`
}

// Event is EventOut / EventDetail (Prompt only from GET /events/{id}).
type Event struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Project     EventProject   `json:"project"`
	Branch      *string        `json:"branch"`
	Commit      *string        `json:"commit"`
	Summary     string         `json:"summary"`
	Handoff     string         `json:"handoff"`
	Details     map[string]any `json:"details"`
	State       string         `json:"state"`
	Latest      bool           `json:"latest"`
	ProblemID   string         `json:"problem_id"`
	Occurrences int            `json:"occurrences"`
	FirstSeenAt string         `json:"first_seen_at"`
	LastSeenAt  string         `json:"last_seen_at"`
	Resolution  *string        `json:"resolution"`
	// URL is the problem's page in the web UI (<public URL>/problems/<problem_id>; a path when the
	// server knows no public URL).
	URL       string `json:"url"`
	CreatedAt string `json:"created_at"`
	Prompt    string `json:"prompt,omitempty"`
}

// EventQuery filters GET /api/v1/events. IDPrefix (id_prefix) matches the events whose id starts
// with it.
type EventQuery struct {
	ProjectID string
	Types     []string
	State     string // open (default) | fixed | triaged | dismissed | closed | all
	IDPrefix  string
}

// Events lists every event of q (all pages, at most max; 0 = 1000).
func (c *Client) Events(ctx context.Context, q EventQuery, max int) ([]Event, int, error) {
	if max <= 0 {
		max = 1000
	}
	var out []Event
	total := 0
	for page := 1; ; page++ {
		v := url.Values{"page": {strconv.Itoa(page)}, "page_size": {"200"}}
		if q.ProjectID != "" {
			v.Set("project_id", q.ProjectID)
		}
		if q.State != "" {
			v.Set("state", q.State)
		}
		if q.IDPrefix != "" {
			v.Set("id_prefix", q.IDPrefix)
		}
		for _, t := range q.Types {
			v.Add("type", t)
		}
		var p struct {
			Items []Event `json:"items"`
			Total int     `json:"total"`
		}
		if err := c.get(ctx, "/api/v1/events", v, &p); err != nil {
			return nil, 0, err
		}
		total = p.Total
		out = append(out, p.Items...)
		if len(p.Items) == 0 || len(out) >= p.Total || len(out) >= max {
			break
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, total, nil
}

// Event calls GET /api/v1/events/{id} (with the prompt).
func (c *Client) Event(ctx context.Context, id string) (*Event, error) {
	var e Event
	return &e, c.get(ctx, "/api/v1/events/"+esc(id), nil, &e)
}

// Problem calls GET /api/v1/problems/{id}: the problem as its latest event, with the prompt (what
// an event's url opens).
func (c *Client) Problem(ctx context.Context, id string) (*Event, error) {
	var e Event
	return &e, c.get(ctx, "/api/v1/problems/"+esc(id), nil, &e)
}

// SetEventState calls POST /api/v1/events/{id}/state (fixed, dismissed or open).
func (c *Client) SetEventState(ctx context.Context, id, state, reason string) (*Event, error) {
	var e Event
	body := map[string]string{"state": state, "reason": reason}
	return &e, c.C.Do(ctx, http.MethodPost, "/api/v1/events/"+esc(id)+"/state", body, &e)
}

// ReleaseTokenPrefix starts a one-time release token: created on a problem's page in the web UI,
// it marks that one problem fixed once, without a login.
const ReleaseTokenPrefix = "lfo_"

// ReleaseMaxReason is the longest reason POST /api/v1/problems/{id}/release accepts (characters).
const ReleaseMaxReason = 500

// Release is the answer of POST /api/v1/problems/{id}/release: the problem's state afterwards
// (fixed; a problem that was already closed stays as it was) and the resolution recorded.
type Release struct {
	ProblemID  string  `json:"problem_id"`
	State      string  `json:"state"`
	Resolution *string `json:"resolution"`
}

// ReleaseProblem calls POST /api/v1/problems/{id}/release: marks the problem fixed after a
// release. The client's token must be the problem's one-time release token (lfo_…); it is used
// up either way. A wrong, used or expired token, or one of another problem, answers 401. The
// request is not retried (POST), so the token is sent once.
func (c *Client) ReleaseProblem(ctx context.Context, id, reason string) (*Release, error) {
	var r Release
	body := struct {
		Reason string `json:"reason,omitempty"`
	}{reason}
	return &r, c.C.Do(ctx, http.MethodPost, "/api/v1/problems/"+esc(id)+"/release", body, &r)
}

// ---------------------------------------------------------------- subscriptions

// Subscription is SubscriptionOut.
type Subscription struct {
	ID          string   `json:"id"`
	ProjectID   *string  `json:"project_id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	URL         *string  `json:"url"`
	Format      *string  `json:"format"`
	SecretSet   bool     `json:"secret_set"`
	HeaderNames []string `json:"header_names"`
	Ref         *string  `json:"ref"`
	Email       *string  `json:"email"`
	EventTypes  []string `json:"event_types"`
	Enabled     bool     `json:"enabled"`
	// Personal: mails go to Owner's own e-mail address (Email is that address).
	Personal  bool    `json:"personal"`
	Owner     *string `json:"owner"`
	CreatedBy *string `json:"created_by"`
	CreatedAt string  `json:"created_at"`
}

// SubscriptionIn is POST /api/v1/subscriptions.
type SubscriptionIn struct {
	ProjectID  *string           `json:"project_id,omitempty"`
	Name       string            `json:"name,omitempty"`
	Kind       string            `json:"kind"`
	URL        *string           `json:"url,omitempty"`
	Format     string            `json:"format,omitempty"`
	Secret     *string           `json:"secret,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Ref        *string           `json:"ref,omitempty"`
	Email      *string           `json:"email,omitempty"`
	EventTypes []string          `json:"event_types"`
	// Personal is a personal e-mail subscription of the caller: kind email without Email.
	Personal bool `json:"personal,omitempty"`
}

// Subscriptions calls GET /api/v1/subscriptions.
func (c *Client) Subscriptions(ctx context.Context, projectID string) ([]Subscription, error) {
	q := url.Values{}
	if projectID != "" {
		q.Set("project_id", projectID)
	}
	var out []Subscription
	return out, c.get(ctx, "/api/v1/subscriptions", q, &out)
}

// CreateSubscription calls POST /api/v1/subscriptions.
func (c *Client) CreateSubscription(ctx context.Context, in *SubscriptionIn) (*Subscription, error) {
	var s Subscription
	return &s, c.C.Do(ctx, http.MethodPost, "/api/v1/subscriptions", in, &s)
}

// DeleteSubscription calls DELETE /api/v1/subscriptions/{id}.
func (c *Client) DeleteSubscription(ctx context.Context, id string) error {
	return c.C.Do(ctx, http.MethodDelete, "/api/v1/subscriptions/"+esc(id), nil, nil)
}

// ---------------------------------------------------------------- dependency holds

// DependencyHold is DependencyHoldOut: a direct dependency of a repository held back, entirely
// (Below nil) or below a version (exclusive), until ExpiresAt (nil: no expiry). Current, Latest and
// CheckedAt are what the last daily check saw for the package.
type DependencyHold struct {
	ID           string  `json:"id"`
	RepositoryID string  `json:"repository_id"`
	Ecosystem    string  `json:"ecosystem"`
	Name         string  `json:"name"`
	Below        *string `json:"below"`
	Reason       string  `json:"reason"`
	ExpiresAt    *string `json:"expires_at"`
	Active       bool    `json:"active"`
	CreatedBy    string  `json:"created_by"`
	CreatedAt    string  `json:"created_at"`
	UpdatedAt    string  `json:"updated_at"`
	Current      *string `json:"current"`
	Latest       *string `json:"latest"`
	CheckedAt    *string `json:"checked_at"`
}

// DependencyHoldIn is POST /api/v1/repositories/{id}/dependency-holds. It creates the hold or
// replaces the one of the same package, so Below and ExpiresAt are always sent (null clears them).
type DependencyHoldIn struct {
	Ecosystem string  `json:"ecosystem"`
	Name      string  `json:"name"`
	Below     *string `json:"below"`
	Reason    string  `json:"reason"`
	ExpiresAt *string `json:"expires_at"`
}

// DependencyHolds calls GET /api/v1/repositories/{id}/dependency-holds: every hold of the repository,
// expired ones included, sorted by ecosystem and name.
func (c *Client) DependencyHolds(ctx context.Context, repoID string) ([]DependencyHold, error) {
	var out []DependencyHold
	return out, c.get(ctx, "/api/v1/repositories/"+esc(repoID)+"/dependency-holds", nil, &out)
}

// SetDependencyHold calls POST /api/v1/repositories/{id}/dependency-holds (create or replace).
func (c *Client) SetDependencyHold(ctx context.Context, repoID string, in *DependencyHoldIn) (*DependencyHold, error) {
	var h DependencyHold
	return &h, c.C.Do(ctx, http.MethodPost, "/api/v1/repositories/"+esc(repoID)+"/dependency-holds", in, &h)
}

// DeleteDependencyHold calls DELETE /api/v1/dependency-holds/{id}.
func (c *Client) DeleteDependencyHold(ctx context.Context, id string) error {
	return c.C.Do(ctx, http.MethodDelete, "/api/v1/dependency-holds/"+esc(id), nil, nil)
}

// ---------------------------------------------------------------- helpers

// IsUUID reports whether s looks like a UUID (ids are UUIDs; anything else is a name or path).
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return false
			}
		}
	}
	return true
}

// ResolveProject finds a project by id, name (exact, then case-insensitive when unique) or a
// unique id prefix of at least MinIDPrefix hex digits (the short ids the tables show).
func (c *Client) ResolveProject(ctx context.Context, ref string) (*Project, error) {
	if IsUUID(ref) {
		return c.Project(ctx, ref)
	}
	all, err := c.Projects(ctx)
	if err != nil {
		return nil, err
	}
	var folded []Project
	for i := range all {
		if all[i].Name == ref {
			return &all[i], nil
		}
		if strings.EqualFold(all[i].Name, ref) {
			folded = append(folded, all[i])
		}
	}
	if len(folded) == 1 {
		return &folded[0], nil
	}
	if len(folded) > 1 {
		return nil, fmt.Errorf("project %q is ambiguous: use its id", ref)
	}
	if p, perr := NormalizeIDPrefix("project", ref); perr == nil {
		cands := make([]IDMatch, 0, len(all))
		for _, pr := range all {
			cands = append(cands, IDMatch{ID: pr.ID, Label: pr.Name})
		}
		id, err := pick("project", p, "leuchtfeuer project list shows them", cands)
		var nf *NotFoundIDError
		if !errors.As(err, &nf) {
			if err != nil {
				return nil, err
			}
			for i := range all {
				if all[i].ID == id {
					return &all[i], nil
				}
			}
		}
	}
	return nil, fmt.Errorf("no project %q (leuchtfeuer project list shows them)", ref)
}

// ResolveRepository finds a repository by id, path or a unique id prefix of at least MinIDPrefix
// hex digits, inside project when given, else in every project.
func (c *Client) ResolveRepository(ctx context.Context, project *Project, ref string) (*Repository, error) {
	if IsUUID(ref) {
		return c.Repository(ctx, ref)
	}
	all, err := c.FindRepositories(ctx, ref, "")
	if err != nil {
		return nil, err
	}
	var found []Repository
	for _, r := range all {
		if project == nil || r.ProjectID == project.ID {
			found = append(found, r)
		}
	}
	switch len(found) {
	case 0:
		if p, perr := NormalizeIDPrefix("repository", ref); perr == nil {
			r, err := c.repositoryByPrefix(ctx, project, p)
			var nf *NotFoundIDError
			if !errors.As(err, &nf) {
				return r, err
			}
		}
		return nil, fmt.Errorf("no repository %q (leuchtfeuer project show <project> lists them)", ref)
	case 1:
		return &found[0], nil
	}
	return nil, fmt.Errorf("repository %q is in several projects: use its id or --project", ref)
}

// repositoryByPrefix finds the one repository whose id starts with p, in project when given, else
// in every project the caller can see.
func (c *Client) repositoryByPrefix(ctx context.Context, project *Project, p string) (*Repository, error) {
	var projects []Project
	if project != nil {
		projects = []Project{*project}
	} else {
		var err error
		if projects, err = c.Projects(ctx); err != nil {
			return nil, err
		}
	}
	var repos []Repository
	cands := []IDMatch{}
	for _, pr := range projects {
		rs, err := c.Repositories(ctx, pr.ID)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			repos = append(repos, r)
			cands = append(cands, IDMatch{ID: r.ID, Label: r.Path + "  project " + pr.Name})
		}
	}
	id, err := pick("repository", p, "leuchtfeuer project show <project> lists them", cands)
	if err != nil {
		return nil, err
	}
	for i := range repos {
		if repos[i].ID == id {
			return &repos[i], nil
		}
	}
	return nil, &NotFoundIDError{Kind: "repository", Prefix: p}
}
