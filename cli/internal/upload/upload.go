// Package upload implements the HTTP client of the Leuchtfeuer API: the CI endpoints (scans, SBOMs, the
// scheduled checks, failed pipelines) and the generic requests of the result and administration commands
// (contracts/openapi.json is the contract).
package upload

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// Environment variables.
const (
	EnvURL   = "LEUCHTFEUER_URL"
	EnvToken = "LEUCHTFEUER_TOKEN"
	EnvActor = "LEUCHTFEUER_ACTOR"
)

// HeaderActor names the person behind a client; the server records it with every change.
const HeaderActor = "X-Leuchtfeuer-Actor"

// Triggers of a pipeline (ScanRequest.Trigger).
const (
	TriggerPush         = "push"
	TriggerMergeRequest = "merge_request"
	TriggerSchedule     = "schedule"
)

// ScanRequest is the body of POST /api/v1/ci/scans.
type ScanRequest struct {
	CommitSHA    string  `json:"commit_sha"`
	Branch       string  `json:"branch"`
	TargetBranch *string `json:"target_branch"`
	MergeBaseSHA *string `json:"merge_base_sha"`
	MRID         *string `json:"mr_id"`
	PipelineID   *string `json:"pipeline_id"`
	PipelineURL  *string `json:"pipeline_url"`
	// Trigger is what started the pipeline (push, merge_request, schedule); nil when unknown.
	Trigger            *string           `json:"trigger,omitempty"`
	CLIVersion         string            `json:"cli_version"`
	ScannerImage       *string           `json:"scanner_image"`
	CatalogVersion     string            `json:"catalog_version"`
	ToolVersions       map[string]string `json:"tool_versions"`
	DBVersions         map[string]string `json:"db_versions"`
	FullHistorySecrets bool              `json:"full_history_secrets"`
	Runs               []RunUpload       `json:"runs"`
	// InactiveTools are the tools the repository no longer uses and why ("disabled", "no_files"):
	// the server closes their findings. Failed or missing tools are not among them.
	InactiveTools map[string]string `json:"inactive_tools,omitempty"`
	JUnit         []FileContent     `json:"junit"`
	Coverage      []CoverageContent `json:"coverage"`
	// TestJobs are the results the Leuchtfeuer test jobs of this pipeline recorded (CI runs only);
	// the gate fails on a failed one instead of judging reports that never arrived.
	TestJobs     []TestJob           `json:"test_jobs,omitempty"`
	ChangedLines map[string][][2]int `json:"changed_lines"`
	SBOM         json.RawMessage     `json:"sbom,omitempty"`
	Stats        Stats               `json:"stats"`
}

// RunUpload is one normalized SARIF log with exactly one run.
type RunUpload struct {
	Tool     string     `json:"tool"`
	Category string     `json:"category"`
	SARIF    *sarif.Log `json:"sarif"`
}

// FileContent is an uploaded report file.
type FileContent struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// CoverageContent is an uploaded coverage file.
type CoverageContent struct {
	Format  string `json:"format"`
	Path    string `json:"path"`
	Content string `json:"content"`
}

// TestJob is how a Leuchtfeuer test job ended, as it recorded itself.
type TestJob struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	AllowFailure bool   `json:"allow_failure"`
}

// Stats about the scanned tree.
type Stats struct {
	Files int `json:"files"`
	LOC   int `json:"loc"`
}

// ScanAccepted is the 202 response of POST /ci/scans.
type ScanAccepted struct {
	ScanID string `json:"scan_id"`
	Status string `json:"status"`
	URL    string `json:"url"`
	// Events the scan raised (a failed gate raises gate_failed), and that gate's prompt.
	Events []EventRef `json:"events,omitempty"`
	Prompt string     `json:"prompt,omitempty"`
}

// EventRef is an event a CI request raised (RaisedEvent): id, type, summary, handoff and prompt. A
// bare id is accepted too.
type EventRef struct {
	ID      string `json:"id"`
	Type    string `json:"type,omitempty"`
	Summary string `json:"summary,omitempty"`
	Handoff string `json:"handoff,omitempty"`
	Prompt  string `json:"prompt,omitempty"`
}

// UnmarshalJSON accepts an id (string) or an event object.
func (e *EventRef) UnmarshalJSON(b []byte) error {
	var id string
	if json.Unmarshal(b, &id) == nil {
		*e = EventRef{ID: id}
		return nil
	}
	type plain EventRef
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*e = EventRef(p)
	return nil
}

// EventIDs returns the ids of refs.
func EventIDs(refs []EventRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.ID != "" {
			out = append(out, r.ID)
		}
	}
	return out
}

// Severity counts.
type Severity struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Total returns the sum of all counts.
func (s Severity) Total() int { return s.Critical + s.High + s.Medium + s.Low + s.Info }

// GateResult is one evaluated gate condition.
type GateResult struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Passed   bool   `json:"passed"`
	Message  string `json:"message"`
	Advisory bool   `json:"advisory"`
	// Evaluated is false when the gate had nothing to judge (no coverage or test report, no
	// scanner of its category). Older servers omit it, which means evaluated.
	Evaluated *bool `json:"evaluated,omitempty"`
}

// NotEvaluated reports whether the server marked the gate as having nothing to judge.
func (g GateResult) NotEvaluated() bool { return g.Evaluated != nil && !*g.Evaluated }

// Gate is the quality gate verdict.
type Gate struct {
	Status  string       `json:"status"`
	Results []GateResult `json:"results"`
}

// Finding is a new finding reported by the server.
type Finding struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Tool        string `json:"tool"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	KPI         string `json:"kpi"`
	Message     string `json:"message"`
	File        string `json:"file"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	URL         string `json:"url"`
}

// Summary of the scan compared to the baseline.
type Summary struct {
	New       Severity `json:"new"`
	Fixed     int      `json:"fixed"`
	TotalOpen int      `json:"total_open"`
}

// ScanResult is GET /ci/scans/{id}.
type ScanResult struct {
	ScanID         string    `json:"scan_id"`
	Status         string    `json:"status"`
	Error          *string   `json:"error"`
	URL            string    `json:"url"`
	SARIFHash      string    `json:"sarif_hash"`
	BaselineScanID *string   `json:"baseline_scan_id"`
	Gate           Gate      `json:"gate"`
	Summary        Summary   `json:"summary"`
	NewFindings    []Finding `json:"new_findings"`
	// Events the scan raised, and the prompt of its failed gate, when the server sends them.
	Events []EventRef `json:"events,omitempty"`
	Prompt string     `json:"prompt,omitempty"`
}

// WhoAmI is GET /ci/whoami.
type WhoAmI struct {
	ProjectID      string   `json:"project_id"`
	ProjectName    string   `json:"project_name"`
	RepositoryID   string   `json:"repository_id"`
	RepositoryPath string   `json:"repository_path"`
	Provider       string   `json:"provider"`
	DefaultBranch  string   `json:"default_branch"`
	ServerVersion  string   `json:"server_version"`
	Scopes         []string `json:"scopes"`
}

// UnmarshalJSON accepts numeric or string ids.
func (w *WhoAmI) UnmarshalJSON(b []byte) error {
	type raw struct {
		ProjectID      json.RawMessage `json:"project_id"`
		ProjectName    string          `json:"project_name"`
		RepositoryID   json.RawMessage `json:"repository_id"`
		RepositoryPath string          `json:"repository_path"`
		Provider       string          `json:"provider"`
		DefaultBranch  string          `json:"default_branch"`
		ServerVersion  string          `json:"server_version"`
		Scopes         []string        `json:"scopes"`
	}
	var r raw
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	*w = WhoAmI{ProjectID: idString(r.ProjectID), ProjectName: r.ProjectName, RepositoryID: idString(r.RepositoryID),
		RepositoryPath: r.RepositoryPath, Provider: r.Provider, DefaultBranch: r.DefaultBranch, ServerVersion: r.ServerVersion, Scopes: r.Scopes}
	return nil
}

func idString(r json.RawMessage) string {
	var s string
	if json.Unmarshal(r, &s) == nil {
		return s
	}
	return strings.TrimSpace(string(r))
}

// ToolSetting is one entry of GET /ci/config tools.
type ToolSetting struct {
	Enabled bool `json:"enabled"`
}

// ServerConfig is GET /ci/config.
type ServerConfig struct {
	ProfileVersion string                 `json:"profile_version"`
	Tools          map[string]ToolSetting `json:"tools"`
	CatalogVersion string                 `json:"catalog_version"`
	// DependencyHolds are the repository's active dependency holds.
	DependencyHolds []CIDependencyHold `json:"dependency_holds"`
	// ImageMirror is the instance's image mirror (a registry prefix); "" for none.
	ImageMirror string `json:"image_mirror"`
}

// CIDependencyHold is an active dependency hold of GET /ci/config (CiDependencyHold): the package
// stays where it is (Below nil) or below that version (exclusive).
type CIDependencyHold struct {
	Ecosystem string  `json:"ecosystem"`
	Name      string  `json:"name"`
	Below     *string `json:"below"`
	Reason    string  `json:"reason"`
	ExpiresAt *string `json:"expires_at"`
}

// SBOMRequest is POST /ci/sbom.
type SBOMRequest struct {
	ImageRef string `json:"image_ref"`
	// Digest is the registry digest (an index's for a multi-platform image), ManifestDigest the
	// platform manifest's when it differs: the server links the SBOM to images of either.
	Digest         string          `json:"digest"`
	ManifestDigest string          `json:"manifest_digest,omitempty"`
	Format         string          `json:"format"`
	Content        json.RawMessage `json:"content"`
}

// SBOMResponse is the answer of POST /ci/sbom.
type SBOMResponse struct {
	ReleaseImageID *string `json:"release_image_id"`
	Stored         bool    `json:"stored"`
}

// APIError is a non-2xx answer.
type APIError struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("HTTP %d", e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Retryable reports whether the request may succeed when retried.
func (e *APIError) Retryable() bool {
	return e.Status == http.StatusTooManyRequests || e.Status == http.StatusRequestTimeout || e.Status >= 500
}

// UnreachableError means the server gave no HTTP answer: the connection was refused, the host is
// unknown, TLS failed, or no answer came within the timeout.
type UnreachableError struct {
	// URL is the server's base URL.
	URL string
	// Cause is a short reason, e.g. "connection refused".
	Cause string
	// Timeout is set when no answer came in time; Permanent when retrying cannot help (an unknown
	// host, a refused connection, a TLS failure).
	Timeout, Permanent bool
	// Attempts is how many requests were sent (0 or 1: one).
	Attempts int
	Err      error
}

// Error keeps Go's own wording of the transport error after the short cause ("dial tcp: lookup x:
// no such host", "x509: certificate signed by unknown authority"): the server diagnoses failed CI
// jobs by matching it in their logs (backend/app/services/pipeline_check.py).
func (e *UnreachableError) Error() string {
	msg := fmt.Sprintf("cannot reach %s (%s)", e.URL, e.Cause)
	if e.Attempts > 1 {
		msg += fmt.Sprintf(", gave up after %d attempts", e.Attempts)
	}
	if detail := transportDetail(e.Err); detail != "" && detail != e.Cause {
		msg += ": " + detail
	}
	return msg
}

// transportDetail is Go's text of a transport error without the method and URL of the request.
func transportDetail(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err.Error()
	}
	return err.Error()
}

func (e *UnreachableError) Unwrap() error { return e.Err }

// Client talks to the Leuchtfeuer server.
type Client struct {
	BaseURL string
	Token   string
	// Actor names the person behind the client (HeaderActor); empty is not sent.
	Actor      string
	HTTP       *http.Client
	UserAgent  string
	MaxRetries int
	// FailFast stops at the first refused connection or unknown host instead of retrying it
	// (interactive commands: retrying only delays the error). TLS failures are never retried;
	// timeouts, 429 and 5xx are retried either way.
	FailFast bool
	// Backoff is the first retry delay; it doubles per attempt (with jitter), up to 16 times it.
	Backoff time.Duration
	// BusyUntil: a server busy with other uploads (429 with Retry-After) is retried past
	// MaxRetries until this time (the scan's wait timeout); zero = MaxRetries only.
	BusyUntil time.Time
	// Sleep is replaceable in tests.
	Sleep func(context.Context, time.Duration) error
}

// New returns a client for baseURL using token.
func New(baseURL, token string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		Token:      token,
		HTTP:       &http.Client{Timeout: 5 * time.Minute},
		UserAgent:  "leuchtfeuer-cli/" + version.Version,
		MaxRetries: 4,
		Backoff:    2 * time.Second,
		Sleep:      sleepCtx,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// WhoAmI calls GET /api/v1/ci/whoami.
func (c *Client) WhoAmI(ctx context.Context) (*WhoAmI, error) {
	var w WhoAmI
	return &w, c.do(ctx, http.MethodGet, "/api/v1/ci/whoami", nil, false, &w)
}

// Config calls GET /api/v1/ci/config.
func (c *Client) Config(ctx context.Context) (*ServerConfig, error) {
	var s ServerConfig
	return &s, c.do(ctx, http.MethodGet, "/api/v1/ci/config", nil, false, &s)
}

// Pipeline is a CI configuration generated by the server (GET /api/v1/ci/pipeline).
type Pipeline struct {
	Path    string   `json:"path"`
	Content string   `json:"content"`
	Tools   []string `json:"tools"`
}

// Pipeline calls GET /api/v1/ci/pipeline for "github" or "gitlab" and the detected languages.
func (c *Client) Pipeline(ctx context.Context, system string, languages []string) (*Pipeline, error) {
	var p Pipeline
	q := url.Values{"system": {system}, "languages": {strings.Join(languages, ",")}}
	return &p, c.do(ctx, http.MethodGet, "/api/v1/ci/pipeline?"+q.Encode(), nil, false, &p)
}

// Health calls GET /api/health (no auth needed).
func (c *Client) Health(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/api/health", nil, false, nil)
}

// UploadScan calls POST /api/v1/ci/scans with a gzip-compressed body.
func (c *Client) UploadScan(ctx context.Context, req *ScanRequest) (*ScanAccepted, error) {
	var a ScanAccepted
	return &a, c.do(ctx, http.MethodPost, "/api/v1/ci/scans", req, true, &a)
}

// Scan calls GET /api/v1/ci/scans/{id}.
func (c *Client) Scan(ctx context.Context, id string) (*ScanResult, error) {
	var r ScanResult
	return &r, c.do(ctx, http.MethodGet, "/api/v1/ci/scans/"+url.PathEscape(id), nil, false, &r)
}

// UploadSBOM calls POST /api/v1/ci/sbom.
func (c *Client) UploadSBOM(ctx context.Context, req *SBOMRequest) (*SBOMResponse, error) {
	var r SBOMResponse
	return &r, c.do(ctx, http.MethodPost, "/api/v1/ci/sbom", req, true, &r)
}

// ErrTimeout is returned by Wait when the scan is still processing at the deadline.
var ErrTimeout = errors.New("timed out waiting for the scan result")

// Wait polls GET /ci/scans/{id} until the status is not "processing" or timeout elapses.
func (c *Client) Wait(ctx context.Context, id string, timeout time.Duration, progress func(*ScanResult)) (*ScanResult, error) {
	deadline := time.Now().Add(timeout)
	delay := time.Second
	for {
		res, err := c.Scan(ctx, id)
		if err != nil {
			return nil, err
		}
		if res.Status != "processing" && res.Status != "" {
			return res, nil
		}
		if progress != nil {
			progress(res)
		}
		if time.Now().Add(delay).After(deadline) {
			return res, ErrTimeout
		}
		if err := c.Sleep(ctx, delay); err != nil {
			return nil, err
		}
		if delay < 10*time.Second {
			delay *= 2
		}
	}
}

// Do sends a JSON request to path (relative to BaseURL, with its query) and decodes the answer into
// out (nil: ignored). GET, PUT and DELETE are retried on 5xx and network errors; every method is
// retried on 429 (the server did not process it).
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	return c.send(ctx, method, path, body, false, out, method == http.MethodGet || method == http.MethodPut || method == http.MethodDelete)
}

func (c *Client) do(ctx context.Context, method, path string, body any, gz bool, out any) error {
	return c.send(ctx, method, path, body, gz, out, true)
}

func (c *Client) send(ctx context.Context, method, path string, body any, gz bool, out any, idempotent bool) error {
	if c.BaseURL == "" {
		return fmt.Errorf("no server URL: set %s (or url in the CLI config file, or `server:` in .leuchtfeuer.yml)", EnvURL)
	}
	if u, err := url.Parse(c.BaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid server URL %q: want https://host[:port][/path]", c.BaseURL)
	}
	var payload []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		if gz {
			var buf bytes.Buffer
			// The default level: BestCompression is several times slower on large SARIF for a
			// few percent less size.
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write(b); err != nil {
				return err
			}
			if err := zw.Close(); err != nil {
				return err
			}
			b = buf.Bytes()
		}
		payload = b
	}
	attempts := c.MaxRetries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	tries := 0
	for i := 0; ; i++ {
		if i > 0 {
			d := c.Backoff << min(i-1, 4)
			if d > 0 {
				d += time.Duration(rand.Int63n(int64(d)/4 + 1))
			}
			var ae *APIError
			if errors.As(lastErr, &ae) && ae.RetryAfter > d {
				d = ae.RetryAfter
			}
			// Past MaxRetries only a busy server (429) is waited for, until BusyUntil.
			if i >= attempts && (!isBusy(lastErr) || c.BusyUntil.IsZero() || !time.Now().Add(d).Before(c.BusyUntil)) {
				break
			}
			if err := c.Sleep(ctx, d); err != nil {
				return err
			}
		}
		tries++
		retry, err := c.once(ctx, method, path, payload, gz, out)
		if err == nil {
			return nil
		}
		var ue *UnreachableError
		if errors.As(err, &ue) {
			ue.Attempts = tries
			if ue.Permanent && (c.FailFast || isTLS(ue.Err)) {
				retry = false
			}
		}
		lastErr = err
		if !retry || (!idempotent && !isBusy(err)) {
			return err
		}
	}
	var ue *UnreachableError
	if errors.As(lastErr, &ue) {
		return lastErr // says how often it tried
	}
	return fmt.Errorf("%w (gave up after %s)", lastErr, plural(tries, "attempt"))
}

// plural is "1 attempt", "3 attempts".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// unreachable turns a transport error of the HTTP client into an UnreachableError with a short
// cause; the URL and the method of the request are left out (the caller names what it did).
func (c *Client) unreachable(err error) *UnreachableError {
	ue := &UnreachableError{URL: c.BaseURL, Err: err}
	var (
		dnsErr  *net.DNSError
		netErr  net.Error
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		invalid x509.CertificateInvalidError
		verify  *tls.CertificateVerificationError
		header  tls.RecordHeaderError
	)
	msg := err.Error()
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		ue.Cause, ue.Permanent = "unknown host "+dnsErr.Name, true
	case errors.As(err, &dnsErr) && dnsErr.IsTimeout:
		ue.Cause, ue.Timeout = "DNS lookup timed out", true
	case errors.As(err, &dnsErr):
		ue.Cause = "DNS lookup failed"
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(msg, "connection refused") || strings.Contains(msg, "actively refused"):
		ue.Cause, ue.Permanent = "connection refused", true
	case errors.As(err, &unknown):
		ue.Cause, ue.Permanent = "TLS: certificate signed by an unknown authority; set SSL_CERT_FILE to your CA bundle", true
	case errors.As(err, &host):
		ue.Cause, ue.Permanent = "TLS: the certificate is not valid for this host", true
	case errors.As(err, &invalid):
		ue.Cause, ue.Permanent = "TLS: invalid certificate ("+invalidReason(invalid)+")", true
	case errors.As(err, &verify):
		ue.Cause, ue.Permanent = "TLS: the certificate could not be verified", true
	case errors.As(err, &header) || strings.Contains(msg, "server gave HTTP response to HTTPS client"):
		ue.Cause, ue.Permanent = "TLS: the server speaks plain HTTP; use an http:// URL", true
	case errors.As(err, &netErr) && netErr.Timeout():
		ue.Cause, ue.Timeout = "no answer", true
		if c.HTTP != nil && c.HTTP.Timeout > 0 {
			ue.Cause = "no answer within " + c.HTTP.Timeout.String()
		}
	case errors.Is(err, syscall.ECONNRESET) || strings.Contains(msg, "connection reset"):
		ue.Cause = "connection reset"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		ue.Cause = "the connection closed without an answer"
	default:
		ue.Cause = transportDetail(err)
	}
	return ue
}

// isTLS reports whether err is a TLS failure (never worth a retry).
func isTLS(err error) bool {
	var (
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		invalid x509.CertificateInvalidError
		verify  *tls.CertificateVerificationError
		header  tls.RecordHeaderError
	)
	return errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid) || errors.As(err, &verify) ||
		errors.As(err, &header) || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client")
}

func invalidReason(e x509.CertificateInvalidError) string {
	switch e.Reason {
	case x509.Expired:
		return "expired or not yet valid"
	case x509.NotAuthorizedToSign:
		return "not authorized to sign"
	default:
		return "rejected"
	}
}

func isBusy(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusTooManyRequests
}

// detailText renders FastAPI's detail: a string, or a list of validation errors ({loc, msg}).
func detailText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var items []struct {
		Loc []any  `json:"loc"`
		Msg string `json:"msg"`
	}
	if json.Unmarshal(raw, &items) == nil && len(items) > 0 {
		parts := make([]string, 0, len(items))
		for _, it := range items {
			var loc []string
			for _, l := range it.Loc {
				if l == "body" || l == "query" || l == "path" {
					continue
				}
				loc = append(loc, fmt.Sprint(l))
			}
			if len(loc) > 0 {
				parts = append(parts, strings.Join(loc, ".")+": "+it.Msg)
			} else {
				parts = append(parts, it.Msg)
			}
		}
		return strings.Join(parts, "; ")
	}
	return string(raw)
}

func (c *Client) once(ctx context.Context, method, path string, payload []byte, gz bool, out any) (retry bool, err error) {
	var rdr io.Reader
	if payload != nil {
		rdr = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if c.Actor != "" {
		req.Header.Set(HeaderActor, c.Actor)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
		if gz {
			req.Header.Set("Content-Encoding", "gzip")
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return true, c.unreachable(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return true, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		ae := &APIError{Status: resp.StatusCode}
		var e struct {
			Detail json.RawMessage `json:"detail"`
			Code   string          `json:"code"`
		}
		if json.Unmarshal(data, &e) == nil {
			ae.Code = e.Code
			ae.Detail = detailText(e.Detail)
		} else {
			ae.Detail = strings.TrimSpace(string(data))
			if len(ae.Detail) > 300 {
				ae.Detail = ae.Detail[:300] + "…"
			}
		}
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs > 0 && secs <= 120 {
				ae.RetryAfter = time.Duration(secs) * time.Second
			}
		}
		return ae.Retryable(), ae
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false, fmt.Errorf("decode %s response: %w", path, err)
	}
	return false, nil
}
