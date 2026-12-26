package dast

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/authcheck"
	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// Scan kinds and states.
const (
	scanZAP       = "zap"
	scanNuclei    = "nuclei"
	scanAuthcheck = "authcheck"

	statusRunning   = "running"
	statusDone      = "done"
	statusFailed    = "failed"
	statusCancelled = "cancelled"
)

// Limits of a scan.
const (
	maxRoutes         = 100
	defaultScanSecs   = 2 * 60 * 60
	outcomesKey       = "leuchtfeuer/outcomes"
	maxToolOutputTail = 16 << 10
)

var routePattern = regexp.MustCompile(`^([A-Z][A-Z0-9_-]{0,19}) (/[^\s#]{0,511})$`)

// A scan is one asynchronous run of ZAP, Nuclei or the authentication checks for a run.
type scan struct {
	id       string
	kind     string
	active   bool
	routes   []route
	identity *identity // whose session ZAP and Nuclei send (nil: anonymous)
	seconds  int64

	mu     sync.Mutex
	status string
	err    string
	log    *sarif.Log
}

// route is a route a scan focuses on: "GET /api/orders/{id}".
type route struct {
	method string
	path   string // relative to the target's base path, placeholders in braces
}

// ScanRequest is one scan of a run.
type ScanRequest struct {
	Kind       string   `json:"kind"` // zap, nuclei or authcheck
	Active     bool     `json:"active"`
	Routes     []string `json:"routes"` // "<METHOD> /path" the scan focuses on
	MaxSeconds int64    `json:"max_seconds"`
	// Identity whose session ZAP and Nuclei send; "" uses the first identity that logged in.
	Identity string `json:"identity"`
}

// ScanResult is a finished scan: its status (done, failed or cancelled), the reason it did not finish and its
// SARIF log (always a complete run; executionSuccessful false unless done).
type ScanResult struct {
	Kind   string     `json:"kind"`
	Status string     `json:"status"`
	Error  string     `json:"error"`
	SARIF  *sarif.Log `json:"sarif"`
}

// Scan runs one scan of t to its end: until it finishes, its time limit, ctx's end or the run's.
func (s *Engine) Scan(ctx context.Context, t *Run, req *ScanRequest) (*ScanResult, error) {
	sc, err := s.newScan(t, req)
	if err != nil {
		return nil, err
	}
	var proxy *localProxy
	if sc.kind != scanAuthcheck {
		if proxy, err = s.scannerProxy(t); err != nil {
			return nil, err
		}
	}
	if err := t.startScan(sc); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(sc.seconds)*time.Second)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	s.cfg.Logger.Info("scan started", "run", t.id, "scan", sc.id, "kind", sc.kind, "active", sc.active, "routes", len(sc.routes))
	s.runScan(ctx, t, sc, proxy)
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return &ScanResult{Kind: sc.kind, Status: sc.status, Error: sc.err, SARIF: sc.log}, nil
}

// newScan validates a scan request against the run: production allows passive scans only, an active scan
// needs the run's active mode, routes must be in scope.
func (s *Engine) newScan(t *Run, req *ScanRequest) (*scan, error) {
	sc := &scan{kind: req.Kind, active: req.Active, status: statusRunning}
	switch req.Kind {
	case scanZAP, scanNuclei:
	case scanAuthcheck:
		if t.production {
			return nil, refuse("a production target allows no authentication checks")
		}
	default:
		return nil, refuse("unknown scan kind %q (zap, nuclei, authcheck)", clip(req.Kind, 40))
	}
	if req.Active {
		if t.production {
			return nil, refuse("a production target allows passive scans only")
		}
		if req.Kind == scanAuthcheck {
			return nil, refuse("active applies to zap and nuclei scans")
		}
		if !t.modes[modeActive] {
			return nil, refuse("the run's modes do not include active")
		}
	}
	if len(req.Routes) > maxRoutes {
		return nil, refuse("at most %d routes", maxRoutes)
	}
	for _, raw := range req.Routes {
		m := routePattern.FindStringSubmatch(strings.TrimSpace(raw))
		if m == nil {
			return nil, refuse("route %q must be \"<METHOD> /path\"", clip(raw, 100))
		}
		probe := placeholderPattern.ReplaceAllString(m[2], "1")
		if q := strings.IndexByte(probe, '?'); q >= 0 {
			probe = probe[:q]
		}
		if ok, why := t.scope.allows(probe); !ok {
			return nil, refuse("route %s: %s", clip(raw, 100), why)
		}
		sc.routes = append(sc.routes, route{method: m[1], path: m[2]})
	}
	if req.MaxSeconds < 0 {
		return nil, refuse("max_seconds must not be negative")
	}
	sc.seconds = defaultScanSecs
	if req.MaxSeconds > 0 {
		sc.seconds = req.MaxSeconds
	}
	if left := int64(time.Until(t.expires) / time.Second); left < sc.seconds {
		sc.seconds = max(left, 1)
	}
	if req.Identity != "" {
		id := t.identities[req.Identity]
		if id == nil || !id.ok {
			return nil, refuse("identity %q is not logged in", clip(req.Identity, 70))
		}
		sc.identity = id
	} else {
		for _, name := range t.names {
			if id := t.identities[name]; id.ok {
				sc.identity = id
				break
			}
		}
	}
	id, err := newScanID()
	if err != nil {
		return nil, err
	}
	sc.id = id
	return sc, nil
}

func newScanID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("scan id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// startScan admits a scan: one ZAP scan of a run at a time.
func (t *Run) startScan(sc *scan) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.ctx.Err() != nil {
		return errClosed
	}
	if sc.kind == scanZAP {
		if t.zapRunning {
			return errors.New("a ZAP scan of this run is still running")
		}
		t.zapRunning = true
	}
	return nil
}

// scannerProxy returns the run's local proxy for ZAP and Nuclei, starting it with the first scan.
func (s *Engine) scannerProxy(t *Run) (*localProxy, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.ctx.Err() != nil {
		return nil, errClosed
	}
	if t.local == nil {
		p, err := s.startLocalProxy(t.ctx, t, proxyScanner)
		if err != nil {
			return nil, fmt.Errorf("scanner proxy: %w", err)
		}
		t.local = p
	}
	return t.local, nil
}

// runScan runs a scan to its end and keeps its SARIF: a complete normalized log, executionSuccessful false
// when the scan failed or was cancelled.
func (s *Engine) runScan(ctx context.Context, t *Run, sc *scan, proxy *localProxy) {
	defer func() {
		if sc.kind == scanZAP {
			t.mu.Lock()
			t.zapRunning = false
			t.mu.Unlock()
		}
	}()
	var (
		results  []dynamic.Result
		outcomes []authcheck.Outcome
		err      error
	)
	tool := sc.kind
	switch sc.kind {
	case scanZAP:
		results, err = s.runZAP(ctx, t, sc, proxy)
	case scanNuclei:
		results, err = s.runNuclei(ctx, t, sc, proxy)
	default:
		tool = toolAuthcheck
		results, outcomes, err = s.runAuthcheck(ctx, t)
	}
	status, reason := statusDone, ""
	switch {
	case errors.Is(t.ctx.Err(), context.Canceled):
		status, reason = statusCancelled, "the scan was cancelled: its run was closed"
	case errors.Is(t.ctx.Err(), context.DeadlineExceeded):
		status, reason = statusFailed, "the run reached its time limit"
	case errors.Is(ctx.Err(), context.Canceled):
		status, reason = statusCancelled, "the scan was cancelled"
	case errors.Is(err, context.DeadlineExceeded) || (err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)):
		status, reason = statusFailed, fmt.Sprintf("the scan ran out of time (%d s)", sc.seconds)
	case err != nil:
		status, reason = statusFailed, clip(t.masker.String(err.Error()), 1000)
	}
	opts := s.toolOptions(tool)
	opts.BaseURL = t.target.String()
	opts.Templates = t.templates
	opts.Failed = reason
	log, buildErr := s.cfg.Build(t.maskResults(results), opts)
	if buildErr != nil || log == nil || len(log.Runs) == 0 {
		if buildErr == nil {
			buildErr = errors.New("no run")
		}
		if reason == "" {
			reason = "build the SARIF log: " + clip(buildErr.Error(), 300)
		}
		if status == statusDone {
			status = statusFailed
		}
		log = sarif.NewLog(sarif.FailedRun(opts.ToolName, opts.ToolVersion, reason))
	}
	if tool == toolAuthcheck {
		list := make([]map[string]string, 0, len(outcomes))
		for _, o := range outcomes {
			list = append(list, map[string]string{"rule_id": o.RuleID, "status": o.Status, "reason": t.masker.String(o.Reason)})
		}
		run := log.Runs[0]
		if run.Properties == nil {
			run.Properties = map[string]any{}
		}
		run.Properties[outcomesKey] = list
	}
	sc.mu.Lock()
	sc.status, sc.err, sc.log = status, reason, log
	sc.mu.Unlock()
	s.cfg.Logger.Info("scan finished", "run", t.id, "scan", sc.id, "kind", sc.kind, "status", status, "results", len(results))
}

// runAuthcheck runs the authentication checks with the guarded client and the identities' sessions.
func (s *Engine) runAuthcheck(ctx context.Context, t *Run) ([]dynamic.Result, []authcheck.Outcome, error) {
	a := t.authChecks
	cfg := authcheck.Config{
		BaseURL:            t.target.String(),
		Client:             t.client,
		ProtectedPath:      t.loggedInPath,
		ForeignTenantToken: a.ForeignTenantToken,
		OtherAudienceToken: a.OtherAudienceToken,
		ExpiredToken:       a.ExpiredToken,
		AuthorizeURL:       a.AuthorizeURL,
		RedirectURI:        a.RedirectURI,
		ClientID:           a.ClientID,
		PostLogoutPath:     a.PostLogoutPath,
		PostLogoutParam:    a.PostLogoutParam,
		CallbackPath:       a.CallbackPath,
		Rate:               t.rate,
		IdPClient:          s.newIdPClient(t),
	}
	for _, name := range t.names {
		id := t.identities[name]
		if !id.ok {
			continue
		}
		cfg.Identities = append(cfg.Identities, authcheck.Identity{
			Name:         id.name,
			Header:       id.header.Clone(),
			AccessToken:  id.accessToken,
			IDToken:      id.idToken,
			LoginCookies: slices.Clone(id.loginCookies),
			LogoutPath:   t.logoutPath,
		})
	}
	return s.cfg.AuthCheck(ctx, cfg)
}

// maskResults masks every field of dynamic results that can carry traffic or secrets.
func (t *Run) maskResults(in []dynamic.Result) []dynamic.Result {
	out := make([]dynamic.Result, len(in))
	for i, r := range in {
		r.Message = t.masker.String(r.Message)
		r.URL = t.masker.String(r.URL)
		r.Evidence = t.masker.String(r.Evidence)
		r.Parameter = t.masker.String(r.Parameter)
		if r.Request != nil {
			req := *r.Request
			req.Target = t.masker.String(req.Target)
			req.Headers = t.maskHeaders(req.Headers)
			req.Body = t.masker.String(req.Body)
			r.Request = &req
		}
		if r.Response != nil {
			resp := *r.Response
			resp.Headers = t.maskHeaders(resp.Headers)
			resp.Body = t.masker.String(resp.Body)
			r.Response = &resp
		}
		if r.Properties != nil {
			props, _ := t.masker.Any(map[string]any(r.Properties)).(map[string]any)
			r.Properties = props
		}
		out[i] = r
	}
	return out
}

func (t *Run) maskHeaders(in []dynamic.Header) []dynamic.Header {
	if in == nil {
		return nil
	}
	out := make([]dynamic.Header, len(in))
	for i, h := range in {
		out[i] = dynamic.Header{Name: h.Name, Value: t.masker.HeaderValue(h.Name, h.Value)}
	}
	return out
}
