// Package dast runs Leuchtfeuer's dynamic tests against a web target: ZAP, Nuclei and the authentication
// checks, each producing one normalized SARIF run.
//
// A run (Engine.Open) holds the target, its scope and the identities' credentials in memory only, never on
// disk and never in a log. It logs each identity in once, keeps its session and attaches it to the scans that
// name the identity. Run.Close stops its scans (killing ZAP and Nuclei) and returns its request log.
//
// Scope is enforced at the network layer: every connection goes to the run's target host only, the engine
// resolves the host at each connect, checks every address against the run's allowlist and the denied hosts
// (netguard.Allowlist.CheckAddr) and dials exactly a checked address, so a second DNS answer cannot swap it
// (DNS rebinding). Redirects are never followed to another host. ZAP and Nuclei reach the target through a
// per-run proxy on 127.0.0.1 with the same rule; a production target allows passive scanning only.
//
// Everything that leaves a run is masked first (mask.go): credential headers, token-like parameters, JWTs and
// every identity's credential and session values.
package dast

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/authcheck"
	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// DefaultMaxTTL is the longest a run lives.
const DefaultMaxTTL = 4 * time.Hour

// Limits and timeouts.
const (
	dialTimeout       = 15 * time.Second
	headerTimeout     = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	responseTimeout   = 2 * time.Minute
	denyLookupTimeout = 3 * time.Second
)

// Command is one run of an external tool (ZAP, Nuclei, a version query).
type Command struct {
	Path   string
	Args   []string
	Dir    string
	Env    []string
	Stdout io.Writer
	Stderr io.Writer
}

// Exec runs cmd until it exits or ctx ends. When ctx ends it must stop the process and everything it
// started at once (ZAP starts a JVM, Nuclei its workers).
type Exec func(ctx context.Context, cmd Command) error

// BrowserStep is one step of a recorded browser login.
type BrowserStep struct {
	Action   string `json:"action"` // navigate | fill | click | wait | wait_url | sleep
	Selector string `json:"selector"`
	Value    string `json:"value"`
}

// BrowserLoginRequest is what a browser login needs. Values of the steps still hold the placeholders
// {username}, {password} and {totp}; the login replaces them (the TOTP code at the moment of the step).
type BrowserLoginRequest struct {
	StartURL     string // absolute URL on the target
	TargetOrigin string // scheme://host[:port] of the target
	Steps        []BrowserStep
	Username     string
	Password     string
	TOTPSeed     string
	// ProxyURL is the browser's only way out (http://127.0.0.1:port): it reaches the target under the target
	// rule and any public host (the identity provider), never a refused address.
	ProxyURL    string
	Chromium    string // the browser binary; "" uses chromedp's lookup
	InsecureTLS bool
}

// BrowserLoginResult is the session a browser login leaves.
type BrowserLoginResult struct {
	Cookies      []*http.Cookie // the target's cookies
	LoginCookies []string       // the same as Set-Cookie strings (with their flags) for the cookie checks
	Bearer       string         // a bearer token the browser sent to the target, or ""
	IDToken      string         // an OIDC ID token the target received, or ""
}

// BrowserLogin runs a browser login (chromedp in production; tests replace it).
type BrowserLogin func(ctx context.Context, req BrowserLoginRequest) (*BrowserLoginResult, error)

// Config of an engine.
type Config struct {
	// MaxTTL caps a run's lifetime (default DefaultMaxTTL).
	MaxTTL time.Duration
	// DenyHosts are host names that are never reached, such as services running beside the scanner. They are
	// resolved at every connect and their addresses refused, even inside an allowlist's ranges.
	DenyHosts []string
	// RootCAs verifies the targets; nil uses the system roots (SSL_CERT_FILE and SSL_CERT_DIR apply).
	RootCAs *x509.CertPool
	// ZAP is ZAP's launcher (default /zap/zap.sh), Nuclei Nuclei's binary (default nuclei) and NucleiTemplates
	// its templates (default /opt/nuclei-templates). Chromium is the browser of browser logins ("": chromedp's
	// lookup).
	ZAP, Nuclei, NucleiTemplates, Chromium string
	Logger                                 *slog.Logger

	// Resolver looks up a host's addresses; nil uses the system resolver.
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	// Exec runs ZAP and Nuclei; nil runs them as processes that are killed with their children.
	Exec Exec
	// The importer, the SARIF builder, the OpenAPI reader, the authentication checks and the browser login.
	// nil uses internal/dynamic, internal/authcheck and chromedp.
	ImportZAP        func(report []byte) ([]dynamic.Result, error)
	ImportNuclei     func(jsonl []byte) ([]dynamic.Result, error)
	Build            func(results []dynamic.Result, opts dynamic.Options) (*sarif.Log, error)
	OpenAPITemplates func(spec []byte, basePath string) ([]string, error)
	AuthCheck        func(ctx context.Context, cfg authcheck.Config) ([]dynamic.Result, []authcheck.Outcome, error)
	BrowserLogin     BrowserLogin
}

// Engine runs dynamic tests. It holds no state between runs but the installed tool versions.
type Engine struct {
	cfg Config

	// dial connects to a checked address (tests record what is dialed).
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// exempt lets tests reach addresses (a loopback httptest server) the rules refuse; nil exempts nothing.
	exempt func(netip.Addr) bool
	// versions are the installed tool versions, determined once.
	versions func() map[string]string
}

// New checks the configuration and fills in the defaults.
func New(cfg Config) (*Engine, error) {
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = DefaultMaxTTL
	}
	if cfg.ZAP == "" {
		cfg.ZAP = "/zap/zap.sh"
	}
	if cfg.Nuclei == "" {
		cfg.Nuclei = "nuclei"
	}
	if cfg.NucleiTemplates == "" {
		cfg.NucleiTemplates = "/opt/nuclei-templates"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Resolver == nil {
		cfg.Resolver = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if cfg.Exec == nil {
		cfg.Exec = runProcess
	}
	if cfg.ImportZAP == nil {
		cfg.ImportZAP = dynamic.ImportZAP
	}
	if cfg.ImportNuclei == nil {
		cfg.ImportNuclei = dynamic.ImportNuclei
	}
	if cfg.Build == nil {
		cfg.Build = dynamic.Build
	}
	if cfg.OpenAPITemplates == nil {
		cfg.OpenAPITemplates = dynamic.OpenAPITemplates
	}
	if cfg.AuthCheck == nil {
		cfg.AuthCheck = authcheck.Run
	}
	if cfg.BrowserLogin == nil {
		cfg.BrowserLogin = chromedpLogin
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	s := &Engine{cfg: cfg, dial: dialer.DialContext}
	s.versions = sync.OnceValue(s.detectVersions)
	return s, nil
}

// Versions are the installed versions of ZAP and Nuclei ("missing" or "unknown" when not known).
func (s *Engine) Versions() map[string]string { return s.versions() }

// refuse is an error about a request's content.
func refuse(format string, args ...any) error { return fmt.Errorf(format, args...) }

// errClosed is the answer to a scan of a run that has ended.
var errClosed = errors.New("the run has ended")
