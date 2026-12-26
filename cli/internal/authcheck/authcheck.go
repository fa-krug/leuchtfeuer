// Package authcheck holds Leuchtfeuer's authentication checks of a staging target (tool
// leuchtfeuer-authcheck): negative tests that work against a real identity provider such as
// Microsoft Entra ID, because the application must refuse every one of them. Each check has its own rule id,
// tagged with its OWASP WSTG test id. JWTs are built and parsed with the standard library only.
package authcheck

import "net/http"

// Tool is the catalog id of the checks.
const Tool = "leuchtfeuer-authcheck"

// Identity is a logged-in test user: the session material a DAST run attaches to its requests.
type Identity struct {
	Name string
	// Header holds what authenticates a request: Authorization, Cookie or a custom header.
	Header http.Header
	// AccessToken is the bearer token of the session when it has one (a JWT for OIDC apps), else "".
	AccessToken string
	// IDToken is the OIDC ID token of the login when the login saw one, else "".
	IDToken string
	// LoginCookies are the Set-Cookie headers the login received from the target (for the cookie flags).
	LoginCookies []string
	// Logout re-establishes nothing: it is the target path that ends the session ("" when unknown).
	LogoutPath string
}

// Config of one run of the checks.
type Config struct {
	// BaseURL of the target; every request goes to it through Client.
	BaseURL string
	// Client reaches only the target (a DAST run's guarded client); it must not follow redirects.
	Client *http.Client
	// ProtectedPath answers 2xx with a valid session and 401/403 (or a redirect to the login) without one.
	ProtectedPath string
	Identities    []Identity
	// Optional inputs a team configures for checks that need a second token or the OIDC client.
	ForeignTenantToken string // a valid token of another tenant (Entra ID tid) for the same app
	OtherAudienceToken string // a valid token of a second app registration (another aud)
	ExpiredToken       string // a token of the target that has expired
	AuthorizeURL       string // the identity provider's authorize endpoint the app sends users to
	RedirectURI        string // the app's registered redirect URI (OIDC callback)
	ClientID           string
	PostLogoutPath     string // the app's logout path that takes a post-logout redirect parameter
	PostLogoutParam    string // its parameter name (default post_logout_redirect_uri)
	CallbackPath       string // the app's OIDC callback path (state and nonce checks)
	// Rate limits the checks' requests (requests per second; 0: 5), the identity provider's included.
	Rate float64
	// IdPClient reaches the identity provider for the redirect_uri check (the authorize endpoint is outside
	// the target). It must not follow redirects and must never reach a refused address; nil skips the check.
	IdPClient *http.Client
}

// Outcome of one check.
type Outcome struct {
	RuleID string `json:"rule_id"`
	Status string `json:"status"` // passed | failed | skipped
	Reason string `json:"reason"` // why it was skipped, or what failed
}

// Outcome statuses.
const (
	StatusPassed  = "passed"
	StatusFailed  = "failed"
	StatusSkipped = "skipped"
)
