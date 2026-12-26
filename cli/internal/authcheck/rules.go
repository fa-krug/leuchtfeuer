package authcheck

// Rule ids of the checks ("authcheck/<check>"), in the order Run runs them.
const (
	RuleAlgNone           = "authcheck/jwt-alg-none"
	RuleSignatureStripped = "authcheck/jwt-signature-stripped"
	RuleForeignKeyRS256   = "authcheck/jwt-foreign-key-rs256"
	RuleForeignKeyHS256   = "authcheck/jwt-foreign-key-hs256"
	RuleForeignTenant     = "authcheck/jwt-foreign-tenant"
	RuleOtherAudience     = "authcheck/jwt-other-audience"
	RuleExpired           = "authcheck/jwt-expired"
	RuleIDTokenAsAccess   = "authcheck/id-token-as-access-token"
	RuleRedirectURI       = "authcheck/oauth-redirect-uri-open-redirect"
	RuleLogoutRedirect    = "authcheck/logout-open-redirect"
	RuleState             = "authcheck/oidc-state-not-checked"
	RuleNonce             = "authcheck/oidc-nonce-not-checked"
	RuleCookieSecure      = "authcheck/cookie-secure"
	RuleCookieHTTPOnly    = "authcheck/cookie-httponly"
	RuleCookieSameSite    = "authcheck/cookie-samesite"
	RuleLogoutSession     = "authcheck/logout-session-not-ended"
)

// OWASP WSTG ids the checks are tagged with.
const (
	wstgJWT          = "WSTG-SESS-10"
	wstgCookies      = "WSTG-SESS-02"
	wstgLogout       = "WSTG-SESS-06"
	wstgOAuth        = "WSTG-ATHZ-05"
	wstgBypass       = "WSTG-ATHN-04"
	wstgOpenRedirect = "WSTG-CLNT-04"
)

const wstgBase = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"

var (
	uriJWT          = wstgBase + "06-Session_Management_Testing/10-Testing_JSON_Web_Tokens"
	uriCookies      = wstgBase + "06-Session_Management_Testing/02-Testing_for_Cookies_Attributes"
	uriLogout       = wstgBase + "06-Session_Management_Testing/06-Testing_for_Logout_Functionality"
	uriOAuth        = wstgBase + "05-Authorization_Testing/05-Testing_for_OAuth_Weaknesses"
	uriOpenRedirect = wstgBase + "11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect"
)

// rule describes one check: what a finding of it says and how bad it is.
type rule struct {
	id, name, help, helpURI, severity string
	cwe, tags                         []string
}

var rules = []rule{
	{
		id: RuleAlgNone, name: "JWT with alg none accepted", severity: "critical", helpURI: uriJWT,
		cwe: []string{"CWE-347"}, tags: []string{wstgJWT, wstgBypass},
		help: "The application accepted an access token whose header says \"alg\": \"none\" and that carries no " +
			"signature. Anyone can then write their own token with any user, role or tenant.\n\n" +
			"Fix: verify every token with the identity provider's keys and an allowlist of algorithms (e.g. only " +
			"RS256); never take the algorithm from the token's header and refuse \"none\".",
	},
	{
		id: RuleSignatureStripped, name: "JWT without signature accepted", severity: "critical", helpURI: uriJWT,
		cwe: []string{"CWE-347"}, tags: []string{wstgJWT, wstgBypass},
		help: "The application accepted an access token whose signature was removed. The claims are then not " +
			"protected at all: anyone can change the user, the roles or the expiry.\n\n" +
			"Fix: validate the signature of every token (a library's verify function, not its decode function) " +
			"and refuse tokens without one.",
	},
	{
		id: RuleForeignKeyRS256, name: "JWT signed with a foreign RSA key accepted", severity: "critical", helpURI: uriJWT,
		cwe: []string{"CWE-347"}, tags: []string{wstgJWT, wstgBypass},
		help: "The application accepted an access token re-signed (RS256) with a freshly generated RSA key that " +
			"does not belong to the identity provider. Its signature check does not use the provider's keys, " +
			"e.g. it trusts a key named in the token (jku, x5u, jwk) or does not check at all.\n\n" +
			"Fix: verify tokens only with the keys of the configured issuer's JWKS and ignore keys the token " +
			"brings along.",
	},
	{
		id: RuleForeignKeyHS256, name: "JWT signed with a foreign HMAC secret accepted", severity: "critical", helpURI: uriJWT,
		cwe: []string{"CWE-347"}, tags: []string{wstgJWT, wstgBypass},
		help: "The application accepted an access token re-signed with HS256 and a random secret. It either does " +
			"not check the signature or lets the token choose a symmetric algorithm (algorithm confusion).\n\n" +
			"Fix: pin the expected algorithm (RS256 for tokens of an identity provider such as Entra ID) and " +
			"verify with the provider's public keys only.",
	},
	{
		id: RuleForeignTenant, name: "Token of another tenant accepted", severity: "critical", helpURI: uriJWT,
		cwe: []string{"CWE-287", "CWE-863"}, tags: []string{wstgJWT, wstgOAuth},
		help: "The application accepted a valid token issued for another tenant (Entra ID tid, issuer). With a " +
			"multi-tenant app registration any organization's user can then sign in.\n\n" +
			"Fix: check the issuer (iss) and the tenant (tid) against the tenants the application serves.",
	},
	{
		id: RuleOtherAudience, name: "Token for another audience accepted", severity: "high", helpURI: uriJWT,
		cwe: []string{"CWE-287"}, tags: []string{wstgJWT, wstgOAuth},
		help: "The application accepted a valid token that was issued for another application (aud). A token a " +
			"user gave to any other app of the same identity provider then works here as well.\n\n" +
			"Fix: check that aud names this application (its client id or application id URI).",
	},
	{
		id: RuleExpired, name: "Expired token accepted", severity: "high", helpURI: uriJWT,
		cwe: []string{"CWE-613"}, tags: []string{wstgJWT},
		help: "The application accepted a token whose expiry (exp) has passed. A stolen token then stays usable " +
			"for ever.\n\nFix: check exp (and nbf) on every request, with at most a few minutes of clock skew.",
	},
	{
		id: RuleIDTokenAsAccess, name: "ID token accepted as access token", severity: "high", helpURI: uriJWT,
		cwe: []string{"CWE-287"}, tags: []string{wstgJWT, wstgOAuth},
		help: "The application accepted the user's OpenID Connect ID token as an access token. ID tokens are meant " +
			"for the client and often reach places access tokens do not (logs, front-end code); they are not " +
			"an authorization for the API.\n\n" +
			"Fix: accept only access tokens: check aud (the API, not the client id) and the token type (e.g. " +
			"typ \"at+jwt\", Entra ID's scp or roles claims).",
	},
	{
		id: RuleRedirectURI, name: "Unregistered redirect_uri accepted", severity: "high", helpURI: uriOAuth,
		cwe: []string{"CWE-601"}, tags: []string{wstgOAuth, wstgOpenRedirect},
		help: "The identity provider redirected an authorization request of the application's client to a " +
			"redirect_uri on an unrelated host. An attacker's link then sends the authorization code or tokens " +
			"of a signed-in user to the attacker.\n\n" +
			"Fix: register exact redirect URIs for the client (no wildcards, no prefixes) and remove unused ones.",
	},
	{
		id: RuleLogoutRedirect, name: "Open redirect after logout", severity: "medium", helpURI: uriOpenRedirect,
		cwe: []string{"CWE-601"}, tags: []string{wstgOpenRedirect, wstgLogout},
		help: "The application's logout redirected to an external URL taken from a request parameter. Links on " +
			"the trusted domain then lead users to phishing pages.\n\n" +
			"Fix: redirect only to relative paths of the application or to an allowlist of registered " +
			"post-logout redirect URIs.",
	},
	{
		id: RuleState, name: "OIDC state not checked", severity: "high", helpURI: uriOAuth,
		cwe: []string{"CWE-352"}, tags: []string{wstgOAuth, wstgBypass},
		help: "The application's OpenID Connect callback created a session for a response whose state does not " +
			"belong to the browser's login (forged or missing). An attacker can then log a victim into the " +
			"attacker's account (login CSRF) or inject a stolen code.\n\n" +
			"Fix: bind a random state to the browser session when the login starts and refuse callbacks whose " +
			"state does not match.",
	},
	{
		id: RuleNonce, name: "OIDC nonce not checked", severity: "high", helpURI: uriOAuth,
		cwe: []string{"CWE-294"}, tags: []string{wstgOAuth, wstgBypass},
		help: "The application's OpenID Connect callback created a session from a replayed ID token whose nonce " +
			"does not belong to the current login. A captured ID token then logs anyone in as its user.\n\n" +
			"Fix: send a random nonce with every authorization request, keep it in the session and refuse ID " +
			"tokens whose nonce claim differs.",
	},
	{
		id: RuleCookieSecure, name: "Session cookie without Secure", severity: "medium", helpURI: uriCookies,
		cwe: []string{"CWE-614"}, tags: []string{wstgCookies},
		help: "A cookie the login sets lacks the Secure attribute although the application is served over HTTPS. " +
			"The browser then also sends it over plain HTTP, where it can be read on the network.\n\n" +
			"Fix: set Secure on every cookie (and use the __Host- prefix for session cookies).",
	},
	{
		id: RuleCookieHTTPOnly, name: "Session cookie without HttpOnly", severity: "medium", helpURI: uriCookies,
		cwe: []string{"CWE-1004"}, tags: []string{wstgCookies},
		help: "A session cookie the login sets lacks the HttpOnly attribute, so scripts in the page can read it " +
			"and any cross-site scripting flaw steals the session.\n\n" +
			"Fix: set HttpOnly on session cookies (only cookies scripts must read, such as a CSRF token, go " +
			"without it).",
	},
	{
		id: RuleCookieSameSite, name: "Session cookie without SameSite", severity: "low", helpURI: uriCookies,
		cwe: []string{"CWE-1275"}, tags: []string{wstgCookies},
		help: "A session cookie the login sets has no SameSite attribute, so its protection against cross-site " +
			"requests depends on the browser's default.\n\n" +
			"Fix: set SameSite=Lax (or Strict) on session cookies; SameSite=None only with Secure and where a " +
			"cross-site flow needs it.",
	},
	{
		id: RuleLogoutSession, name: "Logout does not end the session", severity: "medium", helpURI: uriLogout,
		cwe: []string{"CWE-613"}, tags: []string{wstgLogout},
		help: "After logout, the session's cookies or token still opened the protected page. A session that was " +
			"stolen, or left on a shared computer, survives the user's logout.\n\n" +
			"Fix: invalidate the session on the server at logout (delete it from the session store, revoke " +
			"refresh tokens) instead of only clearing the browser's cookies.",
	},
}

// RuleIDs returns the rule ids of every check, in the order Run runs them.
func RuleIDs() []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.id
	}
	return out
}

func ruleByID(id string) rule {
	for _, r := range rules {
		if r.id == id {
			return r
		}
	}
	panic("authcheck: unknown rule " + id) // programming error: every check uses a rule of the table
}
