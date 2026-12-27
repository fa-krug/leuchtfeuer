package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/clientcfg"
	"github.com/fa-krug/leuchtfeuer/cli/internal/selfupdate"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

const (
	// maxSecretInput bounds what --token-stdin and --password-stdin read.
	maxSecretInput = 4096
	// maxTokenName is the longest token name the server takes.
	maxTokenName = 200
	// newPasswordAttempts is how often login asks for a new password (mismatch or too weak).
	newPasswordAttempts = 3
)

type loginOpts struct {
	url           string
	username      string
	device        bool
	withPassword  bool
	tokenStdin    bool
	passwordStdin bool
	asJSON        bool
}

func newLoginCmd(g *globalOpts) *cobra.Command {
	o := &loginOpts{}
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Log in through the browser and save a personal token for this machine",
		Long: `login logs this machine in to a Leuchtfeuer server and saves a personal token for it, named
cli@<hostname> (scopes read and write, admin for admins).

By default login opens the server's login page in your browser: log in there if needed and allow
the CLI; the browser hands the login back to the CLI on this machine. login prints the page's URL
too, in case the browser does not open, and waits 5 minutes; Ctrl-C cancels.

--device logs in with a device code instead: login shows a URL and a code (XXXX-XXXX); open the
URL in a browser on any device, check the code and allow the login. login uses it on its own when
no browser can be opened here: in an SSH session, on Linux without a display, or without an
opener (open, xdg-open, rundll32). Both replace an active token of this machine's name.

--with-password asks for your user name and your password (read without echo) in the terminal
instead (--username implies it). When the server requires a new password first (the first login
of a new account), login asks for it twice and sets it with the login. Five failed logins in a
row lock the account for 15 minutes.

For scripts: --username with --password-stdin (the password on standard input) asks nothing.
For automation without a user: --token-stdin saves a token you already have (a personal token,
or the server's LEUCHTFEUER_ADMIN_TOKEN) after checking it with the server.

Before anything else login checks that the URL answers as a Leuchtfeuer server. A URL without a
scheme gets https:// (http:// for localhost and 127.0.0.1).

The token is saved in the config file (` + "~/.config/leuchtfeuer/config.toml" + `, or
$XDG_CONFIG_HOME/leuchtfeuer/config.toml, or the file LEUCHTFEUER_CONFIG names), readable by you
only (mode 0600), together with the URL, the user name and the actor (the user name, or --actor).
Other keys and comments in the file stay. The saved token is only sent to the saved URL. It is
listed on your profile page in the web UI; leuchtfeuer logout revokes it.

The URL prompt offers LEUCHTFEUER_URL or the URL in the file, the user name prompt the file's
username or $USER. LEUCHTFEUER_URL and LEUCHTFEUER_TOKEN in the environment win over the file.`,
		Example: `  leuchtfeuer login
  leuchtfeuer login --url https://leuchtfeuer.example.com
  leuchtfeuer login --url https://leuchtfeuer.example.com --device
  leuchtfeuer login --url https://leuchtfeuer.example.com --with-password --username jane
  printf '%s\n' "$LF_PASSWORD" | leuchtfeuer login --url https://leuchtfeuer.example.com --username jane --password-stdin
  printf '%s' "$LF_TOKEN" | leuchtfeuer login --url https://leuchtfeuer.example.com --token-stdin`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return login(cmd.Context(), g, o, cmd.InOrStdin()) },
	}
	cmd.Flags().StringVar(&o.url, "url", "", "server URL (default: asked, offering $LEUCHTFEUER_URL or the file's url)")
	cmd.Flags().BoolVar(&o.device, "device", false, "log in with a device code: allow it in a browser on any device")
	cmd.Flags().BoolVar(&o.withPassword, "with-password", false, "log in with your user name and password, asked in the terminal")
	cmd.Flags().StringVar(&o.username, "username", "", "your user name for a password login, implies --with-password (default: asked, offering the file's username or $USER)")
	cmd.Flags().BoolVar(&o.passwordStdin, "password-stdin", false, "log in with --username and the password read from standard input")
	cmd.Flags().BoolVar(&o.tokenStdin, "token-stdin", false, "save a token read from standard input instead of logging in")
	cmd.MarkFlagsMutuallyExclusive("device", "with-password", "password-stdin", "token-stdin")
	cmd.MarkFlagsMutuallyExclusive("token-stdin", "username")
	cmd.MarkFlagsMutuallyExclusive("device", "username")
	addJSONFlag(cmd, &o.asJSON)
	return cmd
}

func newLogoutCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Revoke your token on the server and remove it from the config file",
		Long: `logout revokes the personal token saved in the config file on the server and removes it
from the file; the URL, the user name and the actor stay.
When the server cannot be reached the token is only removed from the file: revoke it on your
profile page in the web UI. Other tokens (the admin token) are only removed from the file.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return logout(cmd.Context(), g) },
	}
	return cmd
}

// loginResult is what login prints with --json (never the token).
type loginResult struct {
	URL        string   `json:"url"`
	ConfigFile string   `json:"config_file"`
	Username   string   `json:"username,omitempty"`
	Admin      bool     `json:"admin"`
	Projects   int      `json:"projects"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Scopes     []string `json:"scopes"`
	Actor      string   `json:"actor,omitempty"`
	ExpiresAt  *string  `json:"expires_at"`
}

// loginInput reads the answers of login: prompts on stderr, secrets without echo on a terminal.
type loginInput struct {
	g  *globalOpts
	r  *bufio.Reader
	in io.Reader
}

func login(ctx context.Context, g *globalOpts, o *loginOpts, in io.Reader) error {
	if _, err := g.interactiveTimeout(); err != nil {
		return err
	}
	s, err := clientcfg.Load(nil)
	if err != nil {
		return exitWith(ExitError, err)
	}
	if s.Path == "" {
		return exitWith(ExitError, errors.New("no config file location: set "+clientcfg.EnvConfig+" or HOME"))
	}
	li := &loginInput{g: g, r: bufio.NewReader(in), in: in}
	u := strings.TrimSpace(o.url)
	switch {
	case u != "":
	case o.tokenStdin || o.passwordStdin:
		if u = s.URL; u == "" {
			return exitWith(ExitError, errors.New(stdinFlag(o)+" needs --url (or "+clientcfg.EnvURL+", or url in the config file)"))
		}
	default:
		if u, err = li.line("Server URL", s.URL); err != nil {
			return exitWith(ExitError, err)
		}
	}
	if u, err = clientcfg.NormalizeURL(u); err != nil {
		return usageError(err, "")
	}
	if _, err := checkLeuchtfeuer(ctx, g, u, ""); err != nil {
		return err
	}

	var (
		token string
		who   *api.WhoAmI
	)
	switch {
	case o.tokenStdin:
		token, who, err = loginWithToken(ctx, g, li, u)
	case o.passwordStdin || o.withPassword || strings.TrimSpace(o.username) != "":
		token, who, err = loginWithPassword(ctx, g, o, li, s, u)
	default:
		var tok *api.Token
		if tok, err = loginInBrowser(ctx, g, u, o.device); err == nil {
			token, who = tok.Value, whoAmIAfterLogin(ctx, g, u, tok, "")
		}
	}
	if err != nil {
		return err
	}

	changes := []clientcfg.Change{{Key: "url", Value: u}, {Key: "token", Value: token}}
	username := ""
	if who.User != nil && who.Kind != "admin" {
		username = who.User.Username
		changes = append(changes, clientcfg.Change{Key: "username", Value: username})
	}
	actor := strings.TrimSpace(g.actor)
	switch {
	case actor != "":
		changes = append(changes, clientcfg.Change{Key: "actor", Value: actor})
	case username != "":
		actor = username
		changes = append(changes, clientcfg.Change{Key: "actor", Value: actor})
	default:
		actor = s.Actor
	}
	if err := clientcfg.Update(s.Path, changes...); err != nil {
		return exitWith(ExitError, err)
	}
	if s.URLSource == clientcfg.SourceEnv && !clientcfg.SameURL(s.URL, u) {
		g.logf("! %s=%s is set and wins over the file: the saved token is not sent there; unset it to use %s", clientcfg.EnvURL, s.URL, u)
	}
	if s.TokenSource == clientcfg.SourceEnv {
		g.logf("! %s is set and wins over the file: unset it to use the saved token", clientcfg.EnvToken)
	}
	if s.ActorSource == clientcfg.SourceEnv {
		g.logf("! %s=%s is set and wins over the file's actor", clientcfg.EnvActor, s.Actor)
	}
	if o.asJSON {
		res := loginResult{URL: u, ConfigFile: s.Path, Username: username, Name: who.Name, Kind: who.Kind,
			Scopes: who.Scopes, Actor: actor, ExpiresAt: who.ExpiresAt}
		if who.User != nil {
			res.Admin, res.Projects = who.User.IsAdmin, len(who.User.Memberships)
		}
		return printJSON(g.stdout, res)
	}
	if who.User != nil {
		fmt.Fprintf(g.stdout, "Logged in to %s as %s\n", u, describeUser(who.User))
	} else {
		fmt.Fprintf(g.stdout, "Logged in to %s with the %s token\n", u, who.Kind)
	}
	fmt.Fprintf(g.stdout, "Token %q (%s, scopes %s)", who.Name, who.Kind, orDash(strings.Join(who.Scopes, ", ")))
	if who.ExpiresAt != nil {
		fmt.Fprintf(g.stdout, ", expires %s", shortTime(*who.ExpiresAt))
	}
	fmt.Fprintln(g.stdout)
	if actor != "" && actor != username {
		fmt.Fprintf(g.stdout, "Changes are recorded for %q.\n", actor)
	}
	if !contains(who.Scopes, "write") && !contains(who.Scopes, "admin") && who.Kind != "admin" {
		fmt.Fprintln(g.stdout, "The token may only read: triage, init and event changes need scope write.")
	}
	fmt.Fprintf(g.stdout, "Saved in %s\n", s.Path)
	if !g.quiet {
		fmt.Fprint(g.stdout, whatNext(who))
	}
	return nil
}

// whatNext suggests the next commands after a login. The membership hint needs the user as the
// server knows it: a stand-in (whoami failed) knows no memberships.
func whatNext(who *api.WhoAmI) string {
	if who.StandIn {
		return "\nNext: `leuchtfeuer status` shows your projects (and whether you are a member of one yet).\n"
	}
	if who.User != nil && !who.User.IsAdmin && len(who.User.Memberships) == 0 {
		return "\nNext: you are no member of a project yet: ask an admin to add you to one, or run\n" +
			"`leuchtfeuer init` in a clone to register its repository.\n"
	}
	return "\nNext: `leuchtfeuer status` shows your projects' grades and gates, `leuchtfeuer inbox` the open\n" +
		"problems with their fix prompts.\n"
}

// stdinFlag names the flag that reads standard input.
func stdinFlag(o *loginOpts) string {
	if o.tokenStdin {
		return "--token-stdin"
	}
	return "--password-stdin"
}

// loginWithToken reads a token from standard input and checks it with GET /api/v1/whoami.
func loginWithToken(ctx context.Context, g *globalOpts, li *loginInput, u string) (string, *api.WhoAmI, error) {
	token, err := li.stdin("token")
	if err != nil {
		return "", nil, err
	}
	token = strings.TrimSpace(token)
	switch kind := clientcfg.TokenKind(token); kind {
	case "":
		return "", nil, exitWith(ExitError, errors.New("no token given"))
	case "ci", "ingest":
		return "", nil, exitWith(ExitError, fmt.Errorf("that is a %s token: login needs a personal token (lfp_…) or the admin token", kind))
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return "", nil, exitWith(ExitError, errors.New("the token contains spaces: paste it exactly"))
	}
	warnPlainHTTP(g, u, "the token travels")
	who, err := api.New(g.serverClient(u, token)).WhoAmI(ctx)
	if err != nil {
		return "", nil, apiErr("check the token at "+u, err)
	}
	if who.User != nil && who.User.MustChangePassword {
		g.logf("! %s must change the password first: run leuchtfeuer login without --token-stdin, or use the web UI", who.User.Username)
	}
	return token, who, nil
}

// loginWithPassword asks for the user name and the password, gets a personal token for this
// machine and reads its user with GET /api/v1/whoami.
func loginWithPassword(ctx context.Context, g *globalOpts, o *loginOpts, li *loginInput, s *clientcfg.Settings, u string) (string, *api.WhoAmI, error) {
	username := strings.TrimSpace(o.username)
	var err error
	switch {
	case username != "":
	case o.passwordStdin:
		if username = s.Username; username == "" {
			return "", nil, exitWith(ExitError, errors.New("--password-stdin needs --username (or username in the config file)"))
		}
	default:
		def := s.Username
		if def == "" {
			def = osUsername()
		}
		if username, err = li.line("Username", def); err != nil {
			return "", nil, exitWith(ExitError, err)
		}
	}
	var password string
	if o.passwordStdin {
		password, err = li.stdin("password")
	} else {
		password, err = li.secret("Password")
	}
	if err != nil {
		return "", nil, err
	}
	if password == "" {
		return "", nil, exitWith(ExitError, errors.New("no password given"))
	}
	warnPlainHTTP(g, u, "the password and the token travel")
	req := &api.TokenLoginIn{Username: username, Password: password, Name: machineTokenName()}
	tok, err := requestToken(ctx, g, li, s, u, req, !o.passwordStdin)
	if err != nil {
		return "", nil, err
	}
	return tok.Value, whoAmIAfterLogin(ctx, g, u, tok, username), nil
}

// whoAmIAfterLogin reads the user of a token login just issued (GET /api/v1/whoami); when that
// fails the token is kept and the login's answer stands in (username when it names none).
func whoAmIAfterLogin(ctx context.Context, g *globalOpts, u string, tok *api.Token, username string) *api.WhoAmI {
	who, err := api.New(g.serverClient(u, tok.Value)).WhoAmI(ctx)
	if err == nil {
		return who
	}
	g.logf("! read the user at %s: %v", u, err)
	if tok.Username != nil && *tok.Username != "" {
		username = *tok.Username
	}
	return &api.WhoAmI{Name: tok.Name, Kind: tok.Kind, Scopes: tok.Scopes, ExpiresAt: tok.ExpiresAt, StandIn: true,
		User: &api.WhoAmIUser{Username: username, IsAdmin: contains(tok.Scopes, "admin")}}
}

// requestToken calls POST /api/v1/auth/token until it issues a token: a required password change
// asks for the new password (interactive only), a token name this user already has is freed by
// revoking this machine's previous token or replaced by a name with the time.
func requestToken(ctx context.Context, g *globalOpts, li *loginInput, s *clientcfg.Settings, u string, req *api.TokenLoginIn, interactive bool) (*api.Token, error) {
	c := api.New(g.serverClient(u, ""))
	triedRevoke, renamed, newPasswords := false, false, 0
	for {
		tok, err := c.TokenLogin(ctx, req)
		if err == nil {
			if tok.Value == "" {
				return nil, exitWith(ExitError, fmt.Errorf("log in at %s: the server sent no token", u))
			}
			return tok, nil
		}
		var ae *upload.APIError
		if !errors.As(err, &ae) {
			return nil, exitWith(ExitError, fmt.Errorf("log in at %s: %w", u, err))
		}
		switch {
		case ae.Code == "password_change_required" && req.NewPassword == nil && interactive:
			g.logf("The password of %s must be changed first.", req.Username)
			np, err := li.newPassword()
			if err != nil {
				return nil, err
			}
			req.NewPassword, newPasswords = &np, 1
			continue
		case ae.Code == "weak_password" && req.NewPassword != nil && interactive && newPasswords < newPasswordAttempts:
			g.logf("! %s", ae.Detail)
			np, err := li.newPassword()
			if err != nil {
				return nil, err
			}
			req.NewPassword = &np
			newPasswords++
			continue
		case ae.Code == "exists" && !triedRevoke:
			triedRevoke = true
			if revokeReplacedToken(ctx, g, s, u, req.Username, req.Name) {
				continue
			}
			fallthrough
		case ae.Code == "exists" && !renamed:
			renamed = true
			req.Name = truncateRunes(machineTokenName()+" "+time.Now().UTC().Format("2006-01-02T15:04:05Z"), maxTokenName)
			g.debugf("an active token with this name exists: asking for %q", req.Name)
			continue
		}
		return nil, loginErr(u, req.Username, ae)
	}
}

// loginErr explains a refused login.
func loginErr(u, username string, ae *upload.APIError) error {
	hint := ""
	switch {
	case ae.Code == "invalid_credentials":
		hint = " (check the user name and the password: 5 failed logins in a row lock the account for 15 minutes)"
	case ae.Code == "account_locked":
		hint = " (wait 15 minutes, or ask an admin to unlock the account)"
	case ae.Code == "rate_limited":
		hint = " (wait a minute)"
	case ae.Code == "password_change_required":
		hint = " (run leuchtfeuer login in a terminal, which asks for the new password, or change it in the web UI)"
	case ae.Code == "weak_password":
		hint = " (at least 12 characters, not the user name, not the current password)"
	case ae.Status == 404:
		hint = " (the server has no user login: update it, or use --token-stdin with a personal token)"
	}
	return exitWith(ExitError, fmt.Errorf("log in as %s at %s: %w%s", username, u, ae, hint))
}

// revokeReplacedToken revokes the token saved in the config file for this server when it belongs
// to username and has the name the new login wants (this machine's previous login). It reports
// whether it revoked one.
func revokeReplacedToken(ctx context.Context, g *globalOpts, s *clientcfg.Settings, u, username, name string) bool {
	f := fileSettings(s.Path)
	if f == nil || !clientcfg.SameURL(f.URL, u) || clientcfg.TokenKind(f.Token) != "personal" {
		return false
	}
	c := api.New(g.serverClient(u, f.Token))
	t, err := ownToken(ctx, c, f.Token)
	if err != nil || t.Name != name || t.Username == nil || !strings.EqualFold(*t.Username, username) {
		g.debugf("the saved token is not this machine's token %q: %v", name, err)
		return false
	}
	if err := c.RevokeMyToken(ctx, t.ID); err != nil {
		g.debugf("revoke the previous token %q: %v", name, err)
		return false
	}
	g.logf("Revoked the previous token %q of this machine.", name)
	return true
}

// errTokenNotListed: the server does not list the token among the caller's tokens.
var errTokenNotListed = errors.New("the server does not list the token among your tokens")

// ownToken finds token among the caller's personal tokens (GET /api/v1/tokens) by its prefix.
func ownToken(ctx context.Context, c *api.Client, token string) (*api.Token, error) {
	tokens, err := c.MyTokens(ctx)
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if p := tokens[i].Prefix; len(p) >= 8 && strings.HasPrefix(token, p) {
			return &tokens[i], nil
		}
	}
	return nil, errTokenNotListed
}

func logout(ctx context.Context, g *globalOpts) error {
	s, err := clientcfg.Load(nil)
	if err != nil {
		return exitWith(ExitError, err)
	}
	f := fileSettings(s.Path)
	if f == nil || f.Token == "" {
		fmt.Fprintf(g.stdout, "No token saved in %s\n", orDash(s.Path))
		if s.TokenSource == clientcfg.SourceEnv {
			g.logf("! %s is set in the environment: unset it to log out", clientcfg.EnvToken)
		}
		return nil
	}
	note := revokeSaved(ctx, g, f)
	if err := clientcfg.Update(s.Path, clientcfg.Change{Key: "token"}); err != nil {
		return exitWith(ExitError, err)
	}
	fmt.Fprintf(g.stdout, "Removed the token from %s%s\n", s.Path, note)
	if s.TokenSource == clientcfg.SourceEnv {
		g.logf("! %s is still set in the environment", clientcfg.EnvToken)
	}
	return nil
}

// revokeSaved revokes the file's personal token on the file's server and returns a note for the
// output line; a failure is reported and the token is removed from the file all the same.
func revokeSaved(ctx context.Context, g *globalOpts, f *clientcfg.Settings) string {
	if clientcfg.TokenKind(f.Token) != "personal" {
		return " (not a personal token: it stays valid on the server)"
	}
	if f.URL == "" {
		g.logf("! no url in the config file: the token stays valid until you revoke it on your profile page in the web UI")
		return ""
	}
	c := api.New(g.serverClient(f.URL, f.Token))
	t, err := ownToken(ctx, c, f.Token)
	if err == nil {
		err = c.RevokeMyToken(ctx, t.ID)
	}
	var ae *upload.APIError
	switch {
	case err == nil:
		return fmt.Sprintf(" and revoked it on %s", f.URL)
	case errors.As(err, &ae) && ae.Status == 401:
		return fmt.Sprintf(" (%s no longer accepted it)", f.URL)
	case errors.Is(err, errTokenNotListed):
		return fmt.Sprintf(" (%s does not list it: it is revoked or expired)", f.URL)
	}
	g.logf("! could not revoke the token at %s: %v", f.URL, err)
	g.logf("  It stays valid until you revoke it on your profile page in the web UI.")
	return ""
}

// fileSettings reads the config file at path alone, the environment aside (nil: no file, or it
// cannot be read).
func fileSettings(path string) *clientcfg.Settings {
	if path == "" {
		return nil
	}
	s, err := clientcfg.Load(func(k string) string {
		if k == clientcfg.EnvConfig {
			return path
		}
		return ""
	})
	if err != nil || !s.FileFound {
		return nil
	}
	return s
}

// serverClient is a client for one interactive request: no retries, a short time limit (30s,
// --timeout, LEUCHTFEUER_TIMEOUT).
func (g *globalOpts) serverClient(u, token string) *upload.Client {
	cl := upload.New(u, token)
	cl.MaxRetries = 0
	cl.FailFast = true
	cl.HTTP.Timeout, _ = g.interactiveTimeout() // checked when the command starts
	return cl
}

// checkLeuchtfeuer asks the server's health endpoint whether u is a Leuchtfeuer server: an
// unreachable URL fails as such, any other answer than Leuchtfeuer's says so. token goes along
// only when it is meant for u anyway ("" before a login). It returns the build the server
// reports (without a version when it names none).
func checkLeuchtfeuer(ctx context.Context, g *globalOpts, u, token string) (selfupdate.Build, error) {
	var (
		none   selfupdate.Build
		health map[string]any
	)
	err := g.serverClient(u, token).Do(ctx, http.MethodGet, "/api/health", nil, &health)
	var (
		ue *upload.UnreachableError
		ae *upload.APIError
	)
	switch {
	case err == nil && health["status"] != nil:
		v, _ := health["version"].(string)
		rev, _ := health["revision"].(string)
		b := selfupdate.Build{Version: v, Revision: rev}
		g.debugf("%s is a Leuchtfeuer server (version %s)", u, buildName(b))
		return b, nil
	case err == nil:
		return none, exitWith(ExitError, fmt.Errorf("%s is not a Leuchtfeuer server (its health check answered without a status): check the URL", u))
	case errors.As(err, &ue), ctx.Err() != nil:
		return none, exitWith(ExitError, err)
	case errors.As(err, &ae):
		return none, exitWith(ExitError, fmt.Errorf("%s is not a Leuchtfeuer server (its health check answered HTTP %d): check the URL", u, ae.Status))
	}
	return none, exitWith(ExitError, fmt.Errorf("%s is not a Leuchtfeuer server (its health check answered no JSON): check the URL", u))
}

// warnPlainHTTP warns that what (e.g. "the token travels") is sent unencrypted to an http URL.
func warnPlainHTTP(g *globalOpts, u, what string) {
	if strings.HasPrefix(u, "http://") {
		g.logf("! %s is not HTTPS: %s unencrypted", u, what)
	}
}

// describeUser is "jane (admin, member of 2 projects)".
func describeUser(u *api.WhoAmIUser) string {
	var parts []string
	if u.IsAdmin {
		parts = append(parts, "admin")
	}
	switch n := len(u.Memberships); {
	case n == 1:
		parts = append(parts, "member of 1 project")
	case n > 1:
		parts = append(parts, fmt.Sprintf("member of %d projects", n))
	case !u.IsAdmin:
		parts = append(parts, "no projects yet: an admin adds you to one")
	}
	return u.Username + " (" + strings.Join(parts, ", ") + ")"
}

// machineTokenName is the name of this machine's token: cli@<hostname>.
func machineTokenName() string {
	host, err := os.Hostname()
	if host = strings.TrimSpace(host); err != nil || host == "" {
		return "cli"
	}
	return truncateRunes("cli@"+host, maxTokenName)
}

// osUsername is the login name of the operating system's user.
func osUsername() string {
	for _, k := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// line asks for one line; def is taken on an empty answer.
func (li *loginInput) line(label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(li.g.stderr, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(li.g.stderr, "%s: ", label)
	}
	line, err := li.r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if v := strings.TrimSpace(line); v != "" {
		return v, nil
	}
	if def == "" {
		return "", fmt.Errorf("no %s given", strings.ToLower(label))
	}
	return def, nil
}

// secret asks for a secret: without echo on a terminal, else as a plain line. Only the line end
// is cut: spaces belong to the secret.
func (li *loginInput) secret(label string) (string, error) {
	fmt.Fprintf(li.g.stderr, "%s: ", label)
	if f, ok := li.in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(li.g.stderr)
		if err != nil {
			return "", exitWith(ExitError, fmt.Errorf("read the %s: %w", strings.ToLower(label), err))
		}
		return string(b), nil
	}
	line, err := li.r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", exitWith(ExitError, fmt.Errorf("read the %s: %w", strings.ToLower(label), err))
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// stdin reads a secret from standard input: its first line (at most maxSecretInput bytes).
func (li *loginInput) stdin(what string) (string, error) {
	b, err := io.ReadAll(io.LimitReader(li.r, maxSecretInput+1))
	if err != nil {
		return "", exitWith(ExitError, fmt.Errorf("read the %s: %w", what, err))
	}
	if len(b) > maxSecretInput {
		return "", exitWith(ExitError, fmt.Errorf("the input is too long for a %s", what))
	}
	first, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimRight(first, "\r"), nil
}

// newPassword asks for a new password twice, again when the two differ.
func (li *loginInput) newPassword() (string, error) {
	for range newPasswordAttempts {
		a, err := li.secret("New password (at least 12 characters)")
		if err != nil {
			return "", err
		}
		if a == "" {
			return "", exitWith(ExitError, errors.New("no new password given"))
		}
		b, err := li.secret("Repeat the new password")
		if err != nil {
			return "", err
		}
		if a == b {
			return a, nil
		}
		li.g.logf("! The passwords differ.")
	}
	return "", exitWith(ExitError, errors.New("the new passwords differ"))
}
