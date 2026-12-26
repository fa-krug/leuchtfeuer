package main

// Errors and exit codes shared by every command.
//
// Commands return errors; main turns them into an exit code and a message (reportError). The API:
//
//   - exitWith(code, err): an error with an explicit exit code; exitWith(ExitGateFailed, nil) exits 1
//     without a message.
//   - usageErrorf / usageError(err, hint): exit 2, machine code "usage"; the hint (default: see
//     '<cmd> --help') is printed on its own line.
//   - notFoundErrorf: exit 4, "not_found". authErrorf: exit 3, "unauthenticated".
//   - withHint(err, hint): adds a hint, printed after the message (and as "hint" in JSON).
//   - exitCodeFor(err): the exit code main uses. Errors wrapped with exitWith(ExitError, …) (the
//     generic code) are refined by what they wrap: an API answer 401/403 exits 3, 404 (or an
//     unknown id prefix) 4, an unreachable server or a timeout 5. An explicit code other than
//     ExitError always wins.
//
// With --json a failed command prints one JSON line on stderr instead of the text:
// {"error":{"code":"…","message":"…","hint":"…"}}.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// Exit codes (documented in the root help).
const (
	ExitOK = 0
	// ExitGateFailed: a quality gate or a check failed (run, precommit, doctor, …).
	ExitGateFailed = 1
	// ExitError: a usage error (unknown flag, missing argument) or any error not listed below.
	ExitError = 2
	// ExitUsage is ExitError: usage errors exit 2.
	ExitUsage = ExitError
	// ExitAuth: not authenticated or not allowed (no token, HTTP 401 or 403).
	ExitAuth = 3
	// ExitNotFound: what was asked for does not exist (HTTP 404, an unknown id).
	ExitNotFound = 4
	// ExitUnreachable: the server could not be reached or did not answer in time.
	ExitUnreachable = 5
)

// Machine codes of errors (the "code" of the JSON error line).
const (
	codeCheckFailed     = "check_failed"
	codeUsage           = "usage"
	codeError           = "error"
	codeUnauthenticated = "unauthenticated"
	codeForbidden       = "forbidden"
	codeNotFound        = "not_found"
	codeUnreachable     = "unreachable"
	codeTimeout         = "timeout"
	codeCancelled       = "cancelled"
)

// exitError carries an exit code, a machine code and a hint through cobra.
type exitError struct {
	code int
	err  error
	// kind is the machine code ("" = derived from the code and the wrapped error).
	kind string
	hint string
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit code %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

// exitWith returns err with an explicit exit code (nil err: exit without a message).
func exitWith(code int, err error) error { return &exitError{code: code, err: err} }

// usageError marks err as a usage error (exit 2); hint is printed on its own line.
func usageError(err error, hint string) error {
	return &exitError{code: ExitUsage, err: err, kind: codeUsage, hint: hint}
}

// usageErrorf is a usage error (exit 2) with a formatted message.
func usageErrorf(format string, args ...any) error {
	return usageError(fmt.Errorf(format, args...), "")
}

// notFoundErrorf: what was asked for does not exist (exit 4).
func notFoundErrorf(format string, args ...any) error {
	return &exitError{code: ExitNotFound, err: fmt.Errorf(format, args...), kind: codeNotFound}
}

// authErrorf: not authenticated or not allowed (exit 3).
func authErrorf(format string, args ...any) error {
	return &exitError{code: ExitAuth, err: fmt.Errorf(format, args...), kind: codeUnauthenticated}
}

// withHint adds a hint to err (kept: its exit code).
func withHint(err error, hint string) error {
	if err == nil {
		return nil
	}
	var ee *exitError
	if errors.As(err, &ee) {
		return &exitError{code: ee.code, err: err, kind: ee.kind, hint: hint}
	}
	return &exitError{code: ExitError, err: err, hint: hint}
}

// errorInfo is how a failed command is reported.
type errorInfo struct {
	exit    int
	code    string
	message string
	hint    string
}

// exitCodeFor is the exit code of a command's error.
func exitCodeFor(err error) int { return describeError(err, nil, "").exit }

// describeError classifies err. cmd is the command that ran (nil: unknown) and urlSource names
// where the server URL came from, for the hint of an unreachable server.
func describeError(err error, cmd *cobra.Command, urlSource string) errorInfo {
	if err == nil {
		return errorInfo{exit: ExitOK}
	}
	info := errorInfo{exit: ExitError, code: codeError, message: err.Error()}
	var ee *exitError
	explicit := false
	if errors.As(err, &ee) {
		if ee.err == nil {
			info.message = ""
		}
		if ee.code != ExitError {
			info.exit, explicit = ee.code, true
			info.code = codeForExit(ee.code)
		}
		if ee.kind != "" {
			info.code = ee.kind
		}
		info.hint = ee.hint
	}
	if urlSource == "" {
		urlSource = upload.EnvURL
	}
	var (
		ue  *upload.UnreachableError
		ae  *upload.APIError
		nf  *api.NotFoundIDError
		amb *api.AmbiguousIDError
	)
	switch {
	case errors.As(err, &ue):
		// The message stays whole: the command's prefix ("upload: ") and Go's wording of the
		// transport error are what the server matches in CI logs (services/pipeline_check.py).
		info.code = codeUnreachable
		if ue.Timeout {
			info.code = codeTimeout
		}
		if info.hint == "" {
			info.hint = unreachableHint(ue, urlSource)
		}
		if !explicit {
			info.exit = ExitUnreachable
		}
	case errors.Is(err, context.DeadlineExceeded):
		info.code = codeTimeout
		if !explicit {
			info.exit = ExitUnreachable
		}
	case errors.Is(err, context.Canceled) || errors.Is(err, errLoginCancelled):
		info.code = codeCancelled
	case errors.As(err, &ae) && (ae.Status == 401 || ae.Status == 403):
		info.code = codeUnauthenticated
		if ae.Status == 403 {
			info.code = codeForbidden
		}
		if !explicit {
			info.exit = ExitAuth
		}
	case errors.As(err, &ae) && ae.Status == 404, errors.As(err, &nf):
		info.code = codeNotFound
		if !explicit {
			info.exit = ExitNotFound
		}
	case errors.As(err, &amb):
		info.code = codeUsage
	case ee == nil && isCobraUsageError(err):
		info.code = codeUsage
		if cmd != nil && !strings.Contains(info.message, "--help") {
			info.hint = seeHelp(cmd)
		}
	}
	if ee != nil && ee.kind != "" {
		info.code = ee.kind
	}
	return info
}

// codeForExit is the machine code of an explicit exit code.
func codeForExit(code int) string {
	switch code {
	case ExitGateFailed:
		return codeCheckFailed
	case ExitAuth:
		return codeUnauthenticated
	case ExitNotFound:
		return codeNotFound
	case ExitUnreachable:
		return codeUnreachable
	}
	return codeError
}

func unreachableHint(ue *upload.UnreachableError, urlSource string) string {
	if ue.Timeout {
		return "the server is slow or unreachable: try again, raise --timeout (or LEUCHTFEUER_TIMEOUT), or run leuchtfeuer doctor"
	}
	return "check " + urlSource + " or run leuchtfeuer doctor"
}

// isCobraUsageError recognizes the argument and flag errors cobra returns as plain errors.
func isCobraUsageError(err error) bool {
	msg := err.Error()
	for _, p := range []string{"unknown command ", "unknown flag", "unknown shorthand flag", "required flag(s)",
		"if any flags in the group", "at least one of the flags in the group", "accepts ", "requires at least",
		"requires at most", "flag needs an argument", "invalid argument "} {
		if strings.HasPrefix(msg, p) {
			return true
		}
	}
	return false
}

// seeHelp is the hint of a usage error.
func seeHelp(cmd *cobra.Command) string {
	return "see '" + cmd.CommandPath() + " --help'"
}

// reportError prints a failed command's error on w (text, or one JSON line when the command ran
// with --json) and returns the exit code.
func reportError(w io.Writer, err error, cmd *cobra.Command, urlSource string) int {
	info := describeError(err, cmd, urlSource)
	if info.exit == ExitOK {
		return ExitOK
	}
	if wantsJSON(cmd) {
		if info.message == "" {
			if info.exit == ExitGateFailed {
				return info.exit // the command's JSON on stdout says why
			}
			info.message = fmt.Sprintf("exit code %d", info.exit)
		}
		type body struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Hint    string `json:"hint,omitempty"`
		}
		b, mErr := json.Marshal(map[string]body{"error": {Code: info.code, Message: info.message, Hint: info.hint}})
		if mErr == nil {
			fmt.Fprintln(w, string(b))
			return info.exit
		}
	}
	if info.message == "" {
		return info.exit
	}
	switch {
	case info.hint == "":
		fmt.Fprintln(w, "leuchtfeuer:", info.message)
	case info.code == codeUsage:
		fmt.Fprintf(w, "leuchtfeuer: %s\n%s\n", info.message, info.hint)
	case info.code == codeUnreachable || info.code == codeTimeout:
		// The message ends with Go's error text: a dash keeps the hint apart from it.
		fmt.Fprintf(w, "leuchtfeuer: %s — %s\n", info.message, info.hint)
	default:
		fmt.Fprintf(w, "leuchtfeuer: %s: %s\n", info.message, info.hint)
	}
	return info.exit
}

// wantsJSON reports whether cmd ran with --json.
func wantsJSON(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	f := cmd.Flags().Lookup("json")
	return f != nil && f.Changed && f.Value.String() == "true"
}

// flagError is the root's flag error func: a usage error that points at the command's help.
func flagError(cmd *cobra.Command, err error) error {
	return usageError(err, seeHelp(cmd))
}

// wrapArgs makes the argument validators of cmd and its subcommands return usage errors that point
// at the command's help. The root keeps cobra's own check (unknown commands with suggestions).
func wrapArgs(cmd *cobra.Command) {
	for _, sub := range cmd.Commands() {
		wrapArgs(sub)
	}
	if cmd.Args == nil || !cmd.HasParent() {
		return
	}
	orig := cmd.Args
	cmd.Args = func(c *cobra.Command, args []string) error {
		if err := orig(c, args); err != nil {
			var ee *exitError
			if errors.As(err, &ee) && ee.hint != "" {
				return err
			}
			return usageError(err, seeHelp(c))
		}
		return nil
	}
}
