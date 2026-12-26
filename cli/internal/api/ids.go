package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// Ids are UUIDs; people may type a unique prefix of one instead.

// MinIDPrefix is the shortest id prefix accepted.
const MinIDPrefix = 6

// ShortIDLen is how many characters of an id the tables show.
const ShortIDLen = 8

// prefixFallbackMax bounds the listing used when the server ignores id_prefix.
const prefixFallbackMax = 5000

// IDMatch is one id a prefix matched, with a line that describes it.
type IDMatch struct {
	ID, Label string
}

// AmbiguousIDError means a prefix matches several ids.
type AmbiguousIDError struct {
	Kind, Prefix string
	Matches      []IDMatch
}

func (e *AmbiguousIDError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s id %q is ambiguous, it matches %d: use a longer prefix", e.Kind, e.Prefix, len(e.Matches))
	for _, m := range e.Matches {
		fmt.Fprintf(&b, "\n  %s  %s", m.ID, m.Label)
	}
	return b.String()
}

// NotFoundIDError means no id starts with the prefix.
type NotFoundIDError struct {
	Kind, Prefix, Hint string
}

func (e *NotFoundIDError) Error() string {
	msg := fmt.Sprintf("no %s id starts with %q", e.Kind, e.Prefix)
	if e.Hint != "" {
		msg += " (" + e.Hint + ")"
	}
	return msg
}

// ShortID cuts an id to the length the tables show.
func ShortID(id string) string {
	if len(id) > ShortIDLen {
		return id[:ShortIDLen]
	}
	return id
}

// NormalizeIDPrefix checks ref as a full id or an id prefix (hex digits and the UUID's dashes, at
// least MinIDPrefix hex digits) and returns it in lower case.
func NormalizeIDPrefix(kind, ref string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(ref))
	if IsUUID(p) {
		return p, nil
	}
	digits := 0
	valid := len(p) <= 36
	for i, r := range p {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
			digits++
		case r == '-' && (i == 8 || i == 13 || i == 18 || i == 23):
		default:
			valid = false
		}
	}
	if !valid {
		digits = 0
	}
	if digits < MinIDPrefix {
		return "", fmt.Errorf("%q is not %s %s id: give the id or at least its first %d characters", ref, article(kind), kind, MinIDPrefix)
	}
	return p, nil
}

// article is "an" before a vowel, else "a".
func article(word string) string {
	if word != "" && strings.ContainsRune("aeiou", rune(word[0])) {
		return "an"
	}
	return "a"
}

// pick returns the one id among candidates that starts with prefix.
func pick(kind, prefix, hint string, candidates []IDMatch) (string, error) {
	var found []IDMatch
	seen := map[string]bool{}
	for _, c := range candidates {
		if strings.HasPrefix(strings.ToLower(c.ID), prefix) && !seen[c.ID] {
			seen[c.ID] = true
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return "", &NotFoundIDError{Kind: kind, Prefix: prefix, Hint: hint}
	case 1:
		return found[0].ID, nil
	}
	return "", &AmbiguousIDError{Kind: kind, Prefix: prefix, Matches: found}
}

// allMatch reports whether every candidate starts with prefix (false: the server ignored
// id_prefix and listed everything).
func allMatch(prefix string, candidates []IDMatch) bool {
	for _, c := range candidates {
		if !strings.HasPrefix(strings.ToLower(c.ID), prefix) {
			return false
		}
	}
	return true
}

func eventMatches(events []Event) []IDMatch {
	out := make([]IDMatch, 0, len(events))
	for _, e := range events {
		label := e.Type
		if n := deref(e.Project.Name); n != "" {
			label += "  " + n
		}
		label += "  " + oneLine(e.Summary, 70)
		out = append(out, IDMatch{ID: e.ID, Label: label})
	}
	return out
}

// ResolveEventID turns a reference to an event into the full id of the event, for a change of
// its state: an event id or a unique prefix of one, a problem's full id or its URL
// (<server>/problems/<problem-id>, the link notifications carry), which stand for the problem's
// latest event. A prefix of a problem id counts only with problemPrefix: a mistyped event prefix
// must not close an unrelated problem (read-only lookups use ResolveEvent, which allows it).
// viaProblem is the problem's latest event when the reference named a problem.
func (c *Client) ResolveEventID(ctx context.Context, ref string, problemPrefix bool) (id string, viaProblem *Event, err error) {
	if pid, ok := ProblemIDFromURL(ref); ok {
		e, err := c.problemEvent(ctx, pid)
		if err != nil {
			return "", nil, err
		}
		return e.ID, e, nil
	}
	p, err := NormalizeIDPrefix(eventKind, ref)
	if err != nil {
		return "", nil, err
	}
	if IsUUID(p) {
		e, err := c.Event(ctx, p)
		if !isNotFound(err) {
			if err != nil {
				return "", nil, err
			}
			return e.ID, nil, nil
		}
		if e, err = c.Problem(ctx, p); isNotFound(err) {
			return "", nil, &NotFoundIDError{Kind: eventKind, Prefix: p, Hint: "leuchtfeuer inbox --all lists them"}
		} else if err != nil {
			return "", nil, err
		}
		return e.ID, e, nil
	}
	id, err = c.eventIDByPrefix(ctx, p)
	if !isNotFound(err) {
		return id, nil, err
	}
	if !problemPrefix {
		return "", nil, &NotFoundIDError{Kind: "event", Prefix: p,
			Hint: "leuchtfeuer inbox --all lists them; a problem needs its full id or its link"}
	}
	pid, err := c.problemIDByPrefix(ctx, p)
	if err != nil {
		return "", nil, err
	}
	e, err := c.Problem(ctx, pid)
	if err != nil {
		return "", nil, err
	}
	return e.ID, e, nil
}

// problemEvent fetches the latest event of the problem id (GET /api/v1/problems/{id}); an unknown
// problem is a NotFoundIDError that says why a link may not work.
func (c *Client) problemEvent(ctx context.Context, id string) (*Event, error) {
	e, err := c.Problem(ctx, id)
	if isNotFound(err) {
		return nil, &NotFoundIDError{Kind: "problem", Prefix: id, Hint: "the link may be from another server, or the problem is in a project you are no member of"}
	}
	return e, err
}

// eventKind names what ResolveEvent looks for in its errors.
const eventKind = "event or problem"

// ResolveEvent fetches the event a reference names, with its prompt:
//
//   - a problem's URL (…/problems/<problem-id>): the problem's latest event
//     (GET /api/v1/problems/{id})
//   - a full id: the event with that id (GET /api/v1/events/{id}), else the latest event of the
//     problem with that id
//   - an id prefix (at least MinIDPrefix hex digits): the one event whose id starts with it
//     (GET /api/v1/events with id_prefix), else the one problem whose id starts with it (the
//     problem ids of the events, open ones first)
func (c *Client) ResolveEvent(ctx context.Context, ref string) (*Event, error) {
	if id, ok := ProblemIDFromURL(ref); ok {
		return c.problemEvent(ctx, id)
	}
	p, err := NormalizeIDPrefix(eventKind, ref)
	if err != nil {
		return nil, err
	}
	hint := "leuchtfeuer inbox --all lists them"
	if IsUUID(p) {
		e, err := c.Event(ctx, p)
		if !isNotFound(err) {
			return e, err
		}
		if e, err = c.Problem(ctx, p); isNotFound(err) {
			return nil, &NotFoundIDError{Kind: eventKind, Prefix: p, Hint: hint}
		}
		return e, err
	}
	id, err := c.eventIDByPrefix(ctx, p)
	if err == nil {
		return c.Event(ctx, id)
	}
	if !isNotFound(err) {
		return nil, err
	}
	pid, err := c.problemIDByPrefix(ctx, p)
	if err != nil {
		return nil, err
	}
	return c.Problem(ctx, pid)
}

// eventIDByPrefix finds the one event whose id starts with p (a NotFoundIDError when none does).
func (c *Client) eventIDByPrefix(ctx context.Context, p string) (string, error) {
	events, _, err := c.Events(ctx, EventQuery{State: "all", IDPrefix: p}, 50)
	if err != nil {
		return "", err
	}
	cands := eventMatches(events)
	if !allMatch(p, cands) {
		// An older server ignores id_prefix and lists everything.
		if events, _, err = c.Events(ctx, EventQuery{State: "all"}, prefixFallbackMax); err != nil {
			return "", err
		}
		cands = eventMatches(events)
	}
	return pick(eventKind, p, "leuchtfeuer inbox --all lists them", cands)
}

// problemIDByPrefix finds the one problem whose id starts with p among the problems of the open
// events, then of all events.
func (c *Client) problemIDByPrefix(ctx context.Context, p string) (string, error) {
	var err error
	for _, state := range []string{"open", "all"} {
		var events []Event
		if events, _, err = c.Events(ctx, EventQuery{State: state}, prefixFallbackMax); err != nil {
			return "", err
		}
		cands := eventMatches(events)
		for i := range cands {
			cands[i].ID = events[i].ProblemID
		}
		var id string
		if id, err = pick(eventKind, p, "leuchtfeuer inbox --all lists them", cands); err == nil || !isNotFound(err) {
			return id, err
		}
	}
	return "", err
}

// ProblemIDFromURL reads the problem id from a problem's URL (https://host/problems/<id>, also a
// bare /problems/<id> path); ok is false when ref is no such URL.
func ProblemIDFromURL(ref string) (string, bool) {
	_, id, ok := ProblemURLParts(ref)
	return id, ok
}

// ProblemURLParts splits a problem's URL (https://host[/prefix]/problems/<id>) into the server's
// base URL (everything before /problems/, "" for a bare /problems/<id> path) and the problem id;
// ok is false when ref is no such URL. Query and fragment are ignored.
func ProblemURLParts(ref string) (base, id string, ok bool) {
	ref = strings.TrimSpace(ref)
	if !strings.Contains(ref, "://") && !strings.HasPrefix(ref, "/") {
		return "", "", false
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "", "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "problems" && IsUUID(parts[i+1]) {
			if u.Scheme != "" || u.Host != "" {
				base = u.Scheme + "://" + u.Host
				if i > 0 {
					base += "/" + strings.Join(parts[:i], "/")
				}
			}
			return base, strings.ToLower(parts[i+1]), true
		}
	}
	return "", "", false
}

// isNotFound reports whether err says that nothing has the id: an unknown prefix, or a 404.
func isNotFound(err error) bool {
	var nf *NotFoundIDError
	var ae *upload.APIError
	return errors.As(err, &nf) || (errors.As(err, &ae) && ae.Status == http.StatusNotFound)
}

// ResolveToken finds the token an id or a unique id prefix names among the active tokens of every
// kind (GET /api/v1/admin/tokens; only kind ci with ciOnly). A full id needs no request: the
// returned token then has only its id (and kind ci with ciOnly).
func (c *Client) ResolveToken(ctx context.Context, ref string, ciOnly bool) (*Token, error) {
	const kind = "token"
	p, err := NormalizeIDPrefix(kind, ref)
	if err != nil {
		return nil, err
	}
	if IsUUID(p) {
		t := &Token{ID: p}
		if ciOnly {
			t.Kind = "ci"
		}
		return t, nil
	}
	filter := ""
	if ciOnly {
		filter = "ci"
	}
	tokens, err := c.Tokens(ctx, filter, false)
	if err != nil {
		return nil, err
	}
	cands := make([]IDMatch, 0, len(tokens))
	byID := map[string]*Token{}
	for i, t := range tokens {
		byID[t.ID] = &tokens[i]
		label := t.Kind + "  " + t.Name + "  " + t.Prefix
		if t.Username != nil && *t.Username != "" {
			label += "  user " + *t.Username
		}
		cands = append(cands, IDMatch{ID: t.ID, Label: label})
	}
	id, err := pick(kind, p, "leuchtfeuer token list lists them", cands)
	if err != nil {
		return nil, err
	}
	return byID[id], nil
}

// ResolveCIToken finds the CI token of the repository repoID that an id or a unique id prefix
// names (GET /api/v1/repositories/{id}/ci-tokens: maintainers may list them, unlike the admin
// listing ResolveToken uses).
func (c *Client) ResolveCIToken(ctx context.Context, repoID, ref string) (*Token, error) {
	const kind = "token"
	p, err := NormalizeIDPrefix(kind, ref)
	if err != nil {
		return nil, err
	}
	tokens, err := c.CITokens(ctx, repoID)
	if err != nil {
		return nil, err
	}
	cands := make([]IDMatch, 0, len(tokens))
	byID := map[string]*Token{}
	for i, t := range tokens {
		if t.RevokedAt != nil {
			continue
		}
		byID[t.ID] = &tokens[i]
		cands = append(cands, IDMatch{ID: t.ID, Label: "ci  " + t.Name + "  " + t.Prefix})
	}
	id, err := pick(kind, p, "the web UI's repository page lists them; admins: leuchtfeuer token list --kind ci", cands)
	if err != nil {
		return nil, err
	}
	t := byID[id]
	t.Kind = "ci"
	return t, nil
}

// ResolveSubscriptionID turns a subscription id or a unique prefix of one into the full id (GET
// /api/v1/subscriptions; a full id needs no request).
func (c *Client) ResolveSubscriptionID(ctx context.Context, ref string) (string, error) {
	const kind = "subscription"
	p, err := NormalizeIDPrefix(kind, ref)
	if err != nil || IsUUID(p) {
		return p, err
	}
	subs, err := c.Subscriptions(ctx, "")
	if err != nil {
		return "", err
	}
	cands := make([]IDMatch, 0, len(subs))
	for _, s := range subs {
		target := deref(s.Email)
		if s.Kind != "email" {
			target = deref(s.Format)
		}
		cands = append(cands, IDMatch{ID: s.ID, Label: s.Kind + "  " + s.Name + "  " + target})
	}
	return pick(kind, p, "leuchtfeuer subscribe list lists them", cands)
}

// FindingScope narrows the prefix search of findings to a project or repository (ids).
type FindingScope struct {
	ProjectID, RepositoryID string
}

func findingMatches(items []Finding) []IDMatch {
	out := make([]IDMatch, 0, len(items))
	for _, f := range items {
		loc := f.File
		if f.RepositoryPath != nil && *f.RepositoryPath != "" {
			loc = *f.RepositoryPath + " " + loc
		}
		out = append(out, IDMatch{ID: f.ID, Label: f.Severity + "  " + f.Tool + ":" + f.RuleID + "  " + oneLine(loc, 60)})
	}
	return out
}

// ResolveFindingID turns a finding id or a unique prefix of one into the full id (GET
// /api/v1/findings with id_prefix and include_fixed, in scope; a full id needs no request).
func (c *Client) ResolveFindingID(ctx context.Context, ref string, scope FindingScope) (string, error) {
	const kind = "finding"
	p, err := NormalizeIDPrefix(kind, ref)
	if err != nil || IsUUID(p) {
		return p, err
	}
	hint := "leuchtfeuer findings lists them; --project or --repo narrow the search"
	q := FindingQuery{ProjectID: scope.ProjectID, RepositoryID: scope.RepositoryID, IDPrefix: p, IncludeFixed: true, PageSize: 50}
	page, err := c.Findings(ctx, q)
	if err != nil {
		return "", err
	}
	cands := findingMatches(page.Items)
	if !allMatch(p, cands) {
		q.IDPrefix = ""
		cands = nil
		for n := 1; len(cands) < prefixFallbackMax; n++ {
			q.Page, q.PageSize = n, 200
			page, err := c.Findings(ctx, q)
			if err != nil {
				return "", err
			}
			cands = append(cands, findingMatches(page.Items)...)
			if len(page.Items) == 0 || len(cands) >= page.Total {
				break
			}
		}
	}
	return pick(kind, p, hint, cands)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
