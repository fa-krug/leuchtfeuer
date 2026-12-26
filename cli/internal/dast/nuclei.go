package dast

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
)

// nucleiInput is everything Nuclei's command line is built from.
type nucleiInput struct {
	Target     string // the base URL ("" when List is set)
	List       string // a file of URLs (focused routes)
	Templates  string
	Lists      nucleiLists
	Rate       float64
	ProxyURL   string
	Output     string
	HeaderFile string // the session headers, one "Name: value" per line ("" anonymous)
	Active     bool   // DAST (fuzzing) templates
}

// nucleiArgs is Nuclei's command line: the curated templates (dos, intrusive and code templates excluded),
// DAST templates only when active, the run's rate, the local proxy, no update check and no interactsh
// (it would reach a third-party host). Session headers come from a file, never the command line.
func nucleiArgs(in nucleiInput) []string {
	args := []string{"-jsonl", "-o", in.Output}
	if in.List != "" {
		args = append(args, "-l", in.List)
	} else {
		args = append(args, "-u", in.Target)
	}
	args = append(args,
		"-t", in.Templates,
		"-etags", strings.Join(in.Lists.ExcludeTags, ","),
		"-ept", strings.Join(in.Lists.ExcludeProtocols, ","),
		"-severity", strings.Join(in.Lists.Severities, ","),
		"-rl", strconv.Itoa(max(1, int(in.Rate))),
		"-proxy", in.ProxyURL,
		"-silent", "-disable-update-check", "-no-interactsh",
	)
	if in.Active {
		args = append(args, "-dast")
	}
	if in.HeaderFile != "" {
		args = append(args, "-H", in.HeaderFile)
	}
	return args
}

// headerFile renders session headers as Nuclei's -H file: one "Name: value" per line, sorted.
func headerFile(headers map[string]string) string {
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ": " + headers[n] + "\n")
	}
	return b.String()
}

// routeURLs are the URLs of focused routes for Nuclei's list (placeholders filled with 1).
func routeURLs(t *Run, routes []route) []string {
	base := t.origin + t.target.EscapedPath()
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		u := base + placeholderPattern.ReplaceAllString(r.path, "1")
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

// runNuclei runs Nuclei through the run's local proxy in a private temporary directory (removed afterwards:
// it holds the session) and imports its JSON lines.
func (s *Engine) runNuclei(ctx context.Context, t *Run, sc *scan, proxy *localProxy) ([]dynamic.Result, error) {
	dir, err := os.MkdirTemp("", "leuchtfeuer-nuclei-")
	if err != nil {
		return nil, fmt.Errorf("nuclei: %w", err)
	}
	defer os.RemoveAll(dir)
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		return nil, fmt.Errorf("nuclei: %w", err)
	}
	in := nucleiInput{
		Target:    t.target.String(),
		Templates: s.cfg.NucleiTemplates,
		Lists:     catalogNucleiLists(),
		Rate:      t.rate,
		ProxyURL:  proxy.url(),
		Output:    filepath.Join(dir, "out.jsonl"),
		Active:    sc.active,
	}
	if len(sc.routes) > 0 {
		in.List = filepath.Join(dir, "targets.txt")
		if err := os.WriteFile(in.List, []byte(strings.Join(routeURLs(t, sc.routes), "\n")+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("nuclei: %w", err)
		}
	}
	if headers := sessionHeaders(sc.identity); len(headers) > 0 {
		in.HeaderFile = filepath.Join(dir, "headers.txt")
		if err := os.WriteFile(in.HeaderFile, []byte(headerFile(headers)), 0o600); err != nil {
			return nil, fmt.Errorf("nuclei: %w", err)
		}
	}
	out := newTailBuffer(maxToolOutputTail)
	runErr := s.cfg.Exec(ctx, Command{
		Path: s.cfg.Nuclei, Args: nucleiArgs(in), Dir: dir, Env: toolEnv(home, proxy.url()), Stdout: out, Stderr: out,
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	data, readErr := os.ReadFile(in.Output)
	if errors.Is(readErr, fs.ErrNotExist) {
		data, readErr = nil, nil // Nuclei writes its output only when it finds something
	}
	var results []dynamic.Result
	if readErr == nil && len(data) > 0 {
		if results, err = s.cfg.ImportNuclei(data); err != nil {
			return nil, fmt.Errorf("read Nuclei's output: %w", err)
		}
	}
	switch {
	case runErr != nil:
		return results, fmt.Errorf("nuclei failed (%v): %s", runErr, tail(out.String()))
	case readErr != nil:
		return nil, fmt.Errorf("nuclei: %w", readErr)
	}
	return results, nil
}
