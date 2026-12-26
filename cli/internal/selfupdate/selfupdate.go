package selfupdate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// maxBinary bounds the download of a CLI build (they are about 20 MiB).
	maxBinary = 256 << 20
	// maxSums bounds the download of SHA256SUMS.
	maxSums = 64 << 10
	// probeTimeout bounds the run of the downloaded binary that checks it works here.
	probeTimeout = 30 * time.Second
)

// ErrUnsupportedPlatform means the server serves no build for this operating system or
// architecture (it serves linux and darwin on amd64 and arm64).
var ErrUnsupportedPlatform = errors.New("unsupported platform")

// Platform is the name of the server's build for goos and goarch ("linux-amd64"), or
// ErrUnsupportedPlatform.
func Platform(goos, goarch string) (string, error) {
	switch {
	case goos != "linux" && goos != "darwin":
		return "", fmt.Errorf("%w: the server serves linux and darwin builds, not %s", ErrUnsupportedPlatform, goos)
	case goarch != "amd64" && goarch != "arm64":
		return "", fmt.Errorf("%w: the server serves amd64 and arm64 builds, not %s", ErrUnsupportedPlatform, goarch)
	}
	return goos + "-" + goarch, nil
}

// Checksum returns the SHA-256 that sums (sha256sum's format: "<hex>  <name>", "*<name>" in
// binary mode) lists for name.
func Checksum(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 || strings.TrimPrefix(f[1], "*") != name {
			continue
		}
		sum := strings.ToLower(f[0])
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size {
			return "", fmt.Errorf("the checksum of %s is no SHA-256: %q", name, f[0])
		}
		return sum, nil
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s is not listed in the checksums", name)
}

// Target is the file the running CLI was started from, symbolic links resolved (the lfr link
// points to leuchtfeuer): the file an update replaces.
func Target() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("could not find the running CLI: %w", err)
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p, nil
}

// Updater downloads the server's build and puts it in place of the running CLI.
type Updater struct {
	// BaseURL is the server URL (https://leuchtfeuer.example.com).
	BaseURL string
	// HTTP is the client of the downloads; nil: a client with a 5 minute time limit. Either way a
	// redirect from https to plain http is refused.
	HTTP      *http.Client
	UserAgent string
	// GOOS and GOARCH name the build to fetch.
	GOOS, GOARCH string
	// Probe runs the downloaded file and returns the version it reports; nil: `<file> --version`.
	Probe func(ctx context.Context, path string) (string, error)
}

// Install downloads the build for u.GOOS and u.GOARCH, checks it against the server's SHA256SUMS
// and that it runs here, and renames it over target (atomic: it lands next to target first, and
// a running CLI keeps its old file). It returns the version the new build reports. Nothing is
// changed when a step fails.
func (u *Updater) Install(ctx context.Context, target string) (string, error) {
	platform, err := Platform(u.GOOS, u.GOARCH)
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(u.BaseURL, "/")
	if p, err := url.Parse(base); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return "", fmt.Errorf("invalid server URL %q: want https://host[:port][/path]", u.BaseURL)
	}
	// Created first: a directory the user may not write to fails before the download.
	tmp, err := os.CreateTemp(filepath.Dir(target), ".leuchtfeuer-update-*")
	if err != nil {
		return "", fmt.Errorf("could not write next to %s: %w", target, err)
	}
	tmpPath := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hash := sha256.New()
	binURL := base + "/api/v1/downloads/cli/" + u.GOOS + "/" + u.GOARCH
	if err := u.get(ctx, binURL, io.MultiWriter(tmp, hash), maxBinary); err != nil {
		return "", err
	}
	var sums bytes.Buffer
	if err := u.get(ctx, base+"/api/v1/downloads/cli/SHA256SUMS", &sums, maxSums); err != nil {
		return "", err
	}
	want, err := Checksum(sums.Bytes(), platform+"/leuchtfeuer")
	if err != nil {
		return "", fmt.Errorf("SHA256SUMS of %s: %w", base, err)
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		return "", fmt.Errorf("checksum mismatch for %s: expected %s, got %s", binURL, want, got)
	}
	if err := tmp.Chmod(0o755); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	probe := u.Probe
	if probe == nil {
		probe = runVersion
	}
	got, err := probe(ctx, tmpPath)
	if err != nil {
		return "", fmt.Errorf("the downloaded CLI does not run on this machine: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return "", fmt.Errorf("could not replace %s: %w", target, err)
	}
	done = true
	return got, nil
}

// get downloads rawURL into w, at most limit bytes.
func (u *Updater) get(ctx context.Context, rawURL string, w io.Writer, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	if u.UserAgent != "" {
		req.Header.Set("User-Agent", u.UserAgent)
	}
	resp, err := u.client().Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("download %s: HTTP %d %s", rawURL, resp.StatusCode, errorDetail(detail))
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return fmt.Errorf("download %s: %w", rawURL, err)
	case n > limit:
		return fmt.Errorf("download %s: larger than %d MiB", rawURL, limit>>20)
	}
	return nil
}

func (u *Updater) client() *http.Client {
	c := http.Client{Timeout: 5 * time.Minute}
	if u.HTTP != nil {
		c = *u.HTTP
	}
	next := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return fmt.Errorf("refused redirect from https to %s", req.URL.Redacted())
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &c
}

// errorDetail is the readable part of an error answer: the API's {"detail": "…"}, else its text,
// on one line without control characters.
func errorDetail(body []byte) string {
	s := strings.TrimSpace(string(body))
	var e struct {
		Detail string `json:"detail"`
	}
	if json.Unmarshal(body, &e) == nil && e.Detail != "" {
		s = e.Detail
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// runVersion runs `<path> --version` and returns the version it prints ("leuchtfeuer version X").
func runVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		if msg != "" {
			return "", fmt.Errorf("%w: %s", err, msg)
		}
		return "", err
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	f := strings.Fields(line)
	if len(f) == 0 {
		return "", errors.New("it printed no version")
	}
	return f[len(f)-1], nil
}
