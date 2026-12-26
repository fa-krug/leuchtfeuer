// Package logrelay relays the error lines of the containers an Arcane instance manages to Leuchtfeuer's
// OTLP log endpoint (`leuchtfeuer logs arcane`).
//
// It lists the environment's containers every RefreshInterval and follows the log stream of every running
// one over Arcane's WebSocket. Only error lines are kept (filter.go): stderr lines that do not announce a
// lower level, and lines whose level is ERROR, FATAL or CRITICAL or that mention panic, Traceback or
// Exception. Continuation lines of a stack trace are joined into the record of their head line. Records are
// batched and sent as OTLP/HTTP JSON with service.name "<compose project>/<compose service>" (otlp.go);
// the server groups them into error patterns.
//
// A dropped stream reconnects with backoff and asks for the lines after the last one it saw, so nothing is
// sent twice. Every buffer is bounded: a long line is cut, a long stack trace too, and when Leuchtfeuer is
// unreachable for long the oldest records are dropped (and counted in the log).
package logrelay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Defaults of Config.
const (
	DefaultEnvironment     = "0"
	DefaultRefreshInterval = 60 * time.Second
	DefaultFlushInterval   = 5 * time.Second
	DefaultMaxBatch        = 500
	DefaultJoinWindow      = time.Second
	DefaultMinBackoff      = time.Second
	DefaultMaxBackoff      = 60 * time.Second
)

// Config of a relay.
type Config struct {
	// ArcaneURL is Arcane's base URL, APIKey a key with the container list and container logs permissions and
	// Environment the Arcane environment (default "0", the local one).
	ArcaneURL, APIKey, Environment string
	// IngestURL is Leuchtfeuer's base URL; records go to IngestURL + "/v1/logs".
	IngestURL string
	// IngestToken is an ingest token (lfi_…), sent as Bearer token.
	IngestToken string
	// UserAgent is sent to Arcane (list and WebSocket handshake) and to Leuchtfeuer. Arcane may sit behind a
	// proxy that refuses default client names, so it must not be empty.
	UserAgent string
	// HTTP sends the container list requests and the records; nil uses a client with sane timeouts. The
	// WebSocket streams use its Transport without the client's timeout (a stream lives long).
	HTTP *http.Client
	// RefreshInterval is how often the container list is read (default 60s).
	RefreshInterval time.Duration
	// FlushInterval is how often the batched records are sent (default 5s); MaxBatch caps a request
	// (default 500 records).
	FlushInterval time.Duration
	MaxBatch      int
	// JoinWindow is how long after the previous line of a record a continuation line may come (default 1s).
	JoinWindow time.Duration
	// MinBackoff and MaxBackoff bound the reconnect and resend delays (default 1s and 60s).
	MinBackoff, MaxBackoff time.Duration
	// Logf receives progress and diagnostics (stderr). Keys and tokens never reach it.
	Logf func(format string, args ...any)
}

// Validate reports every required value that is missing, by the name of its environment variable.
func (c Config) Validate() error {
	var errs []error
	for _, v := range []struct{ value, env string }{
		{c.ArcaneURL, "ARCANE_URL"},
		{c.APIKey, "ARCANE_API_KEY"},
		{c.IngestURL, "LEUCHTFEUER_URL"},
		{c.IngestToken, "LEUCHTFEUER_INGEST_TOKEN"},
	} {
		if strings.TrimSpace(v.value) == "" {
			errs = append(errs, fmt.Errorf("%s is not set", v.env))
		}
	}
	return errors.Join(errs...)
}

func (c Config) withDefaults() Config {
	if c.Environment == "" {
		c.Environment = DefaultEnvironment
	}
	if c.UserAgent == "" {
		c.UserAgent = "leuchtfeuer-logs-arcane"
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if c.RefreshInterval <= 0 {
		c.RefreshInterval = DefaultRefreshInterval
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = DefaultFlushInterval
	}
	if c.MaxBatch <= 0 {
		c.MaxBatch = DefaultMaxBatch
	}
	if c.JoinWindow <= 0 {
		c.JoinWindow = DefaultJoinWindow
	}
	if c.MinBackoff <= 0 {
		c.MinBackoff = DefaultMinBackoff
	}
	if c.MaxBackoff < c.MinBackoff {
		c.MaxBackoff = max(DefaultMaxBackoff, c.MinBackoff)
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	return c
}

// baseURL parses an http(s) base URL without a query or fragment.
func baseURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%s must be an http(s) URL", name)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s must not contain credentials", name)
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u, nil
}

// Run relays until ctx ends, then sends what is buffered and returns nil. It returns an error only for a
// configuration it cannot work with.
func Run(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg = cfg.withDefaults()
	arcane, err := baseURL("ARCANE_URL", cfg.ArcaneURL)
	if err != nil {
		return err
	}
	ingest, err := baseURL("LEUCHTFEUER_URL", cfg.IngestURL)
	if err != nil {
		return err
	}
	ingest.Path += "/v1/logs"

	sh := newShipper(cfg, ingest.String())
	shipDone := make(chan struct{})
	go func() {
		defer close(shipDone)
		sh.run()
	}()

	r := &relay{cfg: cfg, arcane: arcane, ship: sh, self: selfID()}
	r.supervise(ctx)
	sh.close()
	<-shipDone
	return nil
}

// relay follows the containers of one Arcane environment.
type relay struct {
	cfg    Config
	arcane *url.URL
	ship   *shipper
	// self is the relay's own container id prefix (its hostname), never followed: its own diagnostics would
	// come back as records.
	self string
}

type follower struct {
	cancel context.CancelFunc
	name   string
}

// supervise keeps one follower per running container until ctx ends, and waits for them to stop.
func (r *relay) supervise(ctx context.Context) {
	var wg sync.WaitGroup
	followers := map[string]*follower{}
	defer func() {
		for _, f := range followers {
			f.cancel()
		}
		wg.Wait()
	}()
	refresh := func() {
		list, err := r.listContainers(ctx)
		if err != nil {
			if ctx.Err() == nil {
				r.cfg.Logf("logs arcane: container list: %v", err)
			}
			return
		}
		running := map[string]container{}
		for _, c := range list {
			if strings.EqualFold(c.State, "running") && c.ID != "" && !r.isSelf(c.ID) {
				running[c.ID] = c
			}
		}
		for id, f := range followers {
			if _, ok := running[id]; !ok {
				r.cfg.Logf("logs arcane: %s stopped or removed", f.name)
				f.cancel()
				delete(followers, id)
			}
		}
		for id, c := range running {
			if _, ok := followers[id]; ok {
				continue
			}
			fctx, cancel := context.WithCancel(ctx)
			f := &follower{cancel: cancel, name: c.serviceName()}
			followers[id] = f
			r.cfg.Logf("logs arcane: following %s (%s)", f.name, shortID(id))
			wg.Go(func() { r.follow(fctx, c) })
		}
	}
	refresh()
	ticker := time.NewTicker(r.cfg.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

func (r *relay) isSelf(id string) bool { return r.self != "" && strings.HasPrefix(id, r.self) }

var containerHostname = regexp.MustCompile(`^[0-9a-f]{12}$`)

// selfID is the relay's own container id prefix: Docker sets a container's hostname to its short id.
func selfID() string {
	h, err := os.Hostname()
	if err != nil || !containerHostname.MatchString(h) {
		return ""
	}
	return h
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
