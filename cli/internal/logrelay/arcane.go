package logrelay

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// Limits of what is read from Arcane.
const (
	maxListBytes    = 16 << 20
	maxMessageBytes = 1 << 20
	dialTimeout     = 30 * time.Second
	// Compose labels of a container.
	labelProject = "com.docker.compose.project"
	labelService = "com.docker.compose.service"
)

// container is an entry of Arcane's container list.
type container struct {
	ID     string            `json:"id"`
	Names  []string          `json:"names"`
	Labels map[string]string `json:"labels"`
	State  string            `json:"state"`
}

// name is the container's name without Docker's leading slash.
func (c container) name() string {
	for _, n := range c.Names {
		if n = strings.TrimPrefix(strings.TrimSpace(n), "/"); n != "" {
			return n
		}
	}
	return shortID(c.ID)
}

// serviceName is "<compose project>/<compose service>", or the container's name outside Compose.
func (c container) serviceName() string {
	project, service := strings.TrimSpace(c.Labels[labelProject]), strings.TrimSpace(c.Labels[labelService])
	if project != "" && service != "" {
		return project + "/" + service
	}
	return c.name()
}

func (r *relay) arcanePath(segments ...string) *url.URL {
	u := *r.arcane
	p := u.Path + "/api/agents/" + url.PathEscape(r.cfg.Environment)
	for _, s := range segments {
		p += "/" + s
	}
	u.Path = p
	return &u
}

func (r *relay) arcaneHeader() http.Header {
	h := http.Header{}
	h.Set("X-API-Key", r.cfg.APIKey)
	h.Set("User-Agent", r.cfg.UserAgent)
	return h
}

// listContainers reads the environment's containers.
func (r *relay) listContainers(ctx context.Context) ([]container, error) {
	u := r.arcanePath("containers")
	u.RawQuery = url.Values{"limit": {"200"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header = r.arcaneHeader()
	req.Header.Set("Accept", "application/json")
	resp, err := r.cfg.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Arcane answered %s", resp.Status)
	}
	var doc struct {
		Data []container `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode the container list: %w", err)
	}
	return doc.Data, nil
}

// message is one log line of Arcane's stream.
type message struct {
	Level     string `json:"level"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
	Seq       int64  `json:"seq"`
}

// position is where a container's stream was read up to: the last timestamp and the lines seen at it, so a
// reconnect (since = that timestamp) drops what it sends again.
type position struct {
	last time.Time
	seen map[[32]byte]bool
	// skipTo replaces last on the next connect when a line could not be read (too long): that line is
	// skipped instead of being asked for again and again.
	skipTo time.Time
}

// fresh reports whether a line was not handled before, and records it.
func (p *position) fresh(ts time.Time, text, level string) bool {
	if p.last.IsZero() || ts.After(p.last) {
		p.last = ts
		p.seen = map[[32]byte]bool{}
	} else if ts.Before(p.last) {
		return false
	}
	if p.seen == nil {
		p.seen = map[[32]byte]bool{}
	}
	key := sha256.Sum256([]byte(level + "\x00" + text))
	if p.seen[key] {
		return false
	}
	if len(p.seen) < 10_000 {
		p.seen[key] = true
	}
	return true
}

// follow streams one container's logs until ctx ends, reconnecting with backoff.
func (r *relay) follow(ctx context.Context, c container) {
	j := newJoiner(r.cfg.JoinWindow, c, r.ship.add)
	defer j.flush()
	pos := &position{}
	attempt := 0
	for ctx.Err() == nil {
		got, err := r.stream(ctx, c, pos, j)
		j.flush()
		if ctx.Err() != nil {
			return
		}
		if got {
			attempt = 0
		}
		if err != nil {
			r.cfg.Logf("logs arcane: %s: stream ended: %v", c.serviceName(), err)
		}
		if !sleep(ctx, backoff(r.cfg.MinBackoff, r.cfg.MaxBackoff, attempt)) {
			return
		}
		attempt++
	}
}

// stream reads one WebSocket connection to its end. got reports whether a line arrived.
func (r *relay) stream(ctx context.Context, c container, pos *position, j *joiner) (got bool, err error) {
	u := r.arcanePath("ws", "containers", url.PathEscape(c.ID), "logs")
	q := url.Values{"follow": {"true"}, "format": {"json"}, "timestamps": {"true"}, "tail": {"0"}}
	if !pos.skipTo.IsZero() {
		pos.last, pos.seen, pos.skipTo = pos.skipTo, nil, time.Time{}
	}
	if !pos.last.IsZero() {
		q.Set("since", pos.last.UTC().Format(time.RFC3339Nano))
	}
	u.RawQuery = q.Encode()
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}

	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, resp, err := websocket.Dial(dctx, u.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: r.cfg.HTTP.Transport},
		HTTPHeader: r.arcaneHeader(),
	})
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			return false, fmt.Errorf("Arcane answered %s", resp.Status)
		}
		return false, err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(maxMessageBytes)

	type read struct {
		data []byte
		err  error
	}
	reads := make(chan read)
	rctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		for {
			_, data, err := conn.Read(rctx)
			select {
			case reads <- read{data, err}:
			case <-rctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			conn.Close(websocket.StatusNormalClosure, "")
			return got, nil
		case <-timer.C:
			j.flush()
		case rd := <-reads:
			if rd.err != nil {
				if errors.Is(rd.err, websocket.ErrMessageTooBig) {
					// Skip the line that is too long: start the next connection a moment after now.
					pos.skipTo = time.Now().UTC()
				}
				if websocket.CloseStatus(rd.err) == websocket.StatusNormalClosure {
					return got, nil
				}
				return got, rd.err
			}
			for _, m := range decodeMessages(rd.data) {
				got = true
				now := time.Now()
				ts, terr := time.Parse(time.RFC3339Nano, m.Timestamp)
				if terr != nil {
					ts = now
				} else if !pos.fresh(ts, m.Message, m.Level) {
					continue
				}
				if j.add(m.Level, m.Message, ts, now) {
					timer.Reset(r.cfg.JoinWindow)
				}
			}
		}
	}
}

// decodeMessages reads one WebSocket message: a log line object, or an array of them.
func decodeMessages(data []byte) []message {
	var one message
	if err := json.Unmarshal(data, &one); err == nil {
		return []message{one}
	}
	var many []message
	if err := json.Unmarshal(data, &many); err == nil {
		return many
	}
	return nil
}

// backoff is the delay before attempt n (from 0): doubling from min, capped at max, with jitter.
func backoff(minD, maxD time.Duration, n int) time.Duration {
	d := minD
	for range min(n, 30) {
		d *= 2
		if d >= maxD {
			d = maxD
			break
		}
	}
	half := d / 2
	return half + rand.N(half+1)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
