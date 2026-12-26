package logrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Limits of the batches sent to Leuchtfeuer.
const (
	maxBuffered    = 10_000
	maxBatchBytes  = 3 << 20
	maxRetryAfter  = 5 * time.Minute
	finalFlushTime = 10 * time.Second
	scopeName      = "leuchtfeuer-logs-arcane"
)

// OTLP/HTTP JSON (ExportLogsServiceRequest), the parts the relay sends.
type (
	otlpRequest struct {
		ResourceLogs []resourceLogs `json:"resourceLogs"`
	}
	resourceLogs struct {
		Resource  otlpResource `json:"resource"`
		ScopeLogs []scopeLogs  `json:"scopeLogs"`
	}
	otlpResource struct {
		Attributes []keyValue `json:"attributes"`
	}
	scopeLogs struct {
		Scope      otlpScope   `json:"scope"`
		LogRecords []logRecord `json:"logRecords"`
	}
	otlpScope struct {
		Name string `json:"name"`
	}
	logRecord struct {
		TimeUnixNano         string     `json:"timeUnixNano"`
		ObservedTimeUnixNano string     `json:"observedTimeUnixNano"`
		SeverityNumber       int        `json:"severityNumber"`
		SeverityText         string     `json:"severityText"`
		Body                 anyValue   `json:"body"`
		Attributes           []keyValue `json:"attributes"`
	}
	keyValue struct {
		Key   string   `json:"key"`
		Value anyValue `json:"value"`
	}
	anyValue struct {
		StringValue string `json:"stringValue"`
	}
)

func attr(key, value string) keyValue { return keyValue{Key: key, Value: anyValue{StringValue: value}} }

func severityText(n int) string {
	if n >= severityFatal {
		return "FATAL"
	}
	return "ERROR"
}

// encode builds the request of a batch: one resourceLogs per service, in the order the services first appear.
func encode(batch []record) ([]byte, error) {
	var req otlpRequest
	index := map[string]int{}
	for _, r := range batch {
		i, ok := index[r.Service]
		if !ok {
			i = len(req.ResourceLogs)
			index[r.Service] = i
			req.ResourceLogs = append(req.ResourceLogs, resourceLogs{
				Resource:  otlpResource{Attributes: []keyValue{attr("service.name", r.Service)}},
				ScopeLogs: []scopeLogs{{Scope: otlpScope{Name: scopeName}}},
			})
		}
		sl := &req.ResourceLogs[i].ScopeLogs[0]
		sl.LogRecords = append(sl.LogRecords, logRecord{
			TimeUnixNano:         strconv.FormatInt(r.Time.UnixNano(), 10),
			ObservedTimeUnixNano: strconv.FormatInt(r.Observed.UnixNano(), 10),
			SeverityNumber:       r.Severity,
			SeverityText:         severityText(r.Severity),
			Body:                 anyValue{StringValue: r.Body},
			Attributes:           []keyValue{attr("container.id", r.ContainerID), attr("container.name", r.ContainerName)},
		})
	}
	return json.Marshal(req)
}

// shipper batches records and sends them to Leuchtfeuer.
type shipper struct {
	cfg Config
	url string
	in  chan record

	buf       []record
	dropped   int
	attempt   int
	retryAt   time.Time
	lastNotes string
}

func newShipper(cfg Config, url string) *shipper {
	return &shipper{cfg: cfg, url: url, in: make(chan record, 1024)}
}

// add queues a record. It must not be called after close.
func (s *shipper) add(r record) { s.in <- r }

// close ends run after a last flush.
func (s *shipper) close() { close(s.in) }

func (s *shipper) run() {
	ticker := time.NewTicker(s.cfg.FlushInterval)
	defer ticker.Stop()
	for {
		select {
		case r, ok := <-s.in:
			if !ok {
				s.final()
				return
			}
			s.push(r)
			if len(s.buf) >= s.cfg.MaxBatch {
				s.flush(context.Background())
			}
		case <-ticker.C:
			s.flush(context.Background())
		}
	}
}

// push buffers a record; beyond maxBuffered the oldest are dropped.
func (s *shipper) push(r record) {
	s.buf = append(s.buf, r)
	if over := len(s.buf) - maxBuffered; over > 0 {
		s.buf = append(s.buf[:0:0], s.buf[over:]...)
		s.dropped += over
	}
}

func (s *shipper) reportDropped() {
	if s.dropped > 0 {
		s.cfg.Logf("logs arcane: dropped %d records: Leuchtfeuer did not take them in time", s.dropped)
		s.dropped = 0
	}
}

// flush sends the buffer in batches unless a retry is due later; it stops at the first failure.
func (s *shipper) flush(ctx context.Context) {
	s.reportDropped()
	for len(s.buf) > 0 && !time.Now().Before(s.retryAt) {
		n := batchLen(s.buf, s.cfg.MaxBatch)
		retry, delay := s.send(ctx, s.buf[:n])
		if retry {
			s.retryAt = time.Now().Add(delay)
			s.attempt++
			return
		}
		s.buf = append(s.buf[:0:0], s.buf[n:]...)
		s.attempt, s.retryAt = 0, time.Time{}
	}
}

// final sends what is left, retrying for at most finalFlushTime.
func (s *shipper) final() {
	ctx, cancel := context.WithTimeout(context.Background(), finalFlushTime)
	defer cancel()
	for len(s.buf) > 0 {
		s.retryAt = time.Time{}
		s.flush(ctx)
		if len(s.buf) == 0 {
			break
		}
		if !sleep(ctx, time.Until(s.retryAt)) {
			s.cfg.Logf("logs arcane: %d records not sent before shutdown", len(s.buf))
			return
		}
	}
	s.reportDropped()
}

// batchLen is how many records of buf the next request carries.
func batchLen(buf []record, maxRecords int) int {
	size := 0
	for i := range buf {
		if i >= maxRecords {
			return i
		}
		size += buf[i].size()
		if size > maxBatchBytes && i > 0 {
			return i
		}
	}
	return len(buf)
}

// send posts one batch. It reports whether to keep the batch and retry after delay; a batch Leuchtfeuer
// refuses for good (a 4xx but 408 and 429) is dropped.
func (s *shipper) send(ctx context.Context, batch []record) (retry bool, delay time.Duration) {
	body, err := encode(batch)
	if err != nil {
		s.cfg.Logf("logs arcane: encode %d records: %v", len(batch), err)
		return false, 0
	}
	backoffDelay := backoff(s.cfg.MinBackoff, s.cfg.MaxBackoff, s.attempt)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		s.cfg.Logf("logs arcane: %v", err)
		return false, 0
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.cfg.IngestToken)
	req.Header.Set("User-Agent", s.cfg.UserAgent)
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		s.cfg.Logf("logs arcane: send %d records: %v", len(batch), err)
		return true, backoffDelay
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		s.notePartial(answer)
		return false, 0
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		d, ok := retryAfter(resp.Header.Get("Retry-After"), time.Now())
		if !ok {
			d = backoffDelay
		}
		s.cfg.Logf("logs arcane: Leuchtfeuer answered %s, retrying %d records in %s", resp.Status, len(batch), d.Round(time.Second))
		return true, d
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout:
		s.cfg.Logf("logs arcane: Leuchtfeuer answered %s, retrying %d records in %s", resp.Status, len(batch), backoffDelay.Round(time.Millisecond))
		return true, backoffDelay
	default:
		s.cfg.Logf("logs arcane: Leuchtfeuer refused %d records: %s %s", len(batch), resp.Status, detail(answer))
		return false, 0
	}
}

// notePartial logs a partial success (records of services no project lists) when its message changes.
func (s *shipper) notePartial(answer []byte) {
	var doc struct {
		PartialSuccess *struct {
			RejectedLogRecords json.Number `json:"rejectedLogRecords"`
			ErrorMessage       string      `json:"errorMessage"`
		} `json:"partialSuccess"`
	}
	if json.Unmarshal(answer, &doc) != nil || doc.PartialSuccess == nil {
		return
	}
	note := fmt.Sprintf("%s records rejected: %s", doc.PartialSuccess.RejectedLogRecords, doc.PartialSuccess.ErrorMessage)
	if note != s.lastNotes {
		s.lastNotes = note
		s.cfg.Logf("logs arcane: %s", clipText(note, 300))
	}
}

// detail is the server's error detail (or the start of its answer).
func detail(answer []byte) string {
	var e struct {
		Detail any    `json:"detail"`
		Code   string `json:"code"`
	}
	if json.Unmarshal(answer, &e) == nil && (e.Code != "" || e.Detail != nil) {
		return clipText(strings.TrimSpace(fmt.Sprintf("%s %v", e.Code, e.Detail)), 300)
	}
	return clipText(strings.TrimSpace(string(answer)), 300)
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return cutUTF8(s, n) + "…"
}

// retryAfter reads a Retry-After header (seconds or an HTTP date), at least a second and at most
// maxRetryAfter.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	} else {
		return 0, false
	}
	return min(max(d, time.Second), maxRetryAfter), true
}
