package logrelay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEncodeGroupsByService(t *testing.T) {
	now := at(time.Second)
	b, err := encode([]record{
		{Service: "a/web", ContainerID: "1", ContainerName: "a-web-1", Time: at(0), Observed: now, Severity: severityError, Body: "x"},
		{Service: "b/api", ContainerID: "2", ContainerName: "b-api-1", Time: at(0), Observed: now, Severity: severityFatal, Body: "y"},
		{Service: "a/web", ContainerID: "1", ContainerName: "a-web-1", Time: at(time.Millisecond), Observed: now, Severity: severityError, Body: "z"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var req otlpRequest
	_ = json.Unmarshal(b, &req)
	if len(req.ResourceLogs) != 2 || req.ResourceLogs[0].Resource.Attributes[0].Value.StringValue != "a/web" ||
		len(req.ResourceLogs[0].ScopeLogs[0].LogRecords) != 2 || req.ResourceLogs[1].ScopeLogs[0].LogRecords[0].SeverityText != "FATAL" {
		t.Fatalf("%s", b)
	}
	// OTLP JSON: 64-bit integers as strings, camelCase keys.
	for _, want := range []string{`"timeUnixNano":"`, `"observedTimeUnixNano":"`, `"severityNumber":21`, `"body":{"stringValue":"y"}`, `"key":"container.id"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, value string
		want        time.Duration
		ok          bool
	}{
		{"seconds", "7", 7 * time.Second, true},
		{"zero", "0", time.Second, true},
		{"capped", "86400", maxRetryAfter, true},
		{"date", now.Add(30 * time.Second).Format(http.TimeFormat), 30 * time.Second, true},
		{"empty", "", 0, false},
		{"garbage", "soon", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, ok := retryAfter(tc.value, now)
			if d != tc.want || ok != tc.ok {
				t.Fatalf("%s %v, want %s %v", d, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestBatchLen(t *testing.T) {
	small := make([]record, 10)
	if n := batchLen(small, 4); n != 4 {
		t.Fatalf("records cap: %d", n)
	}
	big := []record{{Body: strings.Repeat("x", maxBatchBytes-1000)}, {Body: strings.Repeat("x", 2000)}, {}}
	if n := batchLen(big, 100); n != 1 {
		t.Fatalf("bytes cap: %d", n)
	}
	huge := []record{{Body: strings.Repeat("x", maxBatchBytes+1)}}
	if n := batchLen(huge, 100); n != 1 {
		t.Fatalf("one record always goes: %d", n)
	}
}

func TestShipperDropsOldestWhenFull(t *testing.T) {
	var logged []string
	s := newShipper(Config{Logf: func(f string, a ...any) { logged = append(logged, f) }}.withDefaults(), "http://unused")
	for i := range maxBuffered + 5 {
		s.push(record{Body: string(rune('a' + i%26))})
	}
	if len(s.buf) != maxBuffered || s.dropped != 5 || s.buf[0].Body != "f" {
		t.Fatalf("buffer %d, dropped %d, first %q", len(s.buf), s.dropped, s.buf[0].Body)
	}
	s.reportDropped()
	if len(logged) != 1 || s.dropped != 0 {
		t.Fatalf("logged %v", logged)
	}
}

func TestShipperDropsRefusedAndKeepsFailedBatches(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusBadRequest)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(`{"detail":"Body is not valid JSON.","code":"invalid_body"}`))
	}))
	defer srv.Close()
	var logs []string
	cfg := Config{IngestToken: "t", MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
		Logf: func(f string, a ...any) { logs = append(logs, f) }}.withDefaults()
	s := newShipper(cfg, srv.URL)

	s.push(record{Body: "refused"})
	s.flush(t.Context())
	if len(s.buf) != 0 || calls.Load() != 1 {
		t.Fatalf("a refused batch is dropped: buf %d, calls %d", len(s.buf), calls.Load())
	}

	status.Store(http.StatusBadGateway)
	s.push(record{Body: "kept"})
	s.flush(t.Context())
	if len(s.buf) != 1 || s.retryAt.IsZero() || s.attempt != 1 {
		t.Fatalf("a failed batch is kept for a retry: buf %d, attempt %d", len(s.buf), s.attempt)
	}

	status.Store(http.StatusOK)
	time.Sleep(5 * time.Millisecond)
	s.flush(t.Context())
	if len(s.buf) != 0 || s.attempt != 0 || !s.retryAt.IsZero() {
		t.Fatalf("retry: buf %d, attempt %d", len(s.buf), s.attempt)
	}
}
