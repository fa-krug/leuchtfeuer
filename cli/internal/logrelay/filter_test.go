package logrelay

import (
	"strings"
	"testing"
	"time"
)

func TestKeep(t *testing.T) {
	for _, tc := range []struct {
		name, stream, line string
		keep               bool
		severity           int
	}{
		{"stderr plain", "stderr", "something broke", true, severityError},
		{"stderr info", "stderr", "INFO:     Started server process [1]", false, 0},
		{"stderr python info", "stderr", "2026-12-13 10:00:00,123 INFO uvicorn.error: Application startup complete", false, 0},
		{"stderr warning", "stderr", "WARNING: deprecated", false, 0},
		{"stderr structured debug", "stderr", `{"level":"debug","msg":"cache miss"}`, false, 0},
		{"stderr empty", "stderr", "   ", false, 0},
		{"stdout info", "stdout", "GET /health 200", false, 0},
		{"stdout error", "stdout", "2026-12-13T10:00:00Z ERROR payment failed", true, severityError},
		{"stdout structured error", "stdout", `time=2026-12-13T10:00:00Z level=error msg="db down"`, true, severityError},
		{"stdout json error", "stdout", `{"level": "error", "msg": "db down"}`, true, severityError},
		{"stdout fatal", "stdout", "FATAL: cannot bind", true, severityFatal},
		{"stdout critical", "stdout", "CRITICAL out of memory", true, severityFatal},
		{"stdout panic", "stdout", "panic: runtime error: index out of range", true, severityFatal},
		{"stdout traceback", "stdout", "Traceback (most recent call last):", true, severityError},
		{"stdout exception word", "stdout", "Unhandled Exception in worker", true, severityError},
		{"stdout class name is no word", "stdout", "java.lang.NullPointerException thrown", false, 0},
		{"stdout lower-case error", "stdout", "no errors found", false, 0},
		{"info mentions exception", "stdout", "INFO exception handler registered", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, sev := keep(tc.stream, tc.line)
			if ok != tc.keep || sev != tc.severity {
				t.Fatalf("keep = %v, %d; want %v, %d", ok, sev, tc.keep, tc.severity)
			}
		})
	}
}

func TestContinues(t *testing.T) {
	for _, tc := range []struct {
		name, stream, line string
		want               bool
	}{
		{"indented", "stdout", "    at com.example.App.main(App.java:5)", true},
		{"java at", "stdout", "at com.example.App.main(App.java:5)", true},
		{"caused by", "stdout", "Caused by: java.io.IOException: closed", true},
		{"python file", "stdout", `File "/app/x.py", line 1`, true},
		{"empty", "stdout", "", true},
		{"goroutine", "stdout", "goroutine 1 [running]:", true},
		{"stderr exception line", "stderr", "ValueError: boom", true},
		{"stderr go frame", "stderr", "main.main()", true},
		{"stderr signal line", "stderr", "[signal SIGSEGV: segmentation violation code=0x1]", true},
		{"stderr new timestamped entry", "stderr", "2026-12-13 10:00:01 something else", false},
		{"stderr new level entry", "stderr", "ERROR another one", false},
		{"stderr json entry", "stderr", `{"level":"error"}`, false},
		{"stdout plain", "stdout", "GET /health 200", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := continues(tc.stream, tc.line); got != tc.want {
				t.Fatalf("continues = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestJoiner(t *testing.T) {
	var out []record
	c := running("c1", map[string]string{labelProject: "p", labelService: "s"}, "/p-s-1")
	j := newJoiner(time.Second, c, func(r record) { out = append(out, r) })
	now := time.Now()

	// A Java stack trace on stdout, then a line two seconds later: a record of its own.
	j.add("stdout", "ERROR request failed", at(0), now)
	j.add("stdout", "java.lang.IllegalStateException: closed", at(10*time.Millisecond), now) // stdout plain: not joined
	j.add("stdout", "ERROR again", at(20*time.Millisecond), now)
	j.add("stdout", "\tat com.example.A.run(A.java:1)", at(30*time.Millisecond), now)
	j.add("stderr", "Caused by: boom", at(2*time.Second), now) // outside the window: a new record (stderr)
	j.flush()

	if len(out) != 3 {
		t.Fatalf("records %+v", out)
	}
	if out[0].Body != "ERROR request failed" || out[1].Body != "ERROR again\n\tat com.example.A.run(A.java:1)" || out[2].Body != "Caused by: boom" {
		t.Fatalf("bodies %q | %q | %q", out[0].Body, out[1].Body, out[2].Body)
	}
	if out[1].Service != "p/s" || out[1].ContainerName != "p-s-1" || out[1].ContainerID != "c1" || !out[1].Time.Equal(at(20*time.Millisecond)) {
		t.Fatalf("record %+v", out[1])
	}
}

func TestJoinerMultiLineMessageAndPanicSeverity(t *testing.T) {
	var out []record
	j := newJoiner(time.Second, running("c1", nil, "/a"), func(r record) { out = append(out, r) })
	// A message of several lines; "panic:" starts an entry of its own.
	if !j.add("stderr", "something odd\npanic: boom\n\ngoroutine 7 [running]:\nmain.main()\n", at(0), time.Now()) {
		t.Fatal("no pending record")
	}
	j.flush()
	if len(out) != 2 || out[0].Body != "something odd" || out[0].Severity != severityError ||
		out[1].Body != "panic: boom\n\ngoroutine 7 [running]:\nmain.main()" || out[1].Severity != severityFatal {
		t.Fatalf("records %+v", out)
	}
}

func TestJoinerCapsRecords(t *testing.T) {
	var out []record
	j := newJoiner(time.Second, running("c1", nil, "/a"), func(r record) { out = append(out, r) })
	j.add("stderr", "Traceback (most recent call last):", at(0), time.Now())
	for i := range 1000 {
		j.add("stderr", "  "+strings.Repeat("x", 100), at(time.Duration(i)*time.Microsecond), time.Now())
	}
	j.add("stderr", strings.Repeat("y", 100_000), at(time.Millisecond), time.Now())
	j.flush()
	if len(out) != 1 {
		t.Fatalf("%d records", len(out))
	}
	body := out[0].Body
	if len(body) > maxBodyBytes+10 || !strings.HasSuffix(body, "\n…") || strings.Count(body, "\n") > maxRecordLines {
		t.Fatalf("body of %d bytes, %d lines", len(body), strings.Count(body, "\n"))
	}

	out = nil
	j.add("stderr", strings.Repeat("é", maxLineBytes), at(time.Second*5), time.Now())
	j.flush()
	if len(out) != 1 || len(out[0].Body) > maxLineBytes+len("…") || !strings.HasSuffix(out[0].Body, "…") {
		t.Fatalf("long line not cut: %d bytes", len(out[0].Body))
	}
}

func TestPositionDedupes(t *testing.T) {
	p := &position{}
	if !p.fresh(at(time.Second), "a", "stderr") || !p.fresh(at(time.Second), "b", "stderr") {
		t.Fatal("new lines refused")
	}
	if p.fresh(at(time.Second), "a", "stderr") {
		t.Fatal("the same line at the same time twice")
	}
	if p.fresh(at(0), "c", "stderr") {
		t.Fatal("an older line accepted")
	}
	if !p.fresh(at(2*time.Second), "a", "stderr") {
		t.Fatal("a newer line refused")
	}
	p = &position{last: at(time.Second)} // after a skipped line: no seen set yet
	if !p.fresh(at(time.Second), "a", "stderr") {
		t.Fatal("line at the start position refused")
	}
}

func TestBackoff(t *testing.T) {
	for n, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		if d := backoff(time.Second, time.Minute, n); d < want/2 || d > want {
			t.Errorf("attempt %d: %s, want %s/2..%s", n, d, want, want)
		}
	}
	if d := backoff(time.Second, time.Minute, 100); d > time.Minute || d < 30*time.Second {
		t.Errorf("capped backoff %s", d)
	}
}
