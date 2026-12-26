package logrelay

import (
	"regexp"
	"strings"
	"time"
)

// Limits of a record.
const (
	maxLineBytes   = 4 << 10
	maxBodyBytes   = 16 << 10
	maxRecordLines = 200
)

// OTLP severities: Leuchtfeuer keeps records from ERROR (17) up.
const (
	severityError = 17
	severityFatal = 21
)

var (
	// structuredLevel is a level key of a structured line: level=error, "level":"warn", severity: info.
	structuredLevel = regexp.MustCompile(`(?i)"?\b(?:level|lvl|severity)"?\s*[=:]\s*"?(error|err|fatal|critical|crit|panic|emerg|alert|warn|warning|info|notice|debug|trace)\b`)
	// declaredLevel is the level word near the start of a plain line.
	declaredLevel = regexp.MustCompile(`\b(ERROR|FATAL|CRITICAL|PANIC|WARN|WARNING|INFO|NOTICE|DEBUG|TRACE)\b`)
	// errorWord marks a line without a declared level as an error.
	errorWord = regexp.MustCompile(`\b(ERROR|FATAL|CRITICAL|panic|Traceback|Exception)\b`)
	fatalWord = regexp.MustCompile(`\b(FATAL|CRITICAL|PANIC)\b|^panic:`)
	// newHead is a line that starts a log entry of its own (a timestamp, a level, a structured line), so it
	// never continues the previous record.
	newHead = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}|\[\d|\[[A-Z]+\]|\{|(?:ERROR|FATAL|CRITICAL|WARN|WARNING|INFO|NOTICE|DEBUG|TRACE)\b|panic:|time=|level=|ts=)`)
)

// levelOf is the level a line declares ("" when it declares none): its structured level key, else the first
// level word in its first 120 bytes.
func levelOf(line string) string {
	if m := structuredLevel.FindStringSubmatch(line); m != nil {
		switch l := strings.ToLower(m[1]); l {
		case "err":
			return "error"
		case "crit", "emerg", "alert":
			return "critical"
		case "warning":
			return "warn"
		default:
			return l
		}
	}
	head := line
	if len(head) > 120 {
		head = head[:120]
	}
	if m := declaredLevel.FindStringSubmatch(head); m != nil {
		switch l := strings.ToLower(m[1]); l {
		case "warning":
			return "warn"
		default:
			return l
		}
	}
	return ""
}

// keep reports whether a line starts a record, and its severity. A line that declares a level is kept from
// ERROR up. One that declares none is kept when it is on stderr or mentions panic, Traceback or Exception (or
// an upper-case ERROR, FATAL or CRITICAL further on). A stderr line that declares a lower level (an INFO line
// of a logger writing to stderr) is not an error and is dropped.
func keep(stream, line string) (bool, int) {
	switch levelOf(line) {
	case "fatal", "critical", "panic":
		return true, severityFatal
	case "error":
		return true, severityOf(line)
	case "warn", "info", "notice", "debug", "trace":
		return false, 0
	}
	if strings.TrimSpace(line) == "" {
		return false, 0
	}
	if stream == "stderr" || errorWord.MatchString(line) {
		return true, severityOf(line)
	}
	return false, 0
}

func severityOf(line string) int {
	if fatalWord.MatchString(line) {
		return severityFatal
	}
	return severityError
}

// continues reports whether a line belongs to the record before it: it does not start an entry of its own,
// and it looks like part of a stack trace or comes on stderr (a traceback's last line, a Go panic's frames).
func continues(stream, line string) bool {
	if looksContinuation(line) {
		return true
	}
	if newHead.MatchString(line) {
		return false
	}
	return stream == "stderr"
}

func looksContinuation(line string) bool {
	if line == "" || line[0] == ' ' || line[0] == '\t' {
		return true
	}
	for _, p := range []string{"at ", "File \"", "Caused by", "goroutine ", "Traceback", "...", "During handling of the above exception", "The above exception was the direct cause"} {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

// record is one log record to send.
type record struct {
	Service       string
	ContainerID   string
	ContainerName string
	Time          time.Time
	Observed      time.Time
	Severity      int
	Body          string
}

// size is what the record adds to a request, roughly.
func (r *record) size() int {
	return len(r.Body) + len(r.Service) + len(r.ContainerID) + len(r.ContainerName) + 256
}

// joiner turns one container's lines into records: a kept head line plus the continuation lines that follow
// it within the window.
type joiner struct {
	window time.Duration
	c      container
	emit   func(record)

	pending  *record
	body     strings.Builder
	lines    int
	cut      bool
	lastLine time.Time
}

func newJoiner(window time.Duration, c container, emit func(record)) *joiner {
	return &joiner{window: window, c: c, emit: emit}
}

// add handles one message (a line, or several separated by newlines) of a stream at ts, observed at now.
// It reports whether a record is pending (the caller flushes it after the window).
func (j *joiner) add(stream, text string, ts, now time.Time) bool {
	text = strings.TrimRight(text, "\r\n")
	for line := range strings.SplitSeq(text, "\n") {
		j.line(stream, strings.TrimRight(line, "\r"), ts, now)
	}
	return j.pending != nil
}

func (j *joiner) line(stream, line string, ts, now time.Time) {
	if len(line) > maxLineBytes {
		line = cutUTF8(line, maxLineBytes) + "…"
	}
	if j.pending != nil {
		gap := ts.Sub(j.lastLine)
		if gap >= -j.window && gap <= j.window && continues(stream, line) {
			j.append(line)
			j.lastLine = ts
			return
		}
		j.flush()
	}
	ok, severity := keep(stream, line)
	if !ok {
		return
	}
	j.pending = &record{
		Service:       j.c.serviceName(),
		ContainerID:   j.c.ID,
		ContainerName: j.c.name(),
		Time:          ts,
		Observed:      now,
		Severity:      severity,
	}
	j.body.Reset()
	j.body.WriteString(line)
	j.lines, j.cut, j.lastLine = 1, false, ts
}

func (j *joiner) append(line string) {
	if j.cut {
		return
	}
	if j.lines >= maxRecordLines || j.body.Len()+1+len(line) > maxBodyBytes {
		j.body.WriteString("\n…")
		j.cut = true
		return
	}
	j.body.WriteByte('\n')
	j.body.WriteString(line)
	j.lines++
}

// flush emits the pending record.
func (j *joiner) flush() {
	if j.pending == nil {
		return
	}
	rec := *j.pending
	rec.Body = strings.TrimRight(j.body.String(), " \t\n")
	j.pending = nil
	j.body.Reset()
	if rec.Body != "" {
		j.emit(rec)
	}
}

// cutUTF8 cuts s to at most n bytes without splitting a character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
