package netguard

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// Splice copies both ways between a and b until either side closes, ctx ends or, when idle is positive,
// nothing passed for idle. It closes both connections before it returns.
func Splice(ctx context.Context, a, b net.Conn, idle time.Duration) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	closeBoth := func() {
		_ = a.Close()
		_ = b.Close()
	}
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(activityWriter{w: dst, last: &last}, src)
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	var tick <-chan time.Time
	if idle > 0 {
		watch := time.NewTicker(max(idle/4, 10*time.Millisecond))
		defer watch.Stop()
		tick = watch.C
	}
	for {
		select {
		case <-done:
			closeBoth()
			<-done
			return
		case <-tick:
			if time.Since(time.Unix(0, last.Load())) > idle {
				closeBoth()
			}
		}
	}
}

type activityWriter struct {
	w    io.Writer
	last *atomic.Int64
}

func (a activityWriter) Write(p []byte) (int, error) {
	a.last.Store(time.Now().UnixNano())
	return a.w.Write(p)
}

// WithBuffered returns conn reading first what br has buffered of it already.
func WithBuffered(conn net.Conn, br *bufio.Reader) net.Conn {
	n := br.Buffered()
	if n == 0 {
		return conn
	}
	buf, _ := br.Peek(n)
	return PrefixConn(conn, buf)
}

// PrefixConn returns conn reading prefix (copied) before what conn itself delivers.
func PrefixConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	return &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(bytes.Clone(prefix)), conn)}
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }
