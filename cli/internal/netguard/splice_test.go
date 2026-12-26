package netguard

import (
	"bufio"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestSplice(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		end  func(cancel context.CancelFunc, client net.Conn)
		idle time.Duration
	}{
		{name: "one side closes", end: func(_ context.CancelFunc, c net.Conn) { _ = c.Close() }},
		{name: "context ends", end: func(cancel context.CancelFunc, _ net.Conn) { cancel() }},
		{name: "idle", end: func(context.CancelFunc, net.Conn) {}, idle: 50 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client, a := net.Pipe()
			b, server := net.Pipe()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() {
				Splice(ctx, a, b, tt.idle)
				close(done)
			}()
			go func() {
				buf := make([]byte, 4)
				if _, err := io.ReadFull(server, buf); err == nil {
					_, _ = server.Write(buf)
				}
			}()
			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo: %q %v", buf, err)
			}
			tt.end(cancel, client)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Splice did not return")
			}
			if _, err := server.Write([]byte("x")); err == nil {
				t.Fatal("the far side must be closed")
			}
		})
	}
}

func TestWithBuffered(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	go func() {
		_, _ = io.WriteString(client, "HEAD\nrest")
		_ = client.Close()
	}()
	br := bufio.NewReader(server)
	if line, _ := br.ReadString('\n'); line != "HEAD\n" {
		t.Fatalf("line %q", line)
	}
	got, _ := io.ReadAll(WithBuffered(server, br))
	if string(got) != "rest" {
		t.Fatalf("rest %q", got)
	}
	if c := PrefixConn(server, nil); c != server {
		t.Fatal("an empty prefix must return the connection itself")
	}
}
