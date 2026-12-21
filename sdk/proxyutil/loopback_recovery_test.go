package proxyutil

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type recoveryDialer struct {
	calls    int
	refusals int
	cause    error
}

func (d *recoveryDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.calls++
	if d.calls <= d.refusals {
		return nil, d.cause
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

func TestLoopbackRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		d := &recoveryDialer{refusals: 14, cause: syscall.ECONNREFUSED}
		conn, err := dialProxyEndpoint(ctx, d, "tcp", "127.0.0.1:8080")
		if err != nil || d.calls != 15 {
			t.Fatalf("recovery: %v %d", err, d.calls)
		}
		_ = conn.Close()
		d = &recoveryDialer{refusals: 999, cause: syscall.ECONNREFUSED}
		start := time.Now()
		_, err = dialProxyEndpoint(ctx, d, "tcp", "127.0.0.1:8080")
		var local *LocalProxyError
		if !errors.As(err, &local) || time.Since(start) != 20*time.Second || !local.IsRequestScoped() || !local.IsRequestStop() || local.StatusCode() != 503 {
			t.Fatalf("deadline: %v %v", err, time.Since(start))
		}
		cancelCtx, cancel := context.WithCancel(ctx)
		time.AfterFunc(20*time.Millisecond, cancel)
		_, err = dialProxyEndpoint(cancelCtx, d, "tcp", "127.0.0.1:8080")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel: %v", err)
		}
		for _, addr := range []string{"127.0.0.1:10808", "192.0.2.1:8080"} {
			d.calls = 0
			_, err = dialProxyEndpoint(ctx, d, "tcp", addr)
			if err != syscall.ECONNREFUSED || d.calls != 1 {
				t.Fatalf("unrelated proxy %s: %v %d", addr, err, d.calls)
			}
		}
	})
}
