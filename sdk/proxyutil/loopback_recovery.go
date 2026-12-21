package proxyutil

import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"

	"golang.org/x/net/proxy"
)

// LocalProxyError ends this request without selecting or cooling another
// credential. The same loopback listener is shared by every Codex account.
type LocalProxyError struct{ Cause error }

func (e *LocalProxyError) Error() string       { return "local HTTP proxy unavailable" }
func (e *LocalProxyError) Unwrap() error       { return e.Cause }
func (*LocalProxyError) StatusCode() int       { return http.StatusServiceUnavailable }
func (*LocalProxyError) IsRequestStop() bool   { return true }
func (*LocalProxyError) IsRequestScoped() bool { return true }

func dialProxyEndpoint(ctx context.Context, d proxy.ContextDialer, network, addr string) (net.Conn, error) {
	if addr != "127.0.0.1:8080" || network != "tcp" && network != "tcp4" {
		return d.DialContext(ctx, network, addr)
	}
	// Retry only the TCP dial, before CONNECT, TLS or any request bytes.
	// Never replay an HTTP request or bypass the configured proxy.
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for delay := 100 * time.Millisecond; ; delay = min(delay*2, time.Second) {
		conn, err := d.DialContext(wait, network, addr)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(err, syscall.ECONNREFUSED) || wait.Err() != nil {
			return nil, &LocalProxyError{Cause: err}
		}
		select {
		case <-wait.Done():
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &LocalProxyError{Cause: err}
		case <-time.After(delay):
		}
	}
}
