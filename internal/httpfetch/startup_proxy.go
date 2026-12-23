package httpfetch

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"syscall"
	"time"
)

type startupProxyKey struct{}

// WithStartupProxyRetry gives one background refresh a shared retry window
// across all mirrors. A local proxy can start well after the user's gateway.
func WithStartupProxyRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, startupProxyKey{}, time.Now().Add(150*time.Second))
}

// Match the actual TCP hop to an HTTP(S) or SOCKS proxy. Neither a direct
// connection to localhost nor a refusal reported by the upstream qualifies.
func loopbackProxyRefused(err error) bool {
	op, ok := errors.AsType[*net.OpError](err)
	if !ok || (op.Op != "proxyconnect" && op.Op != "socks connect") {
		return false
	}
	dial, ok := errors.AsType[*net.OpError](op.Err)
	if !ok || dial.Op != "dial" || !errors.Is(dial.Err, syscall.ECONNREFUSED) {
		return false
	}
	addr, ok := dial.Addr.(*net.TCPAddr)
	return ok && addr != nil && addr.IP.IsLoopback()
}

// DoMetadataGET preserves the client's proxy and per-attempt timeout. Only
// initial background reads may retry, and only before obtaining a connection.
func DoMetadataGET(client Doer, req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	until, startup := ctx.Value(startupProxyKey{}).(time.Time)
	if !startup || req.Method != http.MethodGet || req.Body != nil {
		return client.Do(req)
	}
	// A failed dial following a redirect must not replay the original GET.
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	for delay := 250 * time.Millisecond; ; delay = min(2*delay, 4*time.Second) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := client.Do(req.Clone(ctx))
		if err == nil || resp != nil || connected.Load() || !loopbackProxyRefused(err) || time.Until(until) <= delay {
			return resp, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
			if !time.Now().Before(until) {
				return nil, err
			}
		}
	}
}
