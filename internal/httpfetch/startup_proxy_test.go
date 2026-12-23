package httpfetch

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

type metadataDoer func(*http.Request) (*http.Response, error)

func (do metadataDoer) Do(req *http.Request) (*http.Response, error) { return do(req) }

func proxyFailure(host string, cause error) error {
	return &net.OpError{Op: "proxyconnect", Net: "tcp", Err: &net.OpError{
		Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP(host), Port: 3128}, Err: cause,
	}}
}

func TestStartupProxyBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx := WithStartupProxyRetry(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.invalid", nil)
		refusal := proxyFailure("127.0.0.1", syscall.ECONNREFUSED)
		ready := start.Add(112 * time.Second)
		calls := 0
		client := metadataDoer(func(*http.Request) (*http.Response, error) {
			calls++
			if time.Now().Before(ready) {
				return nil, refusal
			}
			return &http.Response{StatusCode: http.StatusOK}, nil
		})
		resp, err := DoMetadataGET(client, req)
		if err != nil || resp.StatusCode != http.StatusOK || time.Since(ready) > 4*time.Second {
			t.Fatalf("late startup: %v after %v", err, time.Since(start))
		}
		ready = start.Add(time.Hour)
		_, err = DoMetadataGET(client, req)
		if !errors.Is(err, refusal) || time.Since(start) > 150*time.Second || calls > 48 {
			t.Fatalf("mirror restarted budget: %v after %v, %d calls", err, time.Since(start), calls)
		}
	})
}

func TestStartupProxyCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req, _ := http.NewRequestWithContext(WithStartupProxyRetry(ctx), http.MethodGet, "https://example.invalid", nil)
		time.AfterFunc(50*time.Millisecond, cancel)
		calls := 0
		_, err := DoMetadataGET(metadataDoer(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, proxyFailure("::1", syscall.ECONNREFUSED)
		}), req)
		if !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("canceled: %v, %d calls", err, calls)
		}
	})
}

func TestStartupProxyNoReplay(t *testing.T) {
	refusal := proxyFailure("127.0.0.1", syscall.ECONNREFUSED)
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"periodic", refusal},
		{"post", refusal},
		{"redirect", refusal},
		{"remote", proxyFailure("192.0.2.1", syscall.ECONNREFUSED)},
		{"reset", proxyFailure("::1", syscall.ECONNRESET)},
		{"direct", errors.Unwrap(refusal)},
		{"socks-reply", &net.OpError{Op: "socks connect", Err: syscall.ECONNREFUSED}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.name != "periodic" {
				ctx = WithStartupProxyRetry(ctx)
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.invalid", nil)
			if tc.name == "post" {
				req.Method = http.MethodPost
			}
			calls := 0
			_, err := DoMetadataGET(metadataDoer(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls > 1 {
					t.Fatal("unexpected replay")
				}
				if tc.name == "redirect" {
					httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{})
				}
				return nil, tc.err
			}), req)
			if err != tc.err || calls != 1 {
				t.Fatalf("unexpected result: %v, %d calls", err, calls)
			}
		})
	}
}

// Exercise the actual Go and x/net error chains, without an external target.
func TestStartupProxyTransportErrors(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if errClose := listener.Close(); errClose != nil {
		t.Fatal(errClose)
	}
	for _, scheme := range []string{"http", "https", "socks5", "socks5h"} {
		transport, _, errBuild := proxyutil.BuildHTTPTransport(scheme + "://" + addr)
		if errBuild != nil {
			t.Fatal(errBuild)
		}
		client := &http.Client{Transport: transport}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.invalid", nil)
		_, errDo := client.Do(req)
		if !loopbackProxyRefused(errDo) {
			t.Errorf("%s: %v", scheme, errDo)
		}
	}
}
