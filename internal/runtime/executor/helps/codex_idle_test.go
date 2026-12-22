package helps

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"golang.org/x/net/http2"
)

func idleCodexRequest(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		"https://chatgpt.com/backend-api/codex/responses", strings.NewReader("input"))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer test")
	r.Header.Set("ChatGPT-Account-Id", "one")
	return r
}

func idleCodexAuth() *cliproxyauth.Auth {
	return &cliproxyauth.Auth{Provider: "codex", ID: "a", Attributes: map[string]string{
		cliproxyauth.AttributeAuthKind: cliproxyauth.AuthKindOAuth,
	}}
}

func TestCodexIdleIsolation(t *testing.T) {
	req := idleCodexRequest(t)
	auth := idleCodexAuth()
	scope := codexIdleScope(nil, auth, "direct")
	key, ok := scope.forRequest(req, req.URL.Host)
	if !ok {
		t.Fatal("eligible Codex POST ignored")
	}
	other := idleCodexAuth()
	other.ID = "b"
	for _, candidate := range []codexIdleKey{
		codexIdleScope(nil, other, "direct"), codexIdleScope(nil, auth, "http://localhost:8000"),
	} {
		if got, eligible := candidate.forRequest(req, req.URL.Host); !eligible || got == key {
			t.Fatal("credential or proxy identity lost")
		}
	}
	for _, header := range []string{"Authorization", "ChatGPT-Account-Id"} {
		changed := req.Clone(t.Context())
		changed.Header.Set(header, "changed")
		if got, eligible := scope.forRequest(changed, req.URL.Host); !eligible || got == key {
			t.Errorf("wire identity ignored: %s", header)
		}
	}
	auth.ProxyConnectionPool = poolBlock()
	for _, a := range []*cliproxyauth.Auth{nil, auth, {Provider: "codex", ID: "api", Attributes: map[string]string{"api_key": "test"}}} {
		if _, eligible := codexIdleScope(nil, a, "direct").forRequest(req, req.URL.Host); eligible {
			t.Fatal("unexpectedly opted in a different credential type")
		}
	}
	req.URL.Path = "/other"
	if _, eligible := scope.forRequest(req, req.URL.Host); eligible {
		t.Fatal("unexpectedly opted in another endpoint")
	}
}

func TestCodexIdleLease(t *testing.T) {
	for _, scenario := range []string{"reuse", "cancel", "reload", "retire", "reset", "error", "read-error"} {
		t.Run(scenario, func(t *testing.T) {
			cfg := testConfig()
			publisher := RegisterProxyPoolPublisher()
			t.Cleanup(func() { RetireProxyPoolPublisher(publisher) })
			AdvanceProxyPoolGeneration(publisher, cfg)
			auth := idleCodexAuth()
			req := idleCodexRequest(t)
			ctx, cancel := context.WithCancel(req.Context())
			defer cancel()
			req = req.WithContext(ctx)
			key, ok := codexIdleScope(cfg, auth, "direct").forRequest(req, "chatgpt.com:443")
			if !ok {
				t.Fatal("missing lease key")
			}
			var requests atomic.Int32
			tlsConn, tracked, _ := newALPNTestConnection(t, "h2", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if scenario == "error" {
					w.WriteHeader(http.StatusBadRequest)
				}
				if scenario == "read-error" {
					w.Header().Set("Content-Length", "99")
				}
				_, _ = io.WriteString(w, "done")
				w.(http.Flusher).Flush()
				if scenario == "reuse" && requests.Load() == 1 {
					<-r.Context().Done()
				}
			}))
			cc, err := (&http2.Transport{}).NewClientConn(tlsConn)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := key.roundTrip(req, cc)
			if err != nil {
				t.Fatal(err)
			}
			if key.take() != nil {
				t.Fatal("leased an active stream")
			}
			switch scenario {
			case "cancel":
				cancel()
			case "reload":
				AdvanceProxyPoolGeneration(publisher, testConfig())
			case "retire":
				RetireProxyPoolPublisher(publisher)
			case "reset":
				ResetProxyTransports()
			}
			if scenario == "reuse" {
				if _, errRead := io.ReadFull(resp.Body, make([]byte, 4)); errRead != nil {
					t.Fatal(errRead)
				}
			} else if scenario != "cancel" {
				if _, errRead := io.ReadAll(resp.Body); (errRead != nil) != (scenario == "read-error") {
					t.Fatalf("read error: %v", errRead)
				}
			}
			for range 2 {
				if errClose := resp.Body.Close(); errClose != nil && scenario == "reuse" {
					t.Fatal(errClose)
				}
			}
			want := int32(1)
			if scenario == "reuse" {
				want = 2
				// A new HTTP client must use the existing socket. Any dial would
				// fail locally since this dialer does not implement ContextDialer.
				rt := &utlsRoundTripper{codex: codexIdleScope(cfg, auth, "direct")}
				next, errNext := rt.RoundTrip(idleCodexRequest(t))
				if errNext != nil {
					t.Fatal(errNext)
				}
				data, errRead := io.ReadAll(next.Body)
				if errRead != nil || string(data) != "done" {
					t.Fatalf("second response: %q %v", data, errRead)
				}
				if errClose := next.Body.Close(); errClose != nil {
					t.Fatal(errClose)
				}
				AdvanceProxyPoolGeneration(publisher, testConfig())
			}
			if got := key.take(); got != nil {
				closeCodexConn(got)
				t.Fatal("lease survived retirement or failure")
			}
			tracked.requireClosed(t)
			if got := requests.Load(); got != want {
				t.Fatalf("requests = %d, want %d", got, want)
			}
		})
	}
}
