package auth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"syscall"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

func TestLoopbackRecoveryNoRotation(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%v", stream), func(t *testing.T) {
			ctx := context.Background()
			m := NewManager(nil, nil, nil)
			m.SetRetryConfig(3, 2*time.Second, 2)
			const model = "loopback-test-model"
			ids := []string{"loopback-one", "loopback-two"}
			reg := registry.GetGlobalRegistry()
			for _, id := range ids {
				reg.RegisterClient(id, "codex", []*registry.ModelInfo{{ID: model}})
				t.Cleanup(func() { reg.UnregisterClient(id) })
				if _, err := m.Register(ctx, &Auth{ID: id, Provider: "codex", Status: StatusActive}); err != nil {
					t.Fatal(err)
				}
			}
			count := 0
			fail := func(ctx context.Context) error {
				count++
				cliproxyexecutor.MarkUpstreamAttempt(ctx)
				return &url.Error{Op: "Post", URL: "https://example.invalid", Err: fmt.Errorf("utls: dial upstream: %w", &proxyutil.LocalProxyError{Cause: syscall.ECONNREFUSED})}
			}
			var err error
			req := cliproxyexecutor.Request{Model: model}
			if stream {
				m.RegisterExecutor(&customStreamMockExecutor{identifier: "codex", streamFn: func(ctx context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
					return nil, fail(ctx)
				}})
				_, err = m.ExecuteStream(ctx, []string{"codex"}, req, cliproxyexecutor.Options{})
			} else {
				m.RegisterExecutor(&mockCustomErrorExecutor{identifier: "codex", executeFn: func(ctx context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
					return cliproxyexecutor.Response{}, fail(ctx)
				}})
				_, err = m.Execute(ctx, []string{"codex"}, req, cliproxyexecutor.Options{})
			}
			var local *proxyutil.LocalProxyError
			if count != 1 || !errors.As(err, &local) {
				t.Fatalf("executed %d times, error %v", count, err)
			}
			for _, id := range ids {
				a, ok := m.GetByID(id)
				if !ok || a.Unavailable || !a.NextRetryAfter.IsZero() {
					t.Fatalf("unexpected cooldown for %s", id)
				}
				for _, s := range a.ModelStates {
					if s != nil && (s.Unavailable || !s.NextRetryAfter.IsZero()) {
						t.Fatalf("model cooldown on %s", id)
					}
				}
			}
		})
	}
}
