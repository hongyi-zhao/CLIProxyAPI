package handlers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

type claudeListExecutor struct {
	coreauth.ProviderExecutor
	status int
}

func (*claudeListExecutor) Identifier() string { return "claude" }

func (e *claudeListExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: e.status, Body: io.NopCloser(strings.NewReader(`{"data":[{"id":"claude-listed-fixture"}]}`))}, nil
}

// A request that arrives before the upstream list is a temporary failure, not a
// malformed request. Clients retry the former and give up on the latter.
func TestClaudeModelBeforeUpstreamList(t *testing.T) {
	for _, tc := range []struct {
		name, model  string
		status, want int
	}{
		{"list not reachable", "claude-absent-fixture", 502, http.StatusServiceUnavailable},
		{"prefixed model", "relay/claude-absent-fixture", 502, http.StatusServiceUnavailable},
		{"other vendor", "absent-fixture", 502, http.StatusBadRequest},
		{"list lacks the model", "claude-absent-fixture", 200, http.StatusBadRequest},
		{"key refused", "claude-absent-fixture", 401, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := coreauth.NewManager(nil, nil, nil)
			m.RegisterExecutor(&claudeListExecutor{status: tc.status})
			if _, err := m.Register(t.Context(), &coreauth.Auth{ID: "claude-list-test", Provider: "claude", Status: coreauth.StatusActive, Attributes: map[string]string{
				"source": "config:claude[test]", "api_key": "fixture", "base_url": "https://relay.test",
			}}); err != nil {
				t.Fatal(err)
			}
			m.StartUpstreamCatalog(t.Context(), func(context.Context, *coreauth.Auth) {})
			h := NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, m)
			_, _, errMsg := h.providersForExecution(tc.model, tc.model, false, modelRouteDecision{}, modelExecutionOptions{}, t.Context())
			if errMsg == nil || errMsg.StatusCode != tc.want {
				t.Fatalf("got %+v, want HTTP %d", errMsg, tc.want)
			}
			rec := httptest.NewRecorder()
			ginCtx, _ := gin.CreateTestContext(rec)
			h.WriteErrorResponse(ginCtx, errMsg)
			if retry := rec.Header().Get("Retry-After"); (retry == "15") != (tc.want == http.StatusServiceUnavailable) {
				t.Fatalf("Retry-After = %q with HTTP %d", retry, rec.Code)
			}
		})
	}
}
