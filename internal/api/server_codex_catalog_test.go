package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type liveCatalogExecutor struct {
	codexModelsCaptureExecutor
	t      *testing.T
	status int
}

func (e *liveCatalogExecutor) HttpRequest(_ context.Context, a *auth.Auth, req *http.Request) (*http.Response, error) {
	if req.Method != "GET" || req.URL.Scheme != "https" || req.URL.Host != "chatgpt.com" || req.Header.Get("ChatGPT-Account-Id") != a.Metadata["account_id"] {
		e.t.Errorf("catalog did not use the intended account and host")
	}
	var data string
	switch req.URL.Path {
	case "/backend-api/codex/models":
		if req.URL.Query().Get("client_version") == "" {
			e.t.Error("client version missing")
		}
		data = `{"models":[{"slug":"common"},{"slug":"only-paid","available_in_plans":["prolite"]}]}`
	case "/backend-api/wham/usage":
		if a.ID == "catalog-b" {
			data = `{"plan_type":"prolite"}`
		} else {
			data = `{"plan_type":"free"}`
		}
	default:
		e.t.Errorf("unexpected path: %s", req.URL.Path)
	}
	return &http.Response{StatusCode: e.status, Body: io.NopCloser(strings.NewReader(data))}, nil
}

func TestCodexCatalogNativeAndOffline(t *testing.T) {
	for _, status := range []int{200, 503} {
		server := newTestServer(t)
		m := server.handlers.AuthManager
		m.RegisterExecutor(&liveCatalogExecutor{t: t, status: status})
		for _, id := range []string{"catalog-a", "catalog-b"} {
			credential := codexOAuthCredential()
			credential.ID = id
			credential.Metadata["account_id"] = id
			registerCodexModelsAuth(t, server, credential)
		}
		reg := registry.GetGlobalRegistry()
		ctx, cancel := context.WithCancel(t.Context())
		m.StartCodexCatalog(ctx, func(ctx context.Context, a *auth.Auth) {
			models := m.CodexCatalog().Models(a, nil)
			if len(models) == 0 {
				reg.UnregisterClient(a.ID)
			} else {
				reg.RegisterClient(a.ID, "codex", models)
			}
			m.RefreshSchedulerEntry(a.ID)
		})
		rr := serveCodexModels(server, nil)
		if rr.Code != status {
			t.Fatalf("want %d got %d: %s", status, rr.Code, rr.Body.String())
		}
		if status == 200 {
			if v := rr.Header().Get("ETag"); v == "" || ojson.Get(rr.Body.String(), "models.#").Int() != 2 || reg.ClientSupportsModel("catalog-a", "only-paid") || !reg.ClientSupportsModel("catalog-b", "only-paid") {
				t.Fatalf("bad union or binding: %s", rr.Body.String())
			} else if cached := serveCodexModels(server, http.Header{"If-None-Match": {v}}); cached.Code != 304 || cached.Body.Len() != 0 {
				t.Fatal("client could not validate the merged ETag")
			}
		} else if rr.Header().Get("Retry-After") == "" || strings.Contains(rr.Body.String(), "models") {
			t.Fatal("unverified catalog returned on cold start")
		}
		cancel()
		reg.UnregisterClient("catalog-a")
		reg.UnregisterClient("catalog-b")
	}
}
