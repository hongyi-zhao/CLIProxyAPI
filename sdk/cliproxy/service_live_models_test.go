package cliproxy

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	internalregistry "github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

type modelListExecutor struct {
	coreauth.ProviderExecutor
	provider, body string
}

func (e modelListExecutor) Identifier() string { return e.provider }

func (e modelListExecutor) HttpRequest(_ context.Context, _ *coreauth.Auth, req *http.Request) (*http.Response, error) {
	if req.URL.Hostname() == "no-list.test" {
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(e.body))}, nil
}

// With live lists on, a credential offers what its upstream lists and nothing
// before that. Models named in the configuration restrict that list, unless the
// upstream has none.
func TestLiveModelsReplaceCompiledLists(t *testing.T) {
	cfg := &config.Config{CodexKey: []config.CodexKey{
		{APIKey: "fixture", BaseURL: "https://relay.test/v1", SupportConfigurationUpdate: true, ExcludedModels: []string{"gpt-hidden"}},
		{APIKey: "named", BaseURL: "https://relay.test/v1", Models: []internalconfig.CodexModel{{Name: "gpt-gone", Alias: "gpt-gone"}, {Name: "gpt-listed", Alias: "mine"}}},
		{APIKey: "alone", BaseURL: "https://no-list.test/v1", Models: []internalconfig.CodexModel{{Name: "gpt-named", Alias: "gpt-named"}}},
	}}
	manager := coreauth.NewManager(nil, nil, nil)
	manager.SetConfig(cfg)
	manager.RegisterExecutor(modelListExecutor{provider: "claude", body: `{"data":[{"id":"claude-listed"}]}`})
	manager.RegisterExecutor(modelListExecutor{provider: "codex", body: `{"data":[{"id":"gpt-listed"},{"id":"gpt-hidden"}]}`})
	service := &Service{cfg: cfg, coreManager: manager}
	manager.InstallUpstreamCatalog(func(ctx context.Context, a *coreauth.Auth) {
		service.registerModelsForAuth(ctx, a)
	})

	codexKey := func(key, host, hash string) map[string]string {
		return map[string]string{"source": "config:codex[" + key + "]", "api_key": key, "base_url": "https://" + host + "/v1", "models_hash": hash}
	}
	auths := []*coreauth.Auth{
		{ID: "live-claude", Provider: "claude", Metadata: map[string]any{"access_token": "fixture", "account_uuid": "a"}},
		{ID: "live-codex", Provider: "codex", Attributes: codexKey("fixture", "relay.test", "")},
		{ID: "live-named", Provider: "codex", Attributes: codexKey("named", "relay.test", "x")},
		{ID: "live-alone", Provider: "codex", Attributes: codexKey("alone", "no-list.test", "x")},
		{ID: "live-vertex", Provider: "vertex", Attributes: map[string]string{"auth_kind": "oauth"}, Metadata: map[string]any{"openapi_models": []any{"vendor/named"}}},
	}
	offered := func(id string) string {
		ids := make([]string, 0)
		for _, model := range GlobalModelRegistry().GetModelsForClient(id) {
			ids = append(ids, model.ID)
		}
		slices.Sort(ids)
		return strings.Join(ids, ",")
	}
	check := func(stage string, want ...string) {
		t.Helper()
		for i, auth := range auths {
			if got := offered(auth.ID); got != want[i] {
				t.Errorf("%s: %s offers %q, want %q", stage, auth.ID, got, want[i])
			}
		}
	}
	for _, auth := range auths {
		auth.Status = coreauth.StatusActive
		t.Cleanup(func() { GlobalModelRegistry().UnregisterClient(auth.ID) })
		if _, err := manager.Register(t.Context(), auth); err != nil {
			t.Fatal(err)
		}
		service.registerModelsForAuth(t.Context(), auth)
	}
	check("before the lists", "", "", "", "", "vendor/named")
	manager.StartUpstreamCatalog(t.Context(), nil)
	check("with the lists", "claude-listed", "gpt-listed", "mine", "gpt-named", "vendor/named")
	if model := internalregistry.GetGlobalRegistry().GetModelInfo("gpt-listed", "codex"); model == nil || !model.SupportConfigurationUpdate {
		t.Fatalf("listed codex model = %+v", model)
	}
}
