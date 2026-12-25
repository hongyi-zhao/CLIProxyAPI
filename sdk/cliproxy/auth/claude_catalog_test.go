package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

type claudeCatalogExecutor struct{ ProviderExecutor }

func (*claudeCatalogExecutor) Identifier() string { return "claude" }

func (*claudeCatalogExecutor) HttpRequest(ctx context.Context, a *Auth, req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+a.Attributes["api_key"])
	return http.DefaultClient.Do(req.WithContext(ctx))
}

func claudeCatalogAuth(base string) *Auth {
	return &Auth{ID: "claude-catalog-test", Provider: "claude", Status: StatusActive, Attributes: map[string]string{
		"source": "config:claude[test]", "api_key": "fixture", "base_url": base,
	}}
}

func TestClaudeCatalogFollowsUpstream(t *testing.T) {
	status, body := 200, ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("X-Api-Key") != "" {
			t.Errorf("unexpected request %s", r.URL)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	m := NewManager(nil, nil, nil)
	m.RegisterExecutor(&claudeCatalogExecutor{})
	a := claudeCatalogAuth(server.URL + "/")
	if _, err := m.Register(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1234567, 0)
	published := 0
	c := &ClaudeCatalog{manager: m, entries: map[string]claudeCatalogEntry{}, now: func() time.Time { return now }, publish: func(context.Context, *Auth) { published++ }}
	c.get = c.request
	metadata := []*registry.ModelInfo{{ID: "claude-one", Description: "kept", ContextLength: 5}, {ID: "claude-builtin-only"}}
	step := func(after time.Duration, code int, data, want string, wantPublished int) {
		t.Helper()
		now, status, body = now.Add(after), code, data
		c.Refresh(t.Context(), false)
		models, governed := c.Models(a, metadata)
		ids := make([]string, 0)
		for _, model := range models {
			ids = append(ids, model.ID)
		}
		if got := strings.Join(ids, ","); !governed || got != want || published != wantPublished {
			t.Fatalf("got %q governed=%v published=%d, want %q %d", got, governed, published, want, wantPublished)
		}
	}
	const first = `{"data":[{"id":"claude/claude-one","display_name":"One","context_window":1000000,"max_output_tokens":128000,"supported_reasoning_levels":[{"effort":"low"},{"effort":"max"}]},{"id":"claude-one"},{"id":"openai/gpt-x"},{"id":"claude-two"}],"has_more":false}`
	const second = `{"data":[{"id":"claude-three"}]}`

	// Never fall back to the built-in list before the upstream has answered.
	step(0, 502, "", "", 1)
	step(catalogRetry, 200, first, "claude-one,claude-two", 2)
	models, _ := c.Models(a, metadata)
	if got := models[0]; got.DisplayName != "One" || got.ContextLength != 1000000 || got.MaxCompletionTokens != 128000 || got.Description != "kept" || !got.UserDefined || len(got.Thinking.Levels) != 2 {
		t.Fatalf("metadata = %+v", got)
	}
	step(catalogRetry, 200, second, "claude-one,claude-two", 2) // still fresh
	step(catalogTTL, 200, second, "claude-three", 3)
	step(catalogTTL, 200, second, "claude-three", 3) // unchanged
	step(catalogTTL, 503, "", "claude-three", 3)
	step(time.Hour, 200, "not json", "claude-three", 3)
	step(catalogRetry, 401, "", "", 4)
	step(catalogRetry, 200, second, "claude-three", 5)
	step(catalogTTL, 200, `{"data":[]}`, "", 6)
}

func TestClaudeCatalogPagesAndRejectsPartialLists(t *testing.T) {
	c := &ClaudeCatalog{}
	c.get = func(_ context.Context, _ *Auth, after string) ([]byte, int) {
		if after == "" {
			return []byte(`{"data":[{"id":"claude-a"}],"has_more":true,"last_id":"claude-a"}`), 200
		}
		return []byte(`{"data":[{"id":"claude-b"}],"has_more":false}`), 200
	}
	if models, status := c.fetch(t.Context(), claudeCatalogAuth("https://relay.test")); status != 200 || len(models) != 2 {
		t.Fatalf("models=%v status=%d", models, status)
	}
	c.get = func(context.Context, *Auth, string) ([]byte, int) {
		return []byte(`{"data":[{"id":"claude-a"}],"has_more":true,"last_id":"claude-a"}`), 200
	}
	if models, status := c.fetch(t.Context(), claudeCatalogAuth("https://relay.test")); status != 0 || models != nil {
		t.Fatalf("partial list accepted: %v %d", models, status)
	}
}

func TestClaudeCatalogLeavesOtherCredentialsAlone(t *testing.T) {
	if !eligibleClaudeCatalog(claudeCatalogAuth("https://relay.test")) {
		t.Fatal("configured relay key not eligible")
	}
	for name, change := range map[string]func(*Auth){
		"explicit models": func(a *Auth) { a.Attributes["models_hash"] = "x" },
		"official":        func(a *Auth) { a.Attributes["base_url"] = "https://api.anthropic.com" },
		"no base URL":     func(a *Auth) { delete(a.Attributes, "base_url") },
		"file credential": func(a *Auth) { a.Attributes["source"] = "/auth/claude.json" },
		"other provider":  func(a *Auth) { a.Provider = "codex" },
		"disabled":        func(a *Auth) { a.Disabled = true },
	} {
		a := claudeCatalogAuth("https://relay.test")
		change(a)
		if eligibleClaudeCatalog(a) {
			t.Errorf("%s: eligible", name)
		}
	}
}
