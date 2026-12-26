package auth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

type catalogTestExecutor struct{ ProviderExecutor }

func (*catalogTestExecutor) Identifier() string { return "claude" }

func (*catalogTestExecutor) HttpRequest(ctx context.Context, a *Auth, req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+a.Attributes["api_key"])
	return http.DefaultClient.Do(req.WithContext(ctx))
}

func catalogTestAuth(base string) *Auth {
	return &Auth{ID: "claude-catalog-test", Provider: "claude", Status: StatusActive, Attributes: map[string]string{
		"source": "config:claude[test]", "api_key": "fixture", "base_url": base,
	}}
}

func TestUpstreamCatalogFollowsUpstream(t *testing.T) {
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
	m.RegisterExecutor(&catalogTestExecutor{})
	a := catalogTestAuth(server.URL + "/")
	if _, err := m.Register(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1234567, 0)
	published := 0
	c := &UpstreamCatalog{manager: m, entries: map[string]upstreamCatalogEntry{}, now: func() time.Time { return now }, publish: func(context.Context, *Auth) { published++ }}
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
	step(catalogRetry, 200, "not json", "claude-three", 3)
	// After a long outage the old list no longer shows what is served.
	step(upstreamCatalogGrace, 503, "", "", 4)
	step(catalogRetry, 200, second, "claude-three", 5)
	step(catalogTTL, 401, "", "", 6)
	step(catalogRetry, 200, second, "claude-three", 7)
	step(catalogTTL, 200, `{"data":[]}`, "", 8)
}

func TestUpstreamCatalogPagesAndRejectsPartialLists(t *testing.T) {
	c := &UpstreamCatalog{}
	c.get = func(_ context.Context, _ *Auth, after string) ([]byte, int) {
		if after == "" {
			return []byte(`{"data":[{"id":"claude-a"}],"has_more":true,"last_id":"claude-a"}`), 200
		}
		return []byte(`{"data":[{"id":"claude-b"}],"has_more":false}`), 200
	}
	if models, _, status := c.fetch(t.Context(), catalogTestAuth("https://relay.test")); status != 200 || len(models) != 2 {
		t.Fatalf("models=%v status=%d", models, status)
	}
	c.get = func(context.Context, *Auth, string) ([]byte, int) {
		return []byte(`{"data":[{"id":"claude-a"}],"has_more":true,"last_id":"claude-a"}`), 200
	}
	if models, _, status := c.fetch(t.Context(), catalogTestAuth("https://relay.test")); status != 0 || models != nil {
		t.Fatalf("partial list accepted: %v %d", models, status)
	}
}

func TestUpstreamCatalogGovernsEveryCredentialKind(t *testing.T) {
	oauth := map[string]any{"access_token": "fixture", "type": "claude"}
	for name, tc := range map[string]struct {
		auth Auth
		want bool
	}{
		"claude relay key":      {*catalogTestAuth("https://relay.test"), true},
		"claude official key":   {Auth{Provider: "claude", Attributes: map[string]string{"api_key": "fixture"}}, true},
		"claude OAuth":          {Auth{Provider: "claude", Metadata: oauth}, true},
		"codex key":             {Auth{Provider: "codex", Attributes: map[string]string{"api_key": "fixture", "base_url": "https://relay.test/v1"}}, true},
		"gemini key":            {Auth{Provider: "gemini", Attributes: map[string]string{"api_key": "fixture"}}, true},
		"xai OAuth":             {Auth{Provider: "xai", Metadata: oauth}, true},
		"kimi OAuth":            {Auth{Provider: "kimi.ai", Metadata: oauth}, true},
		"compatible endpoint":   {Auth{Provider: "pool", Attributes: map[string]string{"compat_name": "pool", "base_url": "https://relay.test/v1"}}, true},
		"codex OAuth":           {Auth{Provider: "codex", Attributes: map[string]string{"auth_kind": "oauth"}}, false}, // CodexCatalog
		"named models":          {Auth{Provider: "claude", Attributes: map[string]string{"api_key": "fixture", "models_hash": "x"}}, false},
		"no list endpoint":      {Auth{Provider: "vertex", Attributes: map[string]string{"api_key": "fixture"}}, false},
		"disabled":              {Auth{Provider: "claude", Metadata: oauth, Disabled: true}, false},
		"disabled by status":    {Auth{Provider: "claude", Metadata: oauth, Status: StatusDisabled}, false},
		"account-list upstream": {Auth{Provider: "antigravity", Metadata: oauth}, false},
	} {
		if got := eligibleUpstreamCatalog(&tc.auth); got != tc.want {
			t.Errorf("%s: eligible = %v, want %v", name, got, tc.want)
		}
	}
}

func newTestCatalog(t *testing.T, now *time.Time, a *Auth) (*UpstreamCatalog, *Manager) {
	t.Helper()
	m := NewManager(nil, nil, nil)
	if _, err := m.Register(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	return &UpstreamCatalog{manager: m, entries: map[string]upstreamCatalogEntry{}, now: func() time.Time { return *now }, publish: func(context.Context, *Auth) {}}, m
}

func modelIDs(models []*registry.ModelInfo) string {
	ids := make([]string, 0, len(models))
	for _, model := range models {
		ids = append(ids, model.ID)
	}
	return strings.Join(ids, ",")
}

type captureExecutor struct {
	ProviderExecutor
	provider string
	seen     []*http.Request
	body     string
}

func (e *captureExecutor) Identifier() string { return e.provider }

func (e *captureExecutor) HttpRequest(_ context.Context, _ *Auth, req *http.Request) (*http.Response, error) {
	e.seen = append(e.seen, req)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(e.body))}, nil
}

// An account's list is requested as the account and stays valid while its access
// token rotates. A different account behind the same file starts from nothing.
func TestUpstreamCatalogClaudeOAuth(t *testing.T) {
	now := time.Unix(1234567, 0)
	a := &Auth{ID: "claude-oauth-test", Provider: "claude", Status: StatusActive, Metadata: map[string]any{
		"access_token": "one", "account_uuid": "account-a", "expired": now.Add(time.Hour).Format(time.RFC3339),
	}}
	c, m := newTestCatalog(t, &now, a)
	exec := &captureExecutor{provider: "claude", body: `{"data":[
		{"id":"claude-known","display_name":"Known","max_input_tokens":1000000,"max_tokens":128000,"capabilities":{"effort":{"supported":true,"low":{"supported":true},"high":{"supported":true},"xhigh":null,"max":{"supported":true}}}},
		{"id":"claude-new","capabilities":{"effort":{"supported":true,"low":{"supported":true}}}}],"has_more":false}`}
	m.RegisterExecutor(exec)
	c.get = c.request
	metadata := []*registry.ModelInfo{
		{ID: "claude-known", Thinking: &registry.ThinkingSupport{DynamicAllowed: true, Levels: []string{"low"}}},
		{ID: "claude-builtin-only"},
	}
	if models, governed := c.Models(a, metadata); !governed || len(models) != 0 || !c.Unavailable("claude-known") {
		t.Fatalf("before the first list: %q governed=%v", modelIDs(models), governed)
	}
	c.Refresh(t.Context(), false)
	req := exec.seen[0]
	if req.URL.String() != "https://api.anthropic.com/v1/models?limit=1000" || req.Header.Get("Anthropic-Beta") != "oauth-2025-04-20" || req.Header.Get("Anthropic-Version") == "" {
		t.Fatalf("request %s %v", req.URL, req.Header)
	}
	models, _ := c.Models(a, metadata)
	if modelIDs(models) != "claude-known,claude-new" {
		t.Fatalf("models = %q", modelIDs(models))
	}
	if known := models[0]; known.UserDefined || known.ContextLength != 1000000 || known.MaxCompletionTokens != 128000 || !known.Thinking.DynamicAllowed || strings.Join(known.Thinking.Levels, ",") != "low,high,max" {
		t.Fatalf("known model = %+v %+v", known, known.Thinking)
	}
	if !models[1].UserDefined || len(metadata[0].Thinking.Levels) != 1 {
		t.Fatalf("new model = %+v, shared metadata = %+v", models[1], metadata[0].Thinking)
	}

	rotated := a.Clone()
	rotated.Metadata["access_token"] = "two"
	if models, _ = c.Models(rotated, metadata); len(models) != 2 {
		t.Fatalf("token rotation dropped the list: %q", modelIDs(models))
	}
	replaced := a.Clone()
	replaced.Metadata["account_uuid"] = "account-b"
	if models, _ = c.Models(replaced, metadata); len(models) != 0 {
		t.Fatalf("another account inherited %q", modelIDs(models))
	}
}

// A refusal while the access token is known to be expired is not the account's
// answer; the same refusal with a valid token is.
func TestUpstreamCatalogExpiredTokenIsTemporary(t *testing.T) {
	now := time.Unix(1234567, 0)
	expires := now.Add(2 * time.Minute)
	a := &Auth{ID: "claude-expiry-test", Provider: "claude", Status: StatusActive, Metadata: map[string]any{
		"access_token": "one", "account_uuid": "account-a", "expired": expires.Format(time.RFC3339),
	}}
	c, _ := newTestCatalog(t, &now, a)
	status := http.StatusOK
	c.get = func(context.Context, *Auth, string) ([]byte, int) {
		return []byte(`{"data":[{"id":"claude-a"}]}`), status
	}
	c.Refresh(t.Context(), false)
	now, status = expires.Add(time.Second), http.StatusUnauthorized
	c.Refresh(t.Context(), false)
	if models, _ := c.Models(a, nil); len(models) != 1 || c.entry(a).state != "stale" {
		t.Fatalf("expired token withdrew the list: %q %s", modelIDs(models), c.entry(a).state)
	}
	renewed := a.Clone()
	renewed.Metadata["expired"] = now.Add(time.Hour).Format(time.RFC3339)
	if entry := c.load(t.Context(), renewed, c.entry(a)); entry.state != "denied" || len(entry.models) != 0 {
		t.Fatalf("refused account kept %d models as %s", len(entry.models), entry.state)
	}
}

func TestUpstreamCatalogDialects(t *testing.T) {
	const openAI = `{"object":"list","data":[{"id":"gpt-9","created":7},{"id":"openai/gpt-9-codex"},{"id":"o4-mini"},{"id":"gpt-realtime-2"},{"id":"gpt-9-audio"},{"id":"text-embedding-3-large"},{"id":"gpt-image-2"},{"id":"gpt-image-99"},{"id":"claude-x"}]}`
	key := func(base string, extra ...string) map[string]string {
		attrs := map[string]string{"api_key": "fixture", "base_url": base}
		for i := 0; i < len(extra); i += 2 {
			attrs[extra[i]] = extra[i+1]
		}
		return attrs
	}
	for name, tc := range map[string]struct {
		auth            Auth
		executor        string
		body, url, want string
		metadata        []*registry.ModelInfo
	}{
		"codex key": {Auth{Provider: "codex", Attributes: key("https://relay.test/v1/")}, "codex", openAI, "https://relay.test/v1/models",
			"gpt-9,gpt-9-codex,o4-mini,gpt-image-2", []*registry.ModelInfo{{ID: "gpt-image-2", Type: "image"}, {ID: "gpt-builtin-only"}}},
		"gemini key": {Auth{Provider: "gemini", Attributes: key("")}, "gemini",
			`{"models":[{"name":"models/gemini-9","inputTokenLimit":5,"supportedGenerationMethods":["generateContent"]},{"name":"models/gemini-embed","supportedGenerationMethods":["embedContent"]},{"name":"models/gemma-9"}]}`,
			"https://generativelanguage.googleapis.com/v1beta/models", "gemini-9", nil},
		"kimi account": {Auth{Provider: "kimi", Metadata: map[string]any{"access_token": "fixture", "domain": "kimi.ai"}}, "kimi",
			`{"data":[{"id":"kimi-for-coding"},{"id":"k9"}]}`, "https://api.kimi.ai/coding/v1/models", "kimi-for-coding,kimi-k9", nil},
		"xai account": {Auth{Provider: "xai", Metadata: map[string]any{"access_token": "fixture"}, Attributes: map[string]string{"auth_kind": "oauth"}}, "xai",
			`{"data":[{"id":"grok-9"}]}`, "https://cli-chat-proxy.grok.com/v1/models", "grok-9", nil},
		"xai key": {Auth{Provider: "xai", Attributes: key("https://api.x.ai/v1")}, "xai",
			`{"data":[{"id":"grok-9"},{"id":"grok-imagine-9"}]}`, "https://api.x.ai/v1/models", "grok-9", nil},
		"compatible endpoint": {Auth{Provider: "pool", Attributes: key("https://relay.test/v1", "compat_name", "pool", "provider_key", "pool")}, util.OpenAICompatibleProviderKey("pool"),
			`{"data":[{"id":"vendor/any-model"},{"id":"other"}]}`, "https://relay.test/v1/models", "vendor/any-model,other", nil},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(1234567, 0)
			a := tc.auth
			a.ID, a.Status = "dialect-test", StatusActive
			c, m := newTestCatalog(t, &now, &a)
			exec := &captureExecutor{provider: tc.executor, body: tc.body}
			m.RegisterExecutor(exec)
			c.get = c.request
			c.Refresh(t.Context(), false)
			if len(exec.seen) != 1 || exec.seen[0].URL.String() != tc.url {
				t.Fatalf("requests = %v", exec.seen)
			}
			models, governed := c.Models(&a, tc.metadata)
			if !governed || modelIDs(models) != tc.want {
				t.Fatalf("models = %q governed=%v, want %q", modelIDs(models), governed, tc.want)
			}
		})
	}
}

func TestUpstreamCatalogContinuesGeminiPages(t *testing.T) {
	c := &UpstreamCatalog{}
	c.get = func(_ context.Context, _ *Auth, next string) ([]byte, int) {
		if next == "" {
			return []byte(`{"models":[{"name":"models/gemini-a"}],"nextPageToken":"p2"}`), 200
		}
		return []byte(`{"models":[{"name":"models/gemini-b"}]}`), 200
	}
	if models, _, status := c.fetch(t.Context(), &Auth{Provider: "gemini"}); status != 200 || len(models) != 2 {
		t.Fatalf("models=%v status=%d", models, status)
	}
}

func TestLiveModelDefinitionsMergeAccounts(t *testing.T) {
	now := time.Unix(1234567, 0)
	first := &Auth{ID: "definitions-1", Provider: "claude", Status: StatusActive, Metadata: map[string]any{"access_token": "1", "account_uuid": "a"}}
	c, m := newTestCatalog(t, &now, first)
	if _, err := m.Register(t.Context(), &Auth{ID: "definitions-2", Provider: "claude", Status: StatusActive, Metadata: map[string]any{"access_token": "2", "account_uuid": "b"}}); err != nil {
		t.Fatal(err)
	}
	c.get = func(_ context.Context, a *Auth, _ string) ([]byte, int) {
		if a.ID == "definitions-1" {
			return []byte(`{"data":[{"id":"claude-b"},{"id":"claude-a"}]}`), 200
		}
		return []byte(`{"data":[{"id":"claude-c"},{"id":"claude-a"}]}`), 200
	}
	m.upstreamCatalog.Store(c)
	c.Refresh(t.Context(), false)
	if got := modelIDs(m.LiveModelDefinitions("Claude", []*registry.ModelInfo{{ID: "claude-builtin-only"}})); got != "claude-a,claude-b,claude-c" {
		t.Fatalf("definitions = %q", got)
	}
}

// Names in the configuration restrict the upstream's list and cannot add to it.
func TestUpstreamCatalogConfiguredModels(t *testing.T) {
	now := time.Unix(1234567, 0)
	configured := func(names ...string) []*registry.ModelInfo {
		models := make([]*registry.ModelInfo, 0, len(names))
		for _, name := range names {
			models = append(models, &registry.ModelInfo{ID: "alias-" + name, MetadataModelID: name})
		}
		return models
	}
	claude := &Auth{ID: "configured-claude", Provider: "claude", Status: StatusActive, Attributes: map[string]string{"api_key": "fixture", "models_hash": "x"}}
	c, _ := newTestCatalog(t, &now, claude)
	status, body := http.StatusBadGateway, ""
	c.get = func(context.Context, *Auth, string) ([]byte, int) { return []byte(body), status }
	published := 0
	c.publish = func(context.Context, *Auth) { published++ }
	names := configured("claude-a", "claude-b-20250929", "claude-b", "claude-b-latest", "claude-a(high)", "claude-a[1m]", "claude-gone", "claude-c-20250101")
	step := func(after time.Duration, code int, data, want string, wantPublished int) {
		t.Helper()
		now, status, body = now.Add(after), code, data
		c.Refresh(t.Context(), false)
		if got := modelIDs(c.Configured(claude, names)); got != want || published != wantPublished {
			t.Fatalf("offers %q published=%d, want %q %d", got, published, want, wantPublished)
		}
	}
	const served = "alias-claude-a,alias-claude-b-20250929,alias-claude-b,alias-claude-b-latest,alias-claude-a(high),alias-claude-a[1m]"
	step(0, http.StatusBadGateway, "", "", 1)
	if !c.Unavailable("alias-claude-a") {
		t.Fatal("a configured alias must be temporary while the list is loading")
	}
	step(catalogRetry, http.StatusOK, `{"data":[{"id":"claude/claude-a"},{"id":"claude-b-20250929"},{"id":"claude-c"}]}`, served, 2)
	if c.Unavailable("alias-claude-gone") {
		t.Fatal("a model the upstream does not list must be unknown, not temporary")
	}
	step(catalogTTL, http.StatusOK, `{"data":[{"id":"claude-gone"}]}`, "alias-claude-gone", 3)
	step(catalogTTL, http.StatusUnauthorized, "", "", 4)
	// Without a list endpoint only the configuration is left.
	step(catalogRetry, http.StatusNotFound, "", modelIDs(names), 5)
	if models, governed := c.Models(claude, nil); governed || models != nil || c.Unavailable("anything") {
		t.Fatalf("named models governed=%v %q", governed, modelIDs(models))
	}

	// A named model of another vendor counts as long as the upstream lists it.
	codex := &Auth{ID: "configured-codex", Provider: "codex", Status: StatusActive, Attributes: map[string]string{"api_key": "fixture", "base_url": "https://relay.test/v1", "models_hash": "x"}}
	c, _ = newTestCatalog(t, &now, codex)
	c.get = func(context.Context, *Auth, string) ([]byte, int) {
		return []byte(`{"data":[{"id":"openai/gpt-a"},{"id":"vendor-chat"}]}`), http.StatusOK
	}
	c.Refresh(t.Context(), false)
	if got := modelIDs(c.Configured(codex, configured("gpt-a", "vendor-chat", "gpt-b"))); got != "alias-gpt-a,alias-vendor-chat" {
		t.Fatalf("codex key offers %q", got)
	}
	var off *UpstreamCatalog
	if got := off.Configured(codex, configured("gpt-b")); len(got) != 1 {
		t.Fatal("switched-off lists must leave the configuration alone")
	}
}

// An upstream without a list endpoint offers nothing by itself, and that is an
// answer rather than an outage.
func TestUpstreamCatalogWithoutListEndpoint(t *testing.T) {
	now := time.Unix(1234567, 0)
	a := &Auth{ID: "no-list", Provider: "claude", Status: StatusActive, Attributes: map[string]string{"api_key": "fixture", "base_url": "https://relay.test"}}
	c, _ := newTestCatalog(t, &now, a)
	c.get = func(context.Context, *Auth, string) ([]byte, int) { return nil, http.StatusNotFound }
	c.Refresh(t.Context(), false)
	if models, governed := c.Models(a, []*registry.ModelInfo{{ID: "claude-builtin-only"}}); !governed || len(models) != 0 || c.Unavailable("claude-x") {
		t.Fatalf("offers %q governed=%v unavailable=%v", modelIDs(models), governed, c.Unavailable("claude-x"))
	}
}
