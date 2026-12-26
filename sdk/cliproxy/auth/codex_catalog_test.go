package auth

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const testCatalogData = `{"models":[
 {"slug":"new-paid","available_in_plans":["prolite"],"visibility":"list","context_window":64000,"unseen_field":"kept"},
 {"slug":"new-hidden","available_in_plans":["free","prolite"],"visibility":"hide"},
 {"slug":"disabled","supported_in_api":false},
 {"slug":"empty","available_in_plans":[]},
 {"slug":"common"}
]}`

type catalogOnlyExecutor struct{ ProviderExecutor }

func (*catalogOnlyExecutor) Identifier() string { return "codex" }

func TestCodexCatalogRoutesByCurrentAccount(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.RegisterExecutor(&catalogOnlyExecutor{})
	now := time.Unix(1234567, 0)
	reg := registry.GetGlobalRegistry()
	ctx := t.Context()
	accounts := map[string]string{"catalog-test-a": "free", "catalog-test-b": "prolite"}
	var calls atomic.Int64
	c := &CodexCatalog{manager: m, entries: map[string]accountCatalog{}, now: func() time.Time { return now }}
	c.get = func(ctx context.Context, a *Auth, path, version string) ([]byte, int) {
		calls.Add(1)
		if path == "wham/usage" {
			return []byte(fmt.Sprintf(`{"plan_type":"%s"}`, accounts[a.ID])), 200
		}
		if !strings.HasPrefix(path, "codex/models?client_version=") {
			t.Errorf("wrong endpoint: %s", path)
		}
		return []byte(testCatalogData), 200
	}
	c.publish = func(_ context.Context, a *Auth) {
		models := c.Models(a, []*registry.ModelInfo{{ID: "old-static"}})
		reg.RegisterClient(a.ID, a.Provider, models)
		m.RefreshSchedulerEntry(a.ID)
	}
	m.codexCatalog.Store(c)
	for id := range accounts {
		a := &Auth{ID: id, Provider: "codex", Status: StatusActive, Metadata: map[string]any{"account_id": id, "access_token": "fixture"}, Attributes: map[string]string{"plan_type": "prolite"}}
		if _, err := m.Register(ctx, a); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reg.UnregisterClient(id) })
		if len(c.Models(a, nil)) != 0 {
			t.Fatal("unverified account advertised models")
		}
	}
	refresh := func() {
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Go(func() { c.Refresh(ctx, false) })
		}
		wg.Wait()
	}
	refresh()
	if calls.Load() != 4 {
		t.Fatalf("got %d requests for concurrent refresh", calls.Load())
	}
	check := func(expected string) {
		t.Helper()
		for i := 0; i < 8; i++ {
			var got *Auth
			var err error
			if i%2 == 0 {
				got, err = m.SelectAuthWithCredentialPolicy(ctx, "codex", "new-paid", CredentialPolicyCodexModelsV1, cliproxyexecutor.Options{})
			} else {
				got, _, err = m.pickNext(ctx, "codex", "new-paid", cliproxyexecutor.Options{}, nil)
			}
			if expected == "" {
				if err == nil || got != nil {
					t.Fatalf("routed after downgrade: %v", got)
				}
			} else if err != nil || got == nil || got.ID != expected {
				t.Fatalf("want %s, got %v err %v", expected, got, err)
			}
		}
	}
	check("catalog-test-b")
	if c.WaitingForEntitlement("new-paid") {
		t.Fatal("model publication failure would bypass readiness")
	}
	for id := range accounts {
		if !reg.ClientSupportsModel(id, "new-hidden") || !reg.ClientSupportsModel(id, "common") {
			t.Fatal("lost authorized models")
		}
		for _, bad := range []string{"disabled", "empty", "old-static"} {
			if reg.ClientSupportsModel(id, bad) {
				t.Fatalf("unexpected %s", bad)
			}
		}
	}
	b, etag, ok := c.Manifest()
	if !ok || ojson.GetBytes(b, "models.#").Int() != 3 || ojson.GetBytes(b, `models.#(slug=="new-paid").unseen_field`).String() != "kept" {
		t.Fatalf("incorrect merged catalog %s", b)
	}
	accounts["catalog-test-b"] = "free"
	now = now.Add(catalogTTL)
	refresh()
	check("")
	if !c.WaitingForEntitlement("new-paid") {
		t.Fatal("downgraded accounts would prevent management startup")
	}
	if b2, etag2, _ := c.Manifest(); etag == etag2 || strings.Contains(string(b2), "new-paid") {
		t.Fatal("stale or duplicate manifest after downgrade")
	}
	accounts["catalog-test-a"] = "prolite"
	c.invalidate("catalog-test-a")
	refresh()
	check("catalog-test-a")
	if calls.Load() != 10 {
		t.Fatalf("expected a single account refresh, got %d requests", calls.Load())
	}
}

func TestCodexCatalogCacheAndRevocation(t *testing.T) {
	r := &Auth{ID: "auth", Provider: "codex", Metadata: map[string]any{"account_id": "a", "access_token": "fixture"}}
	now := time.Unix(1234567, 0)
	plan := "prolite"
	status := 200
	payload := testCatalogData
	c := &CodexCatalog{now: func() time.Time { return now },
		get: func(_ context.Context, a *Auth, path, version string) ([]byte, int) {
			if path == "wham/usage" {
				return []byte(fmt.Sprintf(`{"plan_type":"%s"}`, plan)), 200
			}
			return []byte(payload), status
		}}
	load := func(old accountCatalog) accountCatalog { return c.load(t.Context(), r, old, "0.179.0") }
	original := load(accountCatalog{})
	if original.state != "live" || len(original.models) != 3 {
		t.Fatalf("invalid first response %+v", original)
	}
	status = 503
	now = now.Add(catalogTTL)
	if v := load(original); v.state != "stale" || v.fetched != original.fetched {
		t.Fatal("temporary failure discarded or extended cache")
	}
	plan = "free"
	if v := load(original); v.state != "unavailable" || len(v.models) != 0 {
		t.Fatal("plan change preserved unauthorized models")
	}
	plan = "prolite"
	r.Metadata["account_id"] = "b"
	if v := load(original); v.state != "unavailable" {
		t.Fatal("reused snapshot from replaced account")
	}
	r.Metadata["account_id"] = "a"
	for _, code := range []int{401, 403} {
		status = code
		if v := load(original); v.state != "denied" || len(v.models) != 0 {
			t.Fatal("authorization denied but models retained")
		}
	}
	status = 200
	payload = `{"models":[]}`
	if v := load(original); v.state != "live" || len(v.models) != 0 {
		t.Fatal("empty server catalog was ignored")
	}
	payload = `{"error":"not a catalog"}`
	if v := load(original); v.state != "stale" {
		t.Fatal("malformed data overwrote good catalog")
	}
	now = now.Add(catalogGrace)
	if v := load(original); v.state != "unavailable" || len(v.models) != 0 {
		t.Fatal("expired snapshot retained")
	}
}

// The account list never mentions image tools: they are accepted by name but
// not offered, unless the account does list one.
func TestCodexCatalogDoesNotOfferImageTools(t *testing.T) {
	now := time.Unix(1234567, 0)
	a := &Auth{ID: "codex-image-test", Provider: "codex", Status: StatusActive, Attributes: map[string]string{"auth_kind": "oauth"}, Metadata: map[string]any{"account_id": "a"}}
	c := &CodexCatalog{now: func() time.Time { return now }, entries: map[string]accountCatalog{
		a.ID: {identity: accountKey(a), checked: now, fetched: now, state: "live", models: []accountModel{{Slug: "gpt-listed"}, {Slug: "gpt-image-2"}}},
	}}
	unlisted := 0
	for _, model := range c.Models(a, nil) {
		if listed := model.ID == "gpt-listed" || model.ID == "gpt-image-2"; model.Unlisted == listed {
			t.Errorf("%s: unlisted = %v", model.ID, model.Unlisted)
		}
		if model.Unlisted {
			unlisted++
		}
	}
	if unlisted == 0 {
		t.Fatal("image tools can no longer be requested by name")
	}
}
