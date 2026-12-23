package auth

import (
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"net/http"
	"testing"
	"time"
)

func TestRoutingPreferenceSelection(t *testing.T) {
	const model = "routing-preference-test"
	registerSchedulerModels(t, "gemini", model, "route-a", "route-b", "route-c")
	now := time.Now()
	later := now.Add(5 * time.Hour).Format(time.RFC3339)
	sooner := now.Add(time.Hour).Format(time.RFC3339)
	yes, no := true, false
	low, high := 0.0, 80.0
	for name, sel := range map[string]Selector{"round": &RoundRobinSelector{}, "weighted": &WeightedRoundRobinSelector{}, "fill": &FillFirstSelector{}} {
		t.Run(name, func(t *testing.T) {
			m := NewManager(nil, sel, nil)
			m.executors["gemini"] = schedulerTestExecutor{}
			keys := map[string]string{}
			for _, id := range []string{"route-a", "route-b", "route-c", "route-d"} {
				priority := "1"
				if id == "route-c" {
					priority = "0"
				}
				a := &Auth{ID: id, Provider: "gemini", Status: StatusActive, Attributes: map[string]string{"priority": priority}}
				if _, err := m.Register(t.Context(), a); err != nil {
					t.Fatal(err)
				}
				keys[id] = a.EnsureIndex()
			}
			profiles := map[string]config.RoutingProfile{
				keys["route-a"]: {Order: 2, Cost: &high, Remaining: &low, Free: &no, ResetAt: later, ExpiresAt: later},
				keys["route-b"]: {Order: 1, Cost: &low, Remaining: &high, Free: &yes, ResetAt: sooner, ExpiresAt: sooner},
			}
			set := func(mode, preferred string) {
				m.SetConfig(&config.Config{Routing: config.RoutingConfig{Preference: &config.RoutingPreference{Mode: mode, Preferred: keys[preferred], Accounts: profiles}}})
			}
			for _, mode := range []string{"preferred", "ordered", "balanced", "earliest-reset", "earliest-expiry", "free-first", "lowest-cost"} {
				set(mode, "route-b")
				got, _, err := m.pickNext(t.Context(), "gemini", model, cliproxyexecutor.Options{}, nil)
				if err != nil || got.ID != "route-b" {
					t.Fatalf("%s pick = %v, err=%v", mode, got, err)
				}
				got, _, _, err = m.pickNextMixed(t.Context(), []string{"gemini", "claude"}, model, cliproxyexecutor.Options{}, nil)
				if err != nil || got.ID != "route-b" {
					t.Fatalf("%s mixed pick = %v, err=%v", mode, got, err)
				}
				got, _, err = m.pickNext(t.Context(), "gemini", model, cliproxyexecutor.Options{}, map[string]struct{}{"route-b": {}})
				if err != nil || got.ID != "route-a" {
					t.Fatalf("%s retry = %v, err=%v", mode, got, err)
				}
			}
			for _, id := range []string{"route-c", "route-d"} {
				set("preferred", id)
				got, _, err := m.pickNext(t.Context(), "gemini", model, cliproxyexecutor.Options{}, nil)
				if err != nil || (got.ID != "route-a" && got.ID != "route-b") {
					t.Fatalf("tier or model bypassed: %v %v", got, err)
				}
			}
			set("off", "route-a")
			if !m.useSchedulerFastPath() {
				t.Fatal("default scheduling was not restored")
			}
		})
	}
}

func TestRoutingPreferenceRespectsBindings(t *testing.T) {
	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &RoundRobinSelector{}, TTL: time.Hour})
	defer selector.Stop()
	m := NewManager(nil, selector, nil)
	m.executors["gemini"] = schedulerTestExecutor{}
	a := &Auth{ID: "sticky-a", Provider: "gemini", Status: StatusActive}
	b := &Auth{ID: "sticky-b", Provider: "gemini", Status: StatusActive}
	for _, auth := range []*Auth{a, b} {
		if _, err := m.Register(t.Context(), auth); err != nil {
			t.Fatal(err)
		}
	}
	pick := func(session string, preferred, want *Auth) {
		t.Helper()
		m.SetConfig(&config.Config{Routing: config.RoutingConfig{Preference: &config.RoutingPreference{Mode: "preferred", Preferred: preferred.EnsureIndex()}}})
		got, _, err := m.pickNext(t.Context(), "gemini", "", cliproxyexecutor.Options{Headers: http.Header{"X-Session-ID": {session}}}, nil)
		if err != nil || got.ID != want.ID {
			t.Fatalf("session %s = %v, err=%v", session, got, err)
		}
	}
	pick("first", a, a)
	pick("first", b, a)
	pick("second", b, b)
}

func TestRoutingPreferenceOnlyFreshFacts(t *testing.T) {
	now := time.Unix(1700000000, 0)
	yes := true
	usedA, usedB := 20.0, 85.0
	q, ok := (&codexUsageLimit{Allowed: &yes, Primary: codexUsageWindow{Used: &usedA, ResetAfter: 60}, Secondary: codexUsageWindow{Used: &usedB, ResetAfter: 2000}}).observation(now)
	if !ok || !q.until.IsZero() {
		t.Fatal("unexpected cooldown")
	}
	a := &Auth{ID: "quota-test", Provider: "codex", Status: StatusActive, Metadata: map[string]any{"account_id": "test", "access_token": "fixture", "expires_at": now.Add(10 * time.Second).Format(time.RFC3339)}, Attributes: map[string]string{"plan_type": "prolite"}}
	c := &CodexCatalog{entries: map[string]accountCatalog{a.ID: {identity: accountKey(a), plan: "free", fetched: now, quota: q}}}
	h := c.RoutingHintsFor(a, now)
	if h.Free == nil || !*h.Free || h.Remaining == nil || *h.Remaining != 15 || h.ResetAt == nil || !h.ResetAt.Equal(now.Add(time.Minute)) || h.ExpiresAt != nil {
		t.Fatalf("facts: %+v", h)
	}
	if c.RoutingHintsFor(a, now.Add(time.Minute)).Remaining != nil || c.RoutingHintsFor(a, now.Add(catalogGrace)).Free != nil || c.routingHints(a, "gpt-image-2", "balanced", now).Remaining != nil {
		t.Fatal("stale or inapplicable facts")
	}
	a.Metadata["account_id"] = "replacement"
	if c.RoutingHintsFor(a, now).Free != nil {
		t.Fatal("other account's identity matched")
	}
	a.Metadata["chatgpt_subscription_active_until"] = now.Add(time.Hour).Format(time.RFC3339)
	if c.RoutingHintsFor(a, now).ExpiresAt == nil {
		t.Fatal("subscription expiry missing")
	}
}
