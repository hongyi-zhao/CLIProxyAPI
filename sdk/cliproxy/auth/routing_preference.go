package auth

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

type preferenceKey struct{}
type preferenceContext struct {
	policy  *config.RoutingPreference
	catalog *CodexCatalog
	model   string
}

func (m *Manager) withRoutingPreference(ctx context.Context, model string) context.Context {
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil || !cfg.Routing.Preference.Active() {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, preferenceKey{}, preferenceContext{cfg.Routing.Preference, m.CodexCatalog(), model})
}

func routingIndex(a *Auth) string {
	if a.Index != "" {
		return a.Index
	}
	// Never mutate a manager snapshot while reading a ranking hint.
	return a.Clone().EnsureIndex()
}

// RoutingHints contains only fresh, advisory facts. Never include token expiration.
type RoutingHints struct {
	Remaining  *float64   `json:"remaining,omitempty"`
	ResetAt    *time.Time `json:"reset-at,omitempty"`
	ExpiresAt  *time.Time `json:"expires-at,omitempty"`
	Free       *bool      `json:"free,omitempty"`
	ObservedAt *time.Time `json:"observed-at,omitempty"`
}

func subscriptionEnd(a *Auth, now time.Time) *time.Time {
	value := a.Metadata["chatgpt_subscription_active_until"]
	if value == nil {
		token, _ := a.Metadata["id_token"].(string)
		if token == "" {
			return nil
		}
		claims, err := codex.ParseJWTToken(token)
		if err != nil || claims == nil {
			return nil
		}
		value = claims.CodexAuthInfo.ChatgptSubscriptionActiveUntil
	}
	var end time.Time
	switch v := value.(type) {
	case string:
		end, _ = time.Parse(time.RFC3339, v)
	case float64:
		if v > 0 && v <= 253402300799 {
			end = time.Unix(int64(v), 0)
		}
	}
	if end.After(now) {
		return &end
	}
	return nil
}

// RoutingHintsFor returns upstream observations for the management view without polling.
func (c *CodexCatalog) RoutingHintsFor(a *Auth, now time.Time) RoutingHints {
	return c.routingHints(a, "", "", now)
}

func (c *CodexCatalog) routingHints(a *Auth, model, mode string, now time.Time) RoutingHints {
	var hints RoutingHints
	if a == nil || !strings.EqualFold(a.Provider, "codex") || !eligibleCodex(a) {
		return hints
	}
	if mode == "" || mode == "earliest-expiry" {
		hints.ExpiresAt = subscriptionEnd(a, now)
	}
	if mode == "earliest-expiry" {
		return hints
	}
	var item accountCatalog
	if c != nil {
		item = c.entry(a)
	}
	if item.plan != "" && !item.fetched.After(now) && now.Sub(item.fetched) < catalogGrace {
		free := item.plan == "free"
		hints.Free = &free
	}
	if strings.HasPrefix(strings.TrimPrefix(model, a.Prefix+"/"), "gpt-image-") {
		return hints
	}
	q := item.quota.withHeaders(a)
	if q.reset.After(now) && !now.Before(q.at) && now.Sub(q.at) < catalogGrace {
		hints.ResetAt = &q.reset
		hints.Remaining = &q.remaining
		hints.ObservedAt = &q.at
	}
	return hints
}

// Lowest score wins. Unknown inputs never masquerade as zero cost or empty quota.
func (p preferenceContext) score(a *Auth, now time.Time) (float64, bool) {
	index := routingIndex(a)
	r := p.policy.Accounts[index]
	switch p.policy.Mode {
	case "preferred":
		return 0, index != "" && index == p.policy.Preferred
	case "ordered":
		if r.Order > 0 {
			return float64(r.Order), true
		}
		return math.Inf(1), true
	case "lowest-cost":
		if r.Cost != nil {
			return *r.Cost, true
		}
		return 0, false
	}
	hints := p.catalog.routingHints(a, p.model, p.policy.Mode, now)
	switch p.policy.Mode {
	case "balanced", "earliest-reset":
		reset, _ := time.Parse(time.RFC3339, r.ResetAt)
		remaining := r.Remaining
		if hints.ResetAt != nil {
			reset, remaining = *hints.ResetAt, hints.Remaining
		}
		if reset.After(now) {
			if p.policy.Mode == "earliest-reset" {
				return reset.Sub(now).Seconds(), true
			}
			if remaining != nil {
				return -*remaining, true
			}
		}
	case "earliest-expiry":
		end, _ := time.Parse(time.RFC3339, r.ExpiresAt)
		if hints.ExpiresAt != nil {
			end = *hints.ExpiresAt
		}
		if end.After(now) {
			return end.Sub(now).Seconds(), true
		}
	case "free-first":
		free := r.Free
		if hints.Free != nil {
			free = hints.Free
		}
		return 0, free != nil && *free
	}
	return 0, false
}

// Called only on unbound choices after model, priority, cooldown and transport
// filtering. Keep the original ID order for round robin and all ties.
func preferredCredentials(ctx context.Context, available []*Auth, now time.Time) []*Auth {
	if ctx == nil || len(available) < 2 {
		return available
	}
	p, ok := ctx.Value(preferenceKey{}).(preferenceContext)
	if !ok || !p.policy.Active() {
		return available
	}
	var best []*Auth
	var lowest float64
	for _, a := range available {
		score, known := p.score(a, now)
		if !known {
			continue
		}
		if len(best) == 0 || score < lowest {
			lowest = score
			best = append(best[:0], a)
		} else if score == lowest && p.policy.Mode != "ordered" {
			best = append(best, a)
		}
	}
	if len(best) == 0 {
		return available
	}
	return best
}
