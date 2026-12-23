package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
)

// The usage endpoint describes entitlement and temporary availability separately.
// Never withdraw a model from the registry just because its quota is spent.
type codexQuotaObservation struct {
	at, until  time.Time
	reset      time.Time
	remaining  float64
	supplement bool
}

type codexUsageResponse struct {
	Type    string           `json:"plan_type"`
	Limit   *codexUsageLimit `json:"rate_limit"`
	Credits json.RawMessage  `json:"credits"`
	Grants  json.RawMessage  `json:"rate_limit_reset_credits"`
}

func (usage codexUsageResponse) observation(at time.Time) (codexQuotaObservation, bool) {
	q, ok := usage.Limit.observation(at)
	if !ok || q.until.IsZero() {
		return q, ok
	}
	// Optional balances are dashboard hints, not routing permissions. Do not
	// lose the plan and rate limits on an unexpected credits payload.
	var credits struct {
		Has       bool            `json:"has_credits"`
		Unlimited bool            `json:"unlimited"`
		Balance   json.RawMessage `json:"balance"`
	}
	var grants struct {
		Available  int `json:"available_count"`
		Applicable int `json:"applicable_available_count"`
	}
	if len(usage.Credits) != 0 && json.Unmarshal(usage.Credits, &credits) == nil {
		balance, _ := strconv.ParseFloat(strings.Trim(string(credits.Balance), "\""), 64)
		q.supplement = credits.Has || credits.Unlimited || balance > 0
	}
	if len(usage.Grants) != 0 && json.Unmarshal(usage.Grants, &grants) == nil {
		q.supplement = q.supplement || grants.Available > 0 || grants.Applicable > 0
	}
	return q, ok
}

// ObserveUsage reuses a management poll for this exact credential. An arbitrary
// management proxy request must not be able to change another account's routes.
func (c *CodexCatalog) ObserveUsage(a *Auth, resp *http.Response, data []byte, started time.Time) {
	if c == nil || a == nil || !eligibleCodex(a) || resp == nil || resp.StatusCode != http.StatusOK {
		return
	}
	req := resp.Request
	if req == nil || req.Response != nil || req.Method != http.MethodGet || req.URL == nil ||
		req.URL.String() != catalogOrigin+"wham/usage" || req.Host != req.URL.Host {
		return
	}
	id, _ := a.Metadata["account_id"].(string)
	token, _ := a.Metadata["access_token"].(string)
	if id == "" || token == "" || req.Header.Get("ChatGPT-Account-Id") != id ||
		req.Header.Get("Authorization") != "Bearer "+token {
		return
	}
	var usage codexUsageResponse
	if json.Unmarshal(data, &usage) != nil {
		return
	}
	q, known := usage.observation(started)
	if !known {
		return
	}
	c.storeUsage(a, q)
}

func (c *CodexCatalog) storeUsage(a *Auth, q codexQuotaObservation) {
	identity := accountKey(a)
	c.mu.Lock()
	defer c.mu.Unlock()
	item, ok := c.entries[a.ID]
	if !ok || item.identity != identity || !q.at.After(item.quota.at) {
		return
	}
	// Only the full catalog lookup can publish or revoke model entitlements.
	item.quota = q
	c.entries[a.ID] = item
}

type codexUsageWindow struct {
	Used       *float64 `json:"used_percent"`
	ResetAt    int64    `json:"reset_at"`
	ResetAfter int64    `json:"reset_after_seconds"`
}

type codexUsageLimit struct {
	Allowed   *bool            `json:"allowed"`
	Reached   *bool            `json:"limit_reached"`
	Primary   codexUsageWindow `json:"primary_window"`
	Secondary codexUsageWindow `json:"secondary_window"`
}

func (w codexUsageWindow) resetTime(at time.Time) time.Time {
	switch {
	case w.ResetAt > 0 && w.ResetAt <= 253402300799:
		return time.Unix(w.ResetAt, 0)
	case w.ResetAfter > 0 && w.ResetAfter <= 7*86400:
		return at.Add(time.Duration(w.ResetAfter) * time.Second)
	}
	return time.Time{}
}

func (l *codexUsageLimit) observation(at time.Time) (codexQuotaObservation, bool) {
	if l == nil || at.IsZero() {
		return codexQuotaObservation{}, false
	}
	q := codexQuotaObservation{at: at}
	full := false
	unknownReset := false
	for _, w := range []codexUsageWindow{l.Primary, l.Secondary} {
		reset := w.resetTime(at)
		// Ranking evidence never grants permission or changes the cooldown.
		if w.Used != nil && *w.Used >= 0 && *w.Used <= 100 && reset.After(at) {
			if q.reset.IsZero() || 100-*w.Used < q.remaining {
				q.remaining = 100 - *w.Used
			}
			if q.reset.IsZero() || reset.Before(q.reset) {
				q.reset = reset
			}
		}
		if w.Used == nil || *w.Used != 100 {
			continue
		}
		full = true
		// A relative reset is relative to the observation, never to each pick.
		if reset.IsZero() {
			unknownReset = true
		}
		if reset.After(q.until) {
			q.until = reset
		}
	}
	// An explicit permission can cover a rounded 100% or available credits.
	denied := l.Allowed != nil && !*l.Allowed || l.Reached != nil && *l.Reached
	if !denied && (l.Allowed != nil || l.Reached != nil) {
		q.until = time.Time{}
		return q, true
	}
	if !denied && !full {
		// A partial header set must not clear a known weekly exhaustion.
		healthy := func(p *float64) bool { return p != nil && *p >= 0 && *p < 100 }
		if healthy(l.Primary.Used) && healthy(l.Secondary.Used) {
			return q, true
		}
		return codexQuotaObservation{}, false
	}
	if !full || unknownReset {
		if fallback := at.Add(catalogTTL); fallback.After(q.until) {
			q.until = fallback
		}
	}
	return q, true
}

func codexHeaderQuota(q QuotaState) (codexQuotaObservation, bool) {
	flag := func(name string) *bool {
		v, err := strconv.ParseBool(q.Signals[name])
		if err != nil {
			return nil
		}
		return &v
	}
	window := func(prefix string) codexUsageWindow {
		var w codexUsageWindow
		if v, err := strconv.ParseFloat(q.Signals[prefix+"Used-Percent"], 64); err == nil {
			w.Used = &v
		}
		w.ResetAt, _ = strconv.ParseInt(q.Signals[prefix+"Reset-At"], 10, 64)
		w.ResetAfter, _ = strconv.ParseInt(q.Signals[prefix+"Reset-After-Seconds"], 10, 64)
		return w
	}
	l := codexUsageLimit{Allowed: flag("X-Codex-Allowed"), Reached: flag("X-Codex-Limit-Reached"),
		Primary: window("X-Codex-Primary-"), Secondary: window("X-Codex-Secondary-")}
	return l.observation(q.ObservedAt)
}

// Catalog scheduling and routing must agree on the most recent trustworthy observation.
func (q codexQuotaObservation) withHeaders(a *Auth) codexQuotaObservation {
	if a.Quota.ObservedAt.After(q.at) && len(a.Quota.Signals) > 0 {
		if newer, known := codexHeaderQuota(a.Quota); known {
			return newer
		}
	}
	return q
}

func (c *CodexCatalog) quotaUntil(a *Auth, model string, now time.Time) time.Time {
	if c == nil || a == nil || !strings.EqualFold(a.Provider, "codex") || !eligibleCodex(a) {
		return time.Time{}
	}
	// Built-in images and separately metered tools are not text usage.
	if strings.HasPrefix(strings.TrimPrefix(model, a.Prefix+"/"), "gpt-image-") {
		return time.Time{}
	}
	q := c.entry(a).quota.withHeaders(a)
	if q.until.After(now) && !q.at.After(now) {
		return q.until
	}
	return time.Time{}
}

// Keep the executor's authoritative cooldowns (including Retry-After) intact.
// A usage observation only adds an independent temporary restriction.
func (m *Manager) routeBlock(ctx context.Context, a *Auth, model string, now time.Time, headers ...http.Header) (bool, blockReason, time.Time) {
	blocked, reason, next := isAuthBlockedForModelForRequest(ctx, a, model, now, headers...)
	if !blocked || reason == blockReasonCooldown {
		if until := m.CodexCatalog().quotaUntil(a, model, now); until.After(next) {
			return true, blockReasonCooldown, until
		}
	}
	return blocked, reason, next
}
