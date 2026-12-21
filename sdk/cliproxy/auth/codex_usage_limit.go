package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The usage endpoint describes entitlement and temporary availability separately.
// Never withdraw a model from the registry just because its quota is spent.
type codexQuotaObservation struct {
	at, until time.Time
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

func (l *codexUsageLimit) observation(at time.Time) (codexQuotaObservation, bool) {
	if l == nil || at.IsZero() {
		return codexQuotaObservation{}, false
	}
	q := codexQuotaObservation{at: at}
	full := false
	unknownReset := false
	for _, w := range []codexUsageWindow{l.Primary, l.Secondary} {
		if w.Used == nil || *w.Used != 100 {
			continue
		}
		full = true
		// A relative reset is relative to the observation, never to each pick.
		var reset time.Time
		switch {
		case w.ResetAt > 0 && w.ResetAt <= 253402300799:
			reset = time.Unix(w.ResetAt, 0)
		case w.ResetAfter > 0 && w.ResetAfter <= 7*86400:
			reset = at.Add(time.Duration(w.ResetAfter) * time.Second)
		default:
			unknownReset = true
		}
		if reset.After(q.until) {
			q.until = reset
		}
	}
	// An explicit permission can cover a rounded 100% or available credits.
	denied := l.Allowed != nil && !*l.Allowed || l.Reached != nil && *l.Reached
	if !denied && (l.Allowed != nil || l.Reached != nil) {
		return codexQuotaObservation{at: at}, true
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

func (c *CodexCatalog) quotaUntil(a *Auth, model string, now time.Time) time.Time {
	if c == nil || a == nil || !strings.EqualFold(a.Provider, "codex") || !eligibleCodex(a) {
		return time.Time{}
	}
	// Built-in images and separately metered tools are not text usage.
	if strings.HasPrefix(strings.TrimPrefix(model, a.Prefix+"/"), "gpt-image-") {
		return time.Time{}
	}
	q := c.entry(a).quota
	if a.Quota.ObservedAt.After(q.at) && len(a.Quota.Signals) > 0 {
		if newer, known := codexHeaderQuota(a.Quota); known {
			q = newer
		}
	}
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
