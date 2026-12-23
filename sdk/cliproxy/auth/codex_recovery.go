package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// Only real demand accelerates the inexpensive usage read. Model discovery
// keeps its independent cache. A blocked route can join a check already in flight.
const (
	codexActiveProbe   = 10 * time.Second
	codexPanelProbe    = 30 * time.Second
	codexProbeDebounce = 2 * time.Second
)

type codexRecovery struct {
	done      chan struct{}
	recovered bool // published before closing done
}

// Called with m.mu read-locked, after normal eligibility filtering.
func (m *Manager) codexRecoveryForCandidates(ctx context.Context, candidates []*Auth, model string, now time.Time, headers http.Header, urgent bool) []*codexRecovery {
	c := m.CodexCatalog()
	if c == nil {
		return nil
	}
	minAge := codexActiveProbe
	if urgent {
		minAge = 0
	}
	var wait []*codexRecovery
	for _, a := range candidates {
		if !eligibleCodex(a) {
			continue
		}
		key := m.selectionModelForAuth(a, model)
		if c.quotaUntil(a, key, now).IsZero() {
			continue
		}
		// Usage cannot override an independent provider cooldown or auth failure.
		if blocked, _, _ := isAuthBlockedForModelForRequest(ctx, a, key, now, headers); blocked {
			continue
		}
		if probe := c.startRecovery(a, minAge); urgent && probe != nil {
			wait = append(wait, probe)
		}
	}
	return wait
}

// As soon as one account recovers, run the ordinary selector once more. Other
// checks finish independently. A canceled waiter never cancels another request.
func waitForCodexRecovery(ctx context.Context, probes []*codexRecovery) error {
	results := make(chan bool, len(probes))
	for _, probe := range probes {
		go func() {
			<-probe.done
			results <- probe.recovered
		}()
	}
	for range probes {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ready := <-results:
			if ready {
				return ctx.Err()
			}
		}
	}
	return ctx.Err()
}

func (c *CodexCatalog) startRecovery(a *Auth, minAge time.Duration) *codexRecovery {
	key := accountKey(a)
	c.mu.Lock()
	defer c.mu.Unlock()
	if probe := c.probes[key]; probe != nil {
		return probe
	}
	item, ok := c.entries[a.ID]
	now := c.now()
	q := item.quota.withHeaders(a)
	if !ok || item.identity != key || (item.state != "live" && item.state != "stale") ||
		!q.until.After(now) || now.Sub(q.at) < minAge || now.Before(item.probeAfter) {
		return nil
	}
	if c.probes == nil {
		c.probes = make(map[[32]byte]*codexRecovery)
		c.probeSlots = make(chan struct{}, 4)
	}
	probe := &codexRecovery{done: make(chan struct{})}
	c.probes[key] = probe
	go c.runRecovery(a.Clone(), key, c.version, probe)
	return probe
}

func (c *CodexCatalog) runRecovery(a *Auth, key [32]byte, version string, probe *codexRecovery) {
	parent := c.lifetime
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := registry.AccountCatalogContext(parent)
	defer cancel()
	defer func() {
		c.mu.Lock()
		delete(c.probes, key)
		close(probe.done)
		c.mu.Unlock()
	}()
	select {
	case c.probeSlots <- struct{}{}:
		defer func() { <-c.probeSlots }()
	case <-ctx.Done():
		return
	}
	current, ok := c.manager.GetByID(a.ID)
	if !ok || !eligibleCodex(current) || accountKey(current) != key || ctx.Err() != nil {
		return
	}
	started := c.now()
	data, status := c.get(ctx, current, "wham/usage", version)
	var usage codexUsageResponse
	if status != http.StatusOK {
		c.deferProbe(a, status, nil)
		return
	}
	if json.Unmarshal(data, &usage) != nil || ctx.Err() != nil {
		c.deferProbe(a, 0, nil)
		return
	}
	q, known := usage.observation(started)
	if !known {
		c.deferProbe(a, 0, nil)
		return
	}
	current, ok = c.manager.GetByID(a.ID)
	if !ok || !eligibleCodex(current) || accountKey(current) != key {
		return
	}
	item := c.entry(current)
	if plan := strings.TrimSpace(usage.Type); plan != "" && !strings.EqualFold(plan, item.plan) {
		// A plan change needs the full entitlement check before re-selection.
		c.invalidate(a.ID)
		c.Refresh(ctx, false)
	} else {
		c.storeUsage(current, q)
		c.deferProbe(current, http.StatusOK, nil)
	}
	probe.recovered = c.quotaUntil(current, "", c.now()).IsZero()
}

// Debounce successful reads and never turn an upstream failure into a hot loop.
func (c *CodexCatalog) deferProbe(a *Auth, status int, h http.Header) {
	now := c.now()
	until := now.Add(catalogRetry)
	switch status {
	case http.StatusOK:
		until = now.Add(codexProbeDebounce)
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
		until = now.Add(catalogExhaustedTTL)
	}
	value := strings.TrimSpace(h.Get("Retry-After"))
	if seconds, err := strconv.ParseInt(value, 10, 32); err == nil {
		if deadline := now.Add(time.Duration(seconds) * time.Second); deadline.After(until) {
			until = deadline
		}
	} else if deadline, err := http.ParseTime(value); err == nil && deadline.After(until) {
		until = deadline
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if item, ok := c.entries[a.ID]; ok && item.identity == accountKey(a) && until.After(item.probeAfter) {
		item.probeAfter = until
		c.entries[a.ID] = item
	}
}

// CodexRecovery reports when a visible exhausted card should read full details.
// A management hint never grants permissions, invokes a model or redeems a reset.
func (c *CodexCatalog) CodexRecovery(ctx context.Context, a *Auth) bool {
	return c.RecoveryStatus(ctx, a).Refresh
}

// CodexRecoveryStatus keeps the refresh hint and its upstream evidence together.
// A cache hit, unsuccessful probe or local polling tick must not advance the time.
type CodexRecoveryStatus struct {
	Refresh        bool       `json:"refresh"`
	UsageCheckedAt *time.Time `json:"usage_checked_at,omitempty"`
}

// RecoveryStatus shares the routing probe and reads the resulting observation once.
func (c *CodexCatalog) RecoveryStatus(ctx context.Context, a *Auth) CodexRecoveryStatus {
	if c == nil || a == nil || !eligibleCodex(a) || ctx == nil || ctx.Err() != nil {
		return CodexRecoveryStatus{}
	}
	if probe := c.startRecovery(a, codexPanelProbe); probe != nil {
		select {
		case <-ctx.Done():
			return CodexRecoveryStatus{}
		case <-probe.done:
		}
	}
	q := c.entry(a).quota.withHeaders(a)
	if q.at.IsZero() {
		return CodexRecoveryStatus{}
	}
	at := q.at.UTC()
	return CodexRecoveryStatus{
		Refresh:        !q.until.After(c.now()) || q.supplement,
		UsageCheckedAt: &at,
	}
}
