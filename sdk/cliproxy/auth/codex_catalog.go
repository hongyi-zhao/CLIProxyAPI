package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"golang.org/x/sync/singleflight"
)

const (
	catalogTTL   = time.Minute
	catalogGrace = 5 * time.Minute
	catalogRetry = 15 * time.Second
	// Leave time to retry temporary catalog failures before the five-minute grace expires.
	catalogExhaustedTTL = 3 * time.Minute
	catalogOrigin       = "https://chatgpt.com/backend-api/"
)

type accountModel struct {
	Slug       string   `json:"slug"`
	Name       string   `json:"display_name"`
	Visibility string   `json:"visibility"`
	API        *bool    `json:"supported_in_api"`
	Plans      []string `json:"available_in_plans"`
	Context    int      `json:"context_window"`
	Levels     []struct {
		Effort string `json:"effort"`
	} `json:"supported_reasoning_levels"`
	raw json.RawMessage
}

type accountCatalog struct {
	identity         [32]byte
	checked, fetched time.Time
	plan, state      string
	models           []accountModel
	quota            codexQuotaObservation
	probeAfter       time.Time
}

func accountKey(a *Auth) [32]byte {
	// Never key by a file name or email alone. Token rotation within one
	// account is fine, but a replacement credential must be rechecked.
	id, _ := a.Metadata["account_id"].(string)
	if id == "" {
		id, _ = a.Metadata["access_token"].(string)
	}
	return sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s", a.ID, a.RegistrationEpoch, id)))
}

func eligibleCodex(a *Auth) bool {
	return CredentialPolicyAllows(CredentialPolicyCodexModelsV1, a) && !a.Disabled && a.Status != StatusDisabled
}

// CodexCatalog stores immutable per-credential snapshots. Only the intersection
// of the server catalog and the current account plan authorizes a text model.
type CodexCatalog struct {
	manager    *Manager
	publish    func(context.Context, *Auth)
	now        func() time.Time
	get        func(context.Context, *Auth, string, string) ([]byte, int)
	mu         sync.RWMutex
	entries    map[string]accountCatalog
	version    string
	flight     singleflight.Group
	lifetime   context.Context
	probes     map[[32]byte]*codexRecovery
	probeSlots chan struct{}
}

func (m *Manager) CodexCatalog() *CodexCatalog {
	if m == nil {
		return nil
	}
	return m.codexCatalog.Load()
}

func (m *Manager) StartCodexCatalog(ctx context.Context, publish func(context.Context, *Auth)) {
	c := &CodexCatalog{manager: m, publish: publish, now: time.Now, entries: make(map[string]accountCatalog), version: "0.179.0", lifetime: ctx}
	c.get = c.request
	if !m.codexCatalog.CompareAndSwap(nil, c) {
		return
	}
	c.Refresh(ctx, false)
	go func() {
		t := time.NewTicker(catalogRetry)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.Refresh(ctx, false)
			}
		}
	}()
}

func (c *CodexCatalog) request(ctx context.Context, a *Auth, path, version string) ([]byte, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, catalogOrigin+path, nil)
	if err != nil {
		return nil, 0
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Originator", "codex_cli_rs")
	req.Header.Set("User-Agent", "codex_cli_rs/"+version)
	if id, _ := a.Metadata["account_id"].(string); id != "" {
		req.Header.Set("ChatGPT-Account-Id", id)
	}
	resp, err := c.manager.HttpRequest(ctx, a, req)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if path == "wham/usage" {
			c.deferProbe(a, resp.StatusCode, resp.Header)
		}
		return nil, resp.StatusCode
	}
	const limit = 32 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil, 0
	}
	return b, resp.StatusCode
}

func parseAccountModels(data []byte, plan string) ([]accountModel, bool) {
	var doc struct {
		Models []json.RawMessage `json:"models"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.Models == nil || plan == "" {
		return nil, false
	}
	seen := make(map[string]bool)
	out := make([]accountModel, 0, len(doc.Models))
	for _, raw := range doc.Models {
		var row accountModel
		if json.Unmarshal(raw, &row) != nil || row.Slug == "" || strings.ContainsAny(row.Slug, " \n\t\r/") || seen[row.Slug] {
			return nil, false
		}
		seen[row.Slug] = true
		if row.API != nil && !*row.API {
			continue
		}
		if row.Plans != nil && !slices.Contains(row.Plans, plan) {
			continue
		}
		// The "hide" flag controls the UI, not authorization for existing sessions.
		row.raw = raw
		out = append(out, row)
	}
	return out, true
}

func (c *CodexCatalog) load(ctx context.Context, a *Auth, previous accountCatalog, version string) accountCatalog {
	ctx, cancel := registry.AccountCatalogContext(ctx)
	defer cancel()
	var models, usage []byte
	var ms, us int
	started := c.now()
	var wg sync.WaitGroup
	wg.Go(func() { models, ms = c.get(ctx, a.Clone(), "codex/models?client_version="+version, version) })
	wg.Go(func() {
		usage, us = c.get(ctx, a.Clone(), "wham/usage", version)
	})
	wg.Wait()
	now := c.now()
	next := accountCatalog{identity: accountKey(a), checked: now, state: "unavailable"}
	if ms == 401 || ms == 403 || us == 401 || us == 403 {
		next.state = "denied"
		return next
	}
	if previous.identity == next.identity {
		next.quota = previous.quota
	}
	var plan codexUsageResponse
	if us == 200 && json.Unmarshal(usage, &plan) == nil {
		next.plan = strings.TrimSpace(strings.ToLower(plan.Type))
		if q, known := plan.observation(started); known {
			next.quota = q
		}
	}
	if ms == 200 && next.plan != "" {
		if list, ok := parseAccountModels(models, next.plan); ok {
			next.fetched, next.models, next.state = now, list, "live"
			return next
		}
	}
	// A confirmed plan change invalidates the old catalog even if the second
	// endpoint is unavailable. Neither auth failures nor a successful empty
	// catalog are transient failures.
	if previous.identity == next.identity && !previous.fetched.IsZero() && now.Sub(previous.fetched) < catalogGrace && (next.plan == "" || next.plan == previous.plan) {
		previous.checked, previous.state, previous.quota = now, "stale", next.quota
		return previous
	}
	return next
}

func (c *CodexCatalog) entry(a *Auth) accountCatalog {
	c.mu.RLock()
	item := c.entries[a.ID]
	c.mu.RUnlock()
	if item.identity != accountKey(a) || !eligibleCodex(a) {
		return accountCatalog{}
	}
	return item
}

func (c *CodexCatalog) HasAccounts() bool {
	if c == nil {
		return false
	}
	for _, a := range c.manager.List() {
		if eligibleCodex(a) {
			return true
		}
	}
	return false
}

func (c *CodexCatalog) Unavailable() bool {
	if c == nil {
		return false
	}
	for _, a := range c.manager.List() {
		if !eligibleCodex(a) {
			continue
		}
		r := c.entry(a)
		if r.state == "" || r.state == "unavailable" || (!r.fetched.IsZero() && c.now().Sub(r.fetched) >= catalogGrace) {
			return true
		}
	}
	return false
}

// WaitingForEntitlement distinguishes a legitimately absent model from a
// broken publication. The latter must still fail the socket readiness check.
func (c *CodexCatalog) WaitingForEntitlement(model string) bool {
	if !c.HasAccounts() {
		return false
	}
	for _, a := range c.manager.List() {
		if !eligibleCodex(a) {
			continue
		}
		name := model
		if a.Prefix != "" {
			name = strings.TrimPrefix(name, a.Prefix+"/")
		}
		for _, m := range c.entry(a).models {
			if name == m.Slug {
				return false
			}
		}
	}
	return true
}

// SetClientVersion accepts only numeric CLI versions, never arbitrary query parameters.
func (c *CodexCatalog) SetClientVersion(version string) {
	if len(version) > 32 || strings.Count(version, ".") != 2 {
		return
	}
	for _, part := range strings.Split(version, ".") {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return
		}
	}
	c.mu.Lock()
	c.version = version
	c.mu.Unlock()
}

func (c *CodexCatalog) invalidate(id string) {
	c.mu.Lock()
	if item, ok := c.entries[id]; ok {
		item.checked = time.Time{}
		c.entries[id] = item
	}
	c.mu.Unlock()
}

func (prev accountCatalog) refreshDue(a *Auth, now time.Time, interactive bool) bool {
	if prev.checked.IsZero() || now.Before(prev.checked) ||
		(!prev.fetched.IsZero() && now.Sub(prev.fetched) >= catalogGrace) {
		return true
	}
	if prev.state != "live" {
		return now.Sub(prev.checked) >= catalogRetry
	}
	q := prev.quota.withHeaders(a)
	// Codex asks for the model list even on ordinary turns. Those reads
	// must not replay a blocked account's usage query. Direct management
	// checks can still lift the block immediately via ObserveUsage.
	if !q.at.After(now) && q.until.After(prev.checked) {
		return !now.Before(q.until) || now.Sub(prev.checked) >= catalogExhaustedTTL
	}
	if interactive {
		return now.Sub(prev.checked) >= catalogRetry
	}
	return now.Sub(prev.checked) >= catalogTTL
}

func (c *CodexCatalog) Refresh(ctx context.Context, interactive bool) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return
	}
	_, _, _ = c.flight.Do("refresh", func() (any, error) {
		current := make(map[string]bool)
		c.mu.RLock()
		version := c.version
		c.mu.RUnlock()
		var wg sync.WaitGroup
		slots := make(chan struct{}, 4)
		for _, a := range c.manager.List() {
			if !eligibleCodex(a) {
				continue
			}
			current[a.ID] = true
			prev := c.entry(a)
			if !prev.refreshDue(a, c.now(), interactive) {
				continue
			}
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				next := c.load(ctx, a, prev, version)
				latest, ok := c.manager.GetByID(a.ID)
				if ctx.Err() != nil || !ok || !eligibleCodex(latest) || accountKey(latest) != next.identity {
					return
				}
				c.mu.Lock()
				// A dashboard poll may have completed while either catalog request was pending.
				if current := c.entries[a.ID]; current.identity == next.identity {
					next.probeAfter = current.probeAfter
					if current.quota.at.After(next.quota.at) {
						next.quota = current.quota
					}
				}
				c.entries[a.ID] = next
				c.mu.Unlock()
				if prev.state == "" || prev.state != next.state || prev.plan != next.plan || !slices.EqualFunc(prev.models, next.models, func(x, y accountModel) bool { return string(x.raw) == string(y.raw) }) {
					c.publish(context.WithoutCancel(ctx), latest)
				}
			})
		}
		wg.Wait()
		c.mu.Lock()
		for id := range c.entries {
			if !current[id] {
				delete(c.entries, id)
			}
		}
		c.mu.Unlock()
		return nil, nil
	})
}

func (c *CodexCatalog) Models(a *Auth, metadata []*registry.ModelInfo) []*registry.ModelInfo {
	item := c.entry(a)
	if item.fetched.IsZero() || c.now().Sub(item.fetched) >= catalogGrace {
		return nil
	}
	out := make([]*registry.ModelInfo, 0, len(item.models))
	for _, r := range item.models {
		info := registry.ModelInfo{ID: r.Slug, Type: "codex", Object: "model", OwnedBy: "openai", DisplayName: r.Slug}
		for _, base := range metadata {
			if base != nil && base.ID == r.Slug {
				info = *base
				break
			}
		}
		if r.Name != "" {
			info.DisplayName = r.Name
		}
		if r.Context > 0 {
			info.ContextLength = r.Context
		}
		if len(r.Levels) > 0 {
			thinking := registry.ThinkingSupport{}
			if info.Thinking != nil {
				thinking = *info.Thinking
			}
			thinking.Levels = nil
			for _, l := range r.Levels {
				if l.Effort != "" {
					thinking.Levels = append(thinking.Levels, l.Effort)
				}
			}
			if len(thinking.Levels) > 0 {
				info.Thinking = &thinking
			}
		}
		out = append(out, &info)
	}
	// Image tools have a separate transport and the account list never mentions
	// them. Accept requests that name one, but do not offer it.
	for _, image := range registry.WithCodexBuiltins(nil) {
		if slices.ContainsFunc(out, func(m *registry.ModelInfo) bool { return m.ID == image.ID }) {
			continue
		}
		image.Unlisted = true
		out = append(out, image)
	}
	return out
}

func (c *CodexCatalog) Status(id string) map[string]any {
	if c == nil {
		return nil
	}
	a, ok := c.manager.GetByID(id)
	if !ok || !eligibleCodex(a) {
		return nil
	}
	item := c.entry(a)
	slugs := make([]string, 0, len(item.models))
	for _, m := range item.models {
		slugs = append(slugs, m.Slug)
	}
	status := map[string]any{"source": "codex/models + wham/usage", "state": item.state, "plan": item.plan, "fetched_at": item.fetched.UTC(), "models": slugs}
	if !item.quota.at.IsZero() {
		status["usage_checked_at"] = item.quota.at.UTC()
	}
	if until := c.quotaUntil(a, "", c.now()); !until.IsZero() {
		status["quota_blocked_until"] = until.UTC()
	}
	return status
}

// Manifest combines only published OAuth routes, retaining server instructions,
// visibility, tool definitions and new fields not known by this build.
func (c *CodexCatalog) Manifest() ([]byte, string, bool) {
	accounts := c.manager.List()
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].ID < accounts[j].ID })
	rows := make([]json.RawMessage, 0)
	indices := make(map[string]int)
	for _, a := range accounts {
		if !eligibleCodex(a) {
			continue
		}
		item := c.entry(a)
		if item.fetched.IsZero() || c.now().Sub(item.fetched) >= catalogGrace {
			continue
		}
		for _, m := range item.models {
			if !registry.GetGlobalRegistry().ClientSupportsModel(a.ID, m.Slug) {
				continue
			}
			if i, ok := indices[m.Slug]; ok {
				if m.Visibility == "list" {
					rows[i] = m.raw
				}
				continue
			}
			indices[m.Slug] = len(rows)
			rows = append(rows, m.raw)
		}
	}
	doc := ojson.NewDocString("{}")
	_ = doc.Set("models", rows)
	body := doc.Bytes()
	return body, fmt.Sprintf("\"%x\"", sha256.Sum256(body)), len(rows) > 0
}
