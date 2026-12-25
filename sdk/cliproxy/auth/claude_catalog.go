package auth

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
)

const claudeCatalogMaxPages = 20

type claudeUpstreamModel struct {
	ID        string `json:"id"`
	Name      string `json:"display_name"`
	Context   int    `json:"context_window"`
	MaxInput  int    `json:"max_input_tokens"`
	MaxOutput int    `json:"max_output_tokens"`
	MaxTokens int    `json:"max_tokens"`
	Levels    []struct {
		Effort string `json:"effort"`
	} `json:"supported_reasoning_levels"`
}

type claudeCatalogEntry struct {
	identity         [32]byte
	checked, fetched time.Time
	state            string
	models           []claudeUpstreamModel
}

// ClaudeCatalog keeps the model list each configured Claude API-key upstream
// currently serves. It covers keys with a custom base URL and no explicit
// models list; an explicit list remains the user's own choice.
type ClaudeCatalog struct {
	manager *Manager
	publish func(context.Context, *Auth)
	now     func() time.Time
	get     func(context.Context, *Auth, string) ([]byte, int)
	mu      sync.RWMutex
	entries map[string]claudeCatalogEntry
	flight  singleflight.Group
}

func claudeCatalogKey(a *Auth) [32]byte {
	// The ID alone is not enough: a replaced key or address must be rechecked.
	// A plain config reload keeps the identity, so models do not flicker.
	return sha256.Sum256([]byte(strings.Join([]string{a.ID, a.Attributes["api_key"], a.Attributes["base_url"], a.ProxyURL}, "\x00")))
}

func eligibleClaudeCatalog(a *Auth) bool {
	if a == nil || a.Disabled || a.Status == StatusDisabled || !strings.EqualFold(strings.TrimSpace(a.Provider), "claude") || a.AuthKind() != AuthKindAPIKey {
		return false
	}
	if !strings.HasPrefix(a.Attributes["source"], "config:") || a.Attributes["models_hash"] != "" || strings.TrimSpace(a.Attributes["api_key"]) == "" {
		return false
	}
	base, err := url.Parse(strings.TrimSpace(a.Attributes["base_url"]))
	return err == nil && base.Host != "" && !strings.EqualFold(base.Hostname(), "api.anthropic.com")
}

func (m *Manager) ClaudeCatalog() *ClaudeCatalog {
	if m == nil {
		return nil
	}
	return m.claudeCatalog.Load()
}

// StartClaudeCatalog loads every eligible catalog once, then keeps them current.
func (m *Manager) StartClaudeCatalog(ctx context.Context, publish func(context.Context, *Auth)) {
	c := &ClaudeCatalog{manager: m, publish: publish, now: time.Now, entries: make(map[string]claudeCatalogEntry)}
	c.get = c.request
	if !m.claudeCatalog.CompareAndSwap(nil, c) {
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

func (c *ClaudeCatalog) request(ctx context.Context, a *Auth, after string) ([]byte, int) {
	endpoint := strings.TrimRight(strings.TrimSpace(a.Attributes["base_url"]), "/") + "/v1/models"
	// Some relays reject any query on this endpoint, so add one only to page.
	if after != "" {
		endpoint += "?after_id=" + url.QueryEscape(after)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	resp, err := c.manager.HttpRequest(ctx, a, req)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode
	}
	const limit = 8 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil, 0
	}
	return b, resp.StatusCode
}

// claudeCatalogModelID drops the relay's vendor namespace. Other vendors' models
// are not served through the Claude executor's native route.
func claudeCatalogModelID(id string) string {
	for _, namespace := range []string{"claude/", "anthropic/"} {
		id = strings.TrimPrefix(id, namespace)
	}
	if !strings.HasPrefix(id, "claude-") || strings.ContainsAny(id, " \n\t\r/") {
		return ""
	}
	return id
}

func (c *ClaudeCatalog) fetch(ctx context.Context, a *Auth) ([]claudeUpstreamModel, int) {
	models := make([]claudeUpstreamModel, 0)
	seen := make(map[string]bool)
	after := ""
	for range claudeCatalogMaxPages {
		body, status := c.get(ctx, a.Clone(), after)
		if status != http.StatusOK {
			return nil, status
		}
		var page struct {
			Data    []claudeUpstreamModel `json:"data"`
			HasMore bool                  `json:"has_more"`
			LastID  string                `json:"last_id"`
		}
		if json.Unmarshal(body, &page) != nil || page.Data == nil {
			return nil, 0
		}
		for _, row := range page.Data {
			if row.ID = claudeCatalogModelID(row.ID); row.ID == "" || seen[row.ID] {
				continue
			}
			seen[row.ID] = true
			models = append(models, row)
		}
		if !page.HasMore {
			return models, http.StatusOK
		}
		if page.LastID == "" || page.LastID == after {
			break
		}
		after = page.LastID
	}
	// A partial list must not withdraw models that were not reached.
	return nil, 0
}

func (c *ClaudeCatalog) load(ctx context.Context, a *Auth, previous claudeCatalogEntry) claudeCatalogEntry {
	ctx, cancel := registry.AccountCatalogContext(ctx)
	defer cancel()
	models, status := c.fetch(ctx, a)
	was := previous.state
	next := claudeCatalogEntry{identity: claudeCatalogKey(a), checked: c.now(), state: "unavailable"}
	switch {
	case status == http.StatusOK:
		next.fetched, next.models, next.state = next.checked, models, "live"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		next.state = "denied"
	case previous.identity == next.identity && !previous.fetched.IsZero():
		// Inference may still work while the list endpoint is down. Keep the
		// last list this same key received and retry it shortly.
		previous.checked, previous.state = next.checked, "stale"
		next = previous
	}
	if next.state != was {
		log.Infof("claude model catalog %s: %s, %d models (HTTP %d)", a.ID, next.state, len(next.models), status)
	}
	return next
}

func (c *ClaudeCatalog) entry(a *Auth) claudeCatalogEntry {
	c.mu.RLock()
	item := c.entries[a.ID]
	c.mu.RUnlock()
	if item.identity != claudeCatalogKey(a) {
		return claudeCatalogEntry{}
	}
	return item
}

// Refresh reloads the lists that are due. An interactive refresh follows a
// request for an unknown model and may run after catalogRetry.
func (c *ClaudeCatalog) Refresh(ctx context.Context, interactive bool) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return
	}
	_, _, _ = c.flight.Do("refresh", func() (any, error) {
		current := make(map[string]bool)
		slots := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, a := range c.manager.List() {
			if !eligibleClaudeCatalog(a) {
				continue
			}
			current[a.ID] = true
			prev := c.entry(a)
			wait := catalogTTL
			if interactive || prev.state != "live" {
				wait = catalogRetry
			}
			if age := c.now().Sub(prev.checked); !prev.checked.IsZero() && age >= 0 && age < wait {
				continue
			}
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				next := c.load(ctx, a, prev)
				latest, ok := c.manager.GetByID(a.ID)
				if ctx.Err() != nil || !ok || !eligibleClaudeCatalog(latest) || claudeCatalogKey(latest) != next.identity {
					return
				}
				c.mu.Lock()
				c.entries[a.ID] = next
				c.mu.Unlock()
				if prev.checked.IsZero() || !reflect.DeepEqual(prev.models, next.models) {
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

// Unavailable reports that an upstream which may serve this Claude model has not
// yet returned a list, so the model cannot be declared unknown.
func (c *ClaudeCatalog) Unavailable(model string) bool {
	if c == nil || !strings.HasPrefix(model[strings.LastIndex(model, "/")+1:], "claude-") {
		return false
	}
	for _, a := range c.manager.List() {
		if !eligibleClaudeCatalog(a) {
			continue
		}
		if state := c.entry(a).state; state == "" || state == "unavailable" {
			return true
		}
	}
	return false
}

// Models returns the upstream's list for a. The second result is false when the
// catalog does not govern this credential. Built-in metadata only fills fields
// the upstream omits; it never adds a model.
func (c *ClaudeCatalog) Models(a *Auth, metadata []*registry.ModelInfo) ([]*registry.ModelInfo, bool) {
	if c == nil || !eligibleClaudeCatalog(a) {
		return nil, false
	}
	item := c.entry(a)
	out := make([]*registry.ModelInfo, 0, len(item.models))
	for _, row := range item.models {
		info := registry.ModelInfo{ID: row.ID, DisplayName: row.ID}
		for _, base := range metadata {
			if base != nil && base.ID == row.ID {
				info = *base
				break
			}
		}
		info.Object, info.Type, info.OwnedBy = "model", "claude", "anthropic"
		// Like configured models: pass the client's thinking settings through.
		info.UserDefined = true
		if row.Name != "" {
			info.DisplayName = row.Name
		}
		if size := max(row.Context, row.MaxInput); size > 0 {
			info.ContextLength = size
		}
		if size := max(row.MaxOutput, row.MaxTokens); size > 0 {
			info.MaxCompletionTokens = size
		}
		levels := make([]string, 0, len(row.Levels))
		for _, level := range row.Levels {
			if level.Effort != "" {
				levels = append(levels, level.Effort)
			}
		}
		if len(levels) > 0 {
			thinking := registry.ThinkingSupport{}
			if info.Thinking != nil {
				thinking = *info.Thinking
			}
			thinking.Levels = levels
			info.Thinking = &thinking
		}
		out = append(out, &info)
	}
	return out, true
}
