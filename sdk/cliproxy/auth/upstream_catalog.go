package auth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
	baseauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
)

const (
	upstreamCatalogMaxPages = 20
	// Inference may still work while the list endpoint is down, so the last list
	// survives a short outage. Beyond this it no longer shows what is served.
	upstreamCatalogGrace = time.Hour
	// catalogNoList is the state of an upstream without a list endpoint.
	catalogNoList = "unlisted"

	anthropicOrigin  = "https://api.anthropic.com"
	geminiOrigin     = "https://generativelanguage.googleapis.com"
	xaiOrigin        = "https://api.x.ai/v1"
	xaiCLIOrigin     = "https://cli-chat-proxy.grok.com/v1"
	compatCatalogKey = "openai-compatibility"
)

// upstreamDialect describes how one kind of upstream publishes its model list.
type upstreamDialect struct {
	owner, kind string
	base, path  string              // base is used when the credential names no address
	next        string              // query parameter that continues a paged list
	model       func(string) string // native ID, or "" for a model this route cannot serve
}

// Codex OAuth, Antigravity and Copilot accounts have their own live catalogs.
// Vertex and Devin publish no usable per-credential list; see Builtin.
var upstreamDialects = map[string]upstreamDialect{
	"claude":              {"anthropic", "claude", anthropicOrigin, "/v1/models", "after_id", claudeModelID},
	"codex":               {"openai", "openai", "https://api.openai.com/v1", "/models", "after", openAIModelID},
	"gemini":              {"google", "gemini", geminiOrigin, "/v1beta/models", "pageToken", geminiModelID},
	"gemini-interactions": {"google", "gemini", geminiOrigin, "/v1beta/models", "pageToken", geminiModelID},
	"aistudio":            {"google", "gemini", geminiOrigin, "/v1beta/models", "pageToken", geminiModelID},
	"google-ultra":        {"google", "google-ultra", geminiOrigin, "/v1beta/models", "pageToken", geminiModelID},
	"kimi":                {"moonshot", "kimi", "https://api.kimi.com/coding", "/v1/models", "after", kimiModelID},
	"xai":                 {"xai", "xai", xaiOrigin, "/models", "after", prefixedModelID("grok-")},
	"meta":                {"meta", "meta", "https://api.meta.ai/v1", "/models", "after", prefixedModelID("muse-")},
	compatCatalogKey:      {"", compatCatalogKey, "", "/models", "after", plainModelID},
}

func plainModelID(id string) string {
	if strings.ContainsAny(id, " \n\t\r") {
		return ""
	}
	return id
}

func prefixedModelID(prefix string) func(string) string {
	return func(id string) string {
		if !strings.HasPrefix(id, prefix) || strings.Contains(id, "/") {
			return ""
		}
		return plainModelID(id)
	}
}

// claudeModelID drops a relay's vendor namespace. Other vendors' models are not
// served through the Claude executor's native route.
func claudeModelID(id string) string {
	for _, namespace := range []string{"claude/", "anthropic/"} {
		id = strings.TrimPrefix(id, namespace)
	}
	return prefixedModelID("claude-")(id)
}

var claudeSnapshotDate = regexp.MustCompile(`-20[0-9]{6}$`)

// openAIModelID keeps models the Responses transport can serve. The public list
// also carries embedding, speech, realtime and moderation models.
func openAIModelID(id string) string {
	id = strings.TrimPrefix(id, "openai/")
	reasoning := len(id) > 1 && id[0] == 'o' && id[1] >= '1' && id[1] <= '9'
	if !reasoning && !strings.HasPrefix(id, "gpt-") && !strings.HasPrefix(id, "codex-") && !strings.HasPrefix(id, "chatgpt-") || strings.Contains(id, "/") {
		return ""
	}
	for part := range strings.SplitSeq(id, "-") {
		switch part {
		case "realtime", "audio", "tts", "transcribe", "instruct", "live":
			return ""
		}
	}
	return plainModelID(id)
}

func geminiModelID(id string) string {
	return prefixedModelID("gemini-")(strings.TrimPrefix(id, "models/"))
}

// kimiModelID adds the prefix that this proxy's Kimi routes carry.
func kimiModelID(id string) string {
	if len(id) > 1 && id[0] == 'k' && id[1] >= '0' && id[1] <= '9' {
		id = "kimi-" + id
	}
	return prefixedModelID("kimi-")(id)
}

// catalogProvider maps a provider or channel name to its dialect key.
func catalogProvider(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "kimi-ai", "kimi.ai", "kimi.com":
		return "kimi"
	case "x-ai", "grok":
		return "xai"
	case "muse":
		return "meta"
	}
	return name
}

func authCatalogProvider(a *Auth) string {
	if strings.TrimSpace(a.Attributes["compat_name"]) != "" {
		return compatCatalogKey
	}
	return catalogProvider(a.Provider)
}

func catalogMetadata(a *Auth, key string) string {
	baseauth.MetadataMu.RLock()
	defer baseauth.MetadataMu.RUnlock()
	value, _ := a.Metadata[key].(string)
	return strings.TrimSpace(value)
}

// upstreamBase returns the address the credential's executor sends requests to.
func upstreamBase(a *Auth, provider string) string {
	base := strings.TrimSpace(a.Attributes["base_url"])
	switch provider {
	case "xai", "meta", "google-ultra":
		base = cmp.Or(base, catalogMetadata(a, "base_url"))
	case "kimi":
		domain := strings.ToLower(a.Provider + " " + a.Attributes["domain"] + " " + catalogMetadata(a, "domain"))
		if base == "" && (strings.Contains(domain, "kimi.ai") || strings.Contains(domain, "kimi-ai")) {
			base = "https://api.kimi.ai/coding"
		}
	}
	base = strings.TrimRight(cmp.Or(base, upstreamDialects[provider].base), "/")
	if provider == "xai" && base == xaiOrigin && a.AuthKind() == AuthKindOAuth &&
		!strings.EqualFold(cmp.Or(a.Attributes["using_api"], catalogMetadata(a, "using_api")), "true") {
		return xaiCLIOrigin
	}
	return base
}

func isAnthropicOrigin(base string) bool {
	u, err := url.Parse(base)
	return err == nil && strings.EqualFold(u.Hostname(), "api.anthropic.com")
}

type upstreamModel struct {
	ID, Name                string
	Created                 int64
	Context, Output         int
	InputLimit, OutputLimit int
	// Levels is nil when the upstream does not describe reasoning efforts.
	Levels []string
}

func parseUpstreamModel(row ojson.Result) upstreamModel {
	number := func(keys ...string) (largest int) {
		for _, key := range keys {
			largest = max(largest, int(row.Get(key).Int()))
		}
		return largest
	}
	m := upstreamModel{
		ID:          cmp.Or(row.Get("id").String(), row.Get("slug").String(), row.Get("name").String()),
		Name:        cmp.Or(row.Get("display_name").String(), row.Get("displayName").String()),
		Created:     row.Get("created").Int(),
		InputLimit:  number("inputTokenLimit"),
		OutputLimit: number("outputTokenLimit"),
	}
	m.Context = max(number("context_window", "max_input_tokens", "context_length"), m.InputLimit)
	m.Output = max(number("max_output_tokens", "max_tokens"), m.OutputLimit)
	for _, level := range row.Get("supported_reasoning_levels").Array() {
		if effort := level.Get("effort").String(); effort != "" {
			m.Levels = append(m.Levels, effort)
		}
	}
	if efforts := row.Get("capabilities.effort"); m.Levels == nil && efforts.IsObject() {
		m.Levels = []string{}
		for _, effort := range []string{"low", "medium", "high", "xhigh", "max"} {
			if efforts.Get(effort + ".supported").Bool() {
				m.Levels = append(m.Levels, effort)
			}
		}
	}
	return m
}

type upstreamCatalogEntry struct {
	identity         [32]byte
	checked, fetched time.Time
	state            string
	models           []upstreamModel
	// listed holds every ID the upstream returned, also those of models that
	// this route offers only when the configuration names them.
	listed []string
}

// UpstreamCatalog keeps the model list that each credential's upstream currently
// serves, for OAuth accounts and API keys alike. A models list in the
// configuration restricts that list; it cannot add to it.
type UpstreamCatalog struct {
	manager *Manager
	publish func(context.Context, *Auth)
	now     func() time.Time
	get     func(context.Context, *Auth, string) ([]byte, int)
	mu      sync.RWMutex
	entries map[string]upstreamCatalogEntry
	flight  singleflight.Group
	started sync.Once
}

func upstreamCatalogKey(a *Auth) [32]byte {
	// The ID alone is not enough: a replaced key, address or account must be
	// rechecked. Access tokens are left out, because an account keeps its models
	// when its token rotates.
	parts := []string{a.ID, a.Attributes["api_key"], a.Attributes["base_url"], a.ProxyURL}
	for _, key := range []string{"account_uuid", "organization_uuid", "account_id", "email", "base_url", "domain"} {
		parts = append(parts, catalogMetadata(a, key))
	}
	return sha256.Sum256([]byte(strings.Join(parts, "\x00")))
}

// watchedUpstreamCatalog reports a credential whose upstream list is kept.
func watchedUpstreamCatalog(a *Auth) bool {
	if a == nil || a.Disabled || a.Status == StatusDisabled || eligibleCodex(a) {
		return false
	}
	_, known := upstreamDialects[authCatalogProvider(a)]
	return known
}

func namesModels(a *Auth) bool { return a.Attributes["models_hash"] != "" }

// eligibleUpstreamCatalog reports a credential that offers its whole list.
func eligibleUpstreamCatalog(a *Auth) bool {
	return watchedUpstreamCatalog(a) && !namesModels(a)
}

// UpstreamCatalog returns nil when live model lists are switched off.
func (m *Manager) UpstreamCatalog() *UpstreamCatalog {
	if m == nil {
		return nil
	}
	return m.upstreamCatalog.Load()
}

// InstallUpstreamCatalog switches live lists on without loading them yet. From
// here on no compiled-in list is published for a governed credential.
func (m *Manager) InstallUpstreamCatalog(publish func(context.Context, *Auth)) *UpstreamCatalog {
	c := &UpstreamCatalog{manager: m, publish: publish, now: time.Now, entries: make(map[string]upstreamCatalogEntry)}
	c.get = c.request
	m.upstreamCatalog.CompareAndSwap(nil, c)
	return m.upstreamCatalog.Load()
}

// StartUpstreamCatalog loads every eligible list once, then keeps them current.
func (m *Manager) StartUpstreamCatalog(ctx context.Context, publish func(context.Context, *Auth)) {
	c := m.InstallUpstreamCatalog(publish)
	c.started.Do(func() {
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
	})
}

func (c *UpstreamCatalog) request(ctx context.Context, a *Auth, next string) ([]byte, int) {
	provider := authCatalogProvider(a)
	dialect := upstreamDialects[provider]
	base := upstreamBase(a, provider)
	if base == "" {
		return nil, 0
	}
	// Some relays reject any query on this endpoint, so add one only to page.
	query := url.Values{}
	official := provider == "claude" && isAnthropicOrigin(base)
	if official {
		query.Set("limit", "1000")
	}
	if next != "" {
		query.Set(dialect.next, next)
	}
	endpoint := base + dialect.path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if provider == "claude" {
		req.Header.Set("Anthropic-Version", "2023-06-01")
		if official && strings.TrimSpace(a.Attributes["api_key"]) == "" {
			req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
		}
	}
	resp, err := c.manager.HttpRequest(ctx, a, req)
	if err != nil {
		return nil, 0
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("close model list response: %v", errClose)
		}
	}()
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

func (c *UpstreamCatalog) fetch(ctx context.Context, a *Auth) ([]upstreamModel, []string, int) {
	dialect := upstreamDialects[authCatalogProvider(a)]
	models, listed := make([]upstreamModel, 0), make([]string, 0)
	seen := make(map[string]bool)
	next := ""
	for range upstreamCatalogMaxPages {
		body, status := c.get(ctx, a.Clone(), next)
		if status != http.StatusOK {
			return nil, nil, status
		}
		if !ojson.ValidBytes(body) {
			return nil, nil, 0
		}
		page := ojson.ParseBytes(body)
		rows := page.Get("data")
		if !rows.IsArray() {
			rows = page.Get("models")
		}
		if !rows.IsArray() {
			return nil, nil, 0
		}
		for _, raw := range rows.Array() {
			row := parseUpstreamModel(raw)
			listed = append(listed, strings.TrimPrefix(row.ID, "models/"))
			if methods := raw.Get("supportedGenerationMethods"); methods.IsArray() &&
				!slices.ContainsFunc(methods.Array(), func(m ojson.Result) bool { return m.String() == "generateContent" }) {
				continue
			}
			if row.ID = dialect.model(row.ID); row.ID == "" || seen[row.ID] {
				continue
			}
			seen[row.ID] = true
			models = append(models, row)
		}
		token := page.Get("nextPageToken").String()
		if token == "" && !page.Get("has_more").Bool() {
			slices.Sort(listed)
			return models, listed, http.StatusOK
		}
		token = cmp.Or(token, page.Get("last_id").String())
		if token == "" || token == next {
			break
		}
		next = token
	}
	// A partial list must not withdraw models that were not reached.
	return nil, nil, 0
}

func (c *UpstreamCatalog) load(ctx context.Context, a *Auth, previous upstreamCatalogEntry) upstreamCatalogEntry {
	ctx, cancel := registry.AccountCatalogContext(ctx)
	defer cancel()
	models, listed, status := c.fetch(ctx, a)
	was := previous.state
	next := upstreamCatalogEntry{identity: upstreamCatalogKey(a), checked: c.now(), state: "unavailable"}
	refused := status == http.StatusUnauthorized || status == http.StatusForbidden
	if expires, known := a.ExpirationTime(); refused && known && a.AuthKind() == AuthKindOAuth && !expires.After(next.checked) {
		// The token is about to be refreshed; this says nothing about the account.
		refused = false
	}
	switch {
	case status == http.StatusOK:
		next.fetched, next.models, next.listed, next.state = next.checked, models, listed, "live"
	case refused:
		next.state = "denied"
	case previous.identity == next.identity && !previous.fetched.IsZero() && next.checked.Sub(previous.fetched) < upstreamCatalogGrace:
		previous.checked, previous.state = next.checked, "stale"
		next = previous
	case status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented:
		next.state = catalogNoList
	}
	if next.state != was {
		log.Infof("%s model list %s: %s, %d models (HTTP %d)", a.Provider, a.ID, next.state, len(next.models), status)
		if next.state == catalogNoList {
			log.Warnf("%s upstream of %s publishes no model list; it offers only the models named in the configuration", a.Provider, a.ID)
		}
	}
	return next
}

func (c *UpstreamCatalog) entry(a *Auth) upstreamCatalogEntry {
	c.mu.RLock()
	item := c.entries[a.ID]
	c.mu.RUnlock()
	if item.identity != upstreamCatalogKey(a) {
		return upstreamCatalogEntry{}
	}
	return item
}

// Refresh reloads the lists that are due. An interactive refresh follows a
// request for an unknown model and may run after catalogRetry.
func (c *UpstreamCatalog) Refresh(ctx context.Context, interactive bool) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return
	}
	_, _, _ = c.flight.Do("refresh", func() (any, error) {
		current := make(map[string]bool)
		slots := make(chan struct{}, 4)
		var wg sync.WaitGroup
		for _, a := range c.manager.List() {
			if !watchedUpstreamCatalog(a) {
				continue
			}
			current[a.ID] = true
			prev := c.entry(a)
			wait := catalogTTL
			if interactive || prev.state != "live" {
				wait = catalogRetry
			}
			if prev.state == catalogNoList {
				wait = catalogTTL
			}
			if age := c.now().Sub(prev.checked); !prev.checked.IsZero() && age >= 0 && age < wait {
				continue
			}
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				next := c.load(ctx, a, prev)
				latest, ok := c.manager.GetByID(a.ID)
				if ctx.Err() != nil || !ok || !watchedUpstreamCatalog(latest) || upstreamCatalogKey(latest) != next.identity {
					return
				}
				c.mu.Lock()
				c.entries[a.ID] = next
				c.mu.Unlock()
				if prev.checked.IsZero() || !reflect.DeepEqual(prev.models, next.models) || !slices.Equal(prev.listed, next.listed) ||
					(prev.state == catalogNoList) != (next.state == catalogNoList) {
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

// Unavailable reports that an upstream which may serve this model has not yet
// returned a list, so the model cannot be declared unknown.
func (c *UpstreamCatalog) Unavailable(model string) bool {
	if c == nil {
		return false
	}
	name := model[strings.LastIndex(model, "/")+1:]
	for _, a := range c.manager.List() {
		// Configured aliases can have any name.
		if !watchedUpstreamCatalog(a) || !namesModels(a) && upstreamDialects[authCatalogProvider(a)].model(name) == "" {
			continue
		}
		if state := c.entry(a).state; state == "" || state == "unavailable" {
			return true
		}
	}
	return false
}

// Builtin passes a compiled-in list through only while live lists are off. It
// serves providers without a list endpoint: with live lists on, such a
// credential offers just the models its configuration names.
func (c *UpstreamCatalog) Builtin(models []*registry.ModelInfo) []*registry.ModelInfo {
	if c != nil {
		return nil
	}
	return models
}

// Models returns the upstream's list for a. The second result is false when the
// catalog does not govern this credential. Built-in metadata only fills fields
// the upstream omits; it never adds a model.
func (c *UpstreamCatalog) Models(a *Auth, metadata []*registry.ModelInfo) ([]*registry.ModelInfo, bool) {
	if c == nil || !eligibleUpstreamCatalog(a) {
		return nil, false
	}
	provider := authCatalogProvider(a)
	dialect := upstreamDialects[provider]
	relay := provider == "claude" && !isAnthropicOrigin(upstreamBase(a, provider))
	item := c.entry(a)
	out := make([]*registry.ModelInfo, 0, len(item.models))
	for _, row := range item.models {
		info := registry.ModelInfo{ID: row.ID, DisplayName: row.ID, Created: row.Created}
		known := false
		for _, base := range metadata {
			if base != nil && base.ID == row.ID {
				info, known = *base, true
				break
			}
		}
		if !known && (strings.HasPrefix(row.ID, "gpt-image-") || strings.HasPrefix(row.ID, "grok-imagine")) {
			// Media models use their own transports, which only metadata selects.
			continue
		}
		info.Object = "model"
		info.Type = cmp.Or(info.Type, dialect.kind)
		info.OwnedBy = cmp.Or(info.OwnedBy, dialect.owner, strings.TrimSpace(a.Attributes["compat_name"]))
		// Like configured models: pass the client's thinking settings through
		// when their exact rules for this upstream are not known here.
		info.UserDefined = relay || !known
		if row.Name != "" {
			info.DisplayName = row.Name
		}
		if row.Context > 0 {
			info.ContextLength = row.Context
		}
		if row.Output > 0 {
			info.MaxCompletionTokens = row.Output
		}
		if dialect.path == upstreamDialects["gemini"].path {
			info.Name = cmp.Or(info.Name, "models/"+row.ID)
			info.InputTokenLimit = cmp.Or(row.InputLimit, info.InputTokenLimit)
			info.OutputTokenLimit = cmp.Or(row.OutputLimit, info.OutputTokenLimit)
		}
		if len(row.Levels) > 0 || row.Levels != nil && info.Thinking != nil {
			support := registry.ThinkingSupport{}
			if info.Thinking != nil {
				support = *info.Thinking
			}
			support.Levels = slices.Clone(row.Levels)
			info.Thinking = &support
		}
		out = append(out, &info)
	}
	return out, true
}

// Configured keeps those of the models named in the configuration that the
// upstream lists now, judged by the name sent upstream. Only an upstream without
// a list endpoint leaves the configuration as the sole source.
func (c *UpstreamCatalog) Configured(a *Auth, models []*registry.ModelInfo) []*registry.ModelInfo {
	if c == nil || !watchedUpstreamCatalog(a) {
		return models
	}
	item := c.entry(a)
	if item.state == catalogNoList {
		return models
	}
	dialect := upstreamDialects[authCatalogProvider(a)]
	offered := make(map[string]bool, 2*len(item.listed))
	for _, id := range item.listed {
		offered[id] = true
		if native := dialect.model(id); native != "" {
			offered[native] = true
			if dialect.kind == "claude" {
				// Anthropic lists dated snapshots and also serves their undated names.
				offered[claudeSnapshotDate.ReplaceAllString(native, "")] = true
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(models), func(model *registry.ModelInfo) bool {
		if model == nil {
			return true
		}
		name := thinking.ParseSuffix(cmp.Or(model.MetadataModelID, model.ID)).ModelName
		name = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(name), "[1m]"), "models/")
		if dialect.kind == "claude" {
			name = strings.TrimSuffix(name, "-latest")
		}
		native := dialect.model(name)
		return !offered[name] && (native == "" || !offered[native])
	})
}

// Status describes one credential's list for the management API.
func (c *UpstreamCatalog) Status(id string) map[string]any {
	if c == nil {
		return nil
	}
	a, ok := c.manager.GetByID(id)
	if !ok || !watchedUpstreamCatalog(a) {
		return nil
	}
	item := c.entry(a)
	ids := make([]string, 0, len(item.models))
	for _, m := range item.models {
		ids = append(ids, m.ID)
	}
	return map[string]any{"source": "upstream model list", "state": cmp.Or(item.state, "unavailable"), "fetched_at": item.fetched.UTC(), "models": ids}
}

// LiveModelDefinitions merges what the credentials of one channel are offered
// right now, before exclusions, aliases and prefixes.
func (m *Manager) LiveModelDefinitions(channel string, metadata []*registry.ModelInfo) []*registry.ModelInfo {
	channel = catalogProvider(channel)
	merged := make(map[string]*registry.ModelInfo)
	for _, a := range m.List() {
		if authCatalogProvider(a) != channel {
			continue
		}
		models, governed := m.UpstreamCatalog().Models(a, metadata)
		if live := m.CodexCatalog(); !governed && live != nil && eligibleCodex(a) {
			models = live.Models(a, metadata)
		}
		for _, model := range models {
			if merged[model.ID] == nil {
				merged[model.ID] = model
			}
		}
	}
	out := make([]*registry.ModelInfo, 0, len(merged))
	for _, model := range merged {
		out = append(out, model)
	}
	slices.SortFunc(out, func(x, y *registry.ModelInfo) int { return strings.Compare(x.ID, y.ID) })
	return out
}
