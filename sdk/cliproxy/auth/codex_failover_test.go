package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type quotaTestExecutor struct {
	catalogOnlyExecutor
	attempts []string
	firstErr error
	partial  bool
	headers  http.Header
}

func (e *quotaTestExecutor) Execute(ctx context.Context, a *Auth, req exec.Request, _ exec.Options) (exec.Response, error) {
	e.attempts = append(e.attempts, a.ID+"/"+req.Model)
	if len(e.attempts) == 1 && e.firstErr != nil {
		return exec.Response{}, e.firstErr
	}
	// Native executors publish quota headers on the isolated attempt context.
	logging.SetResponseHeaders(ctx, e.headers)
	return exec.Response{Payload: []byte(a.ID), Headers: e.headers}, nil
}

func (e *quotaTestExecutor) ExecuteStream(ctx context.Context, a *Auth, req exec.Request, opts exec.Options) (*exec.StreamResult, error) {
	resp, err := e.Execute(ctx, a, req, opts)
	ch := make(chan exec.StreamChunk, 2)
	if err == nil || e.partial {
		ch <- exec.StreamChunk{Payload: []byte("data: output\n\n")}
	}
	if err != nil {
		ch <- exec.StreamChunk{Err: err}
	}
	close(ch)
	return &exec.StreamResult{Chunks: ch, Headers: resp.Headers}, nil
}

func quotaTestPool(t *testing.T, sticky bool) (*Manager, *quotaTestExecutor, *CodexCatalog, map[string]string) {
	t.Helper()
	var sel Selector = &FillFirstSelector{}
	if sticky {
		s := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: sel, RebindOn: "quota"})
		t.Cleanup(s.Stop)
		sel = s
	}
	m := NewManager(nil, sel, nil)
	m.SetRetryConfig(0, 0, 0)
	executor := &quotaTestExecutor{}
	m.RegisterExecutor(executor)
	limits := map[string]string{"quota-a": `{"allowed":true}`, "quota-b": `{"allowed":true}`}
	c := &CodexCatalog{manager: m, entries: map[string]accountCatalog{}, now: time.Now}
	c.get = func(_ context.Context, a *Auth, path, version string) ([]byte, int) {
		if path == "wham/usage" {
			return []byte(fmt.Sprintf(`{"plan_type":"prolite","rate_limit":%s}`, limits[a.ID])), 200
		}
		return []byte(testCatalogData), 200
	}
	reg := registry.GetGlobalRegistry()
	c.publish = func(_ context.Context, a *Auth) {
		reg.RegisterClient(a.ID, a.Provider, c.Models(a, nil))
		m.RefreshSchedulerEntry(a.ID)
	}
	m.codexCatalog.Store(c)
	for _, id := range []string{"quota-a", "quota-b"} {
		a := &Auth{ID: id, Provider: "codex", Status: StatusActive, Metadata: map[string]any{"account_id": id, "access_token": "fixture"}}
		if _, err := m.Register(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reg.UnregisterClient(id) })
	}
	c.Refresh(t.Context(), false)
	return m, executor, c, limits
}

func TestCodexLiveQuotaSelection(t *testing.T) {
	for _, sticky := range []bool{false, true} {
		t.Run(fmt.Sprintf("sticky=%t", sticky), func(t *testing.T) {
			m, e, c, limits := quotaTestPool(t, sticky)
			call := func(pin string) (string, error) {
				o := exec.Options{Headers: http.Header{"X-Session-Id": {"one-session"}}}
				if pin != "" {
					o.Metadata = map[string]any{exec.PinnedAuthMetadataKey: pin}
				}
				resp, err := m.Execute(t.Context(), []string{"codex"}, exec.Request{Model: "common"}, o)
				return string(resp.Payload), err
			}
			if got, err := call(""); err != nil || got != "quota-a" {
				t.Fatalf("initial %s %v", got, err)
			}
			set := func(id, limit string) {
				limits[id] = limit
				c.invalidate(id)
				c.Refresh(t.Context(), false)
			}
			set("quota-a", `{"primary_window":{"used_percent":3},"secondary_window":{"used_percent":100,"reset_after_seconds":120}}`)
			if got, err := call(""); err != nil || got != "quota-b" {
				t.Fatalf("bound to exhausted account: %s %v", got, err)
			}
			if got, err := call("quota-a"); err == nil {
				t.Fatalf("pin bypassed: %s", got)
			}
			set("quota-b", `{"allowed":false,"limit_reached":true}`)
			if _, err := call(""); statusCodeFromError(err) != 429 {
				t.Fatalf("all on cooldown: %v", err)
			}
			if !slices.Equal(e.attempts, []string{"quota-a/common", "quota-b/common"}) {
				t.Fatalf("attempted unavailable account: %v", e.attempts)
			}
			set("quota-a", `{"allowed":true,"limit_reached":false}`)
			if got, err := call(""); err != nil || got != "quota-a" {
				t.Fatalf("did not recover %s %v", got, err)
			}
		})
	}
}

func TestCodexQuotaResponseWatermark(t *testing.T) {
	m, e, _, _ := quotaTestPool(t, true)
	e.headers = http.Header{"X-Codex-Primary-Used-Percent": {"100"}, "X-Codex-Primary-Reset-After-Seconds": {"120"}}
	for i, want := range []string{"quota-a", "quota-b"} {
		r, err := m.Execute(t.Context(), []string{"codex"}, exec.Request{Model: "common"}, exec.Options{Headers: http.Header{"X-Session-Id": {"bound"}}})
		if err != nil || string(r.Payload) != want {
			t.Fatalf("request %d: %s %v", i, r.Payload, err)
		}
		e.headers = nil
	}
}

func TestCodexQuotaWindowRecovery(t *testing.T) {
	m, _, c, _ := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	at := time.Now()
	a.Quota.ObserveResponseHeadersForProvider("codex", http.Header{"X-Codex-Secondary-Used-Percent": {"100"}, "X-Codex-Secondary-Reset-After-Seconds": {"30"}}, at)
	if got := c.quotaUntil(a, "common", at.Add(time.Second)); !got.Equal(at.Add(30 * time.Second)) {
		t.Fatal(got)
	}
	if got := c.quotaUntil(a, "common", at.Add(30*time.Second)); !got.IsZero() {
		t.Fatal("moving reset", got)
	}
	if got := c.quotaUntil(a, "gpt-image-2", at); !got.IsZero() {
		t.Fatal("blocked image tool", got)
	}
}

func TestCodexQuotaWindowEvidence(t *testing.T) {
	m, _, c, limits := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	refresh := func(limit string) time.Time {
		limits[a.ID] = limit
		c.invalidate(a.ID)
		c.Refresh(t.Context(), false)
		return c.quotaUntil(a, "common", time.Now())
	}
	until := refresh(`{"primary_window":{"used_percent":100,"reset_after_seconds":20},"secondary_window":{"used_percent":100,"reset_after_seconds":300}}`)
	if remaining := time.Until(until); remaining < 4*time.Minute || remaining > 5*time.Minute {
		t.Fatal("expected the later reset", remaining)
	}
	for _, data := range []string{`null`, `{"primary_window":{"used_percent":2}}`, `{"secondary_window":{"used_percent":-3}}`, `invalid`} {
		if got := refresh(data); !got.Equal(until) {
			t.Fatalf("lost quota deadline for %s: %v", data, got)
		}
	}
	if got := refresh(`{"primary_window":{"used_percent":2},"secondary_window":{"used_percent":4}}`); !got.IsZero() {
		t.Fatal("ignored fresh available windows", got)
	}
	if got := refresh(`{"allowed":true,"primary_window":{"used_percent":100}}`); !got.IsZero() {
		t.Fatal("ignored explicit permission", got)
	}
}

func TestCodexQuotaPanelObservation(t *testing.T) {
	m, _, c, _ := quotaTestPool(t, true)
	a, _ := m.GetByID("quota-a")
	req, err := http.NewRequest(http.MethodGet, catalogOrigin+"wham/usage", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer fixture")
	req.Header.Set("ChatGPT-Account-Id", a.ID)
	resp := &http.Response{Request: req, StatusCode: 200}
	empty := []byte(`{"rate_limit":{"allowed":false}}`)
	available := []byte(`{"rate_limit":{"allowed":true}}`)
	initial := c.entry(a).quota.at
	for _, invalid := range []func(*http.Response){
		func(r *http.Response) { r.StatusCode = 503 },
		func(r *http.Response) { r.Request.Method = http.MethodPost },
		func(r *http.Response) { r.Request.Host = "elsewhere.invalid" },
		func(r *http.Response) { r.Request.URL.Path += "/unrelated" },
		func(r *http.Response) { r.Request.Response = &http.Response{} },
		func(r *http.Response) { r.Request.Header.Set("Authorization", "Bearer wrong") },
		func(r *http.Response) { r.Request.Header.Set("ChatGPT-Account-Id", "quota-b") },
	} {
		bad := *resp
		bad.Request = req.Clone(t.Context())
		invalid(&bad)
		c.ObserveUsage(a, &bad, empty, time.Now())
		if c.entry(a).quota.at != initial {
			t.Fatal("accepted unrelated management response")
		}
	}
	// A slower catalog lookup and a slower panel request both report the
	// previous healthy state after a newer request has observed exhaustion.
	oldGet := c.get
	c.get = func(ctx context.Context, auth *Auth, path, version string) ([]byte, int) {
		if path == "wham/usage" && auth.ID == a.ID {
			c.ObserveUsage(a, resp, empty, time.Now())
		}
		return oldGet(ctx, auth, path, version)
	}
	c.invalidate(a.ID)
	c.Refresh(t.Context(), false)
	c.ObserveUsage(a, resp, available, initial)
	call := func(want string) {
		t.Helper()
		out, err := m.Execute(t.Context(), []string{"codex"}, exec.Request{Model: "common"}, exec.Options{})
		if err != nil || string(out.Payload) != want {
			t.Fatalf("got %s, %v, want %s", out.Payload, err, want)
		}
	}
	call("quota-b")
	c.ObserveUsage(a, resp, available, time.Now())
	call("quota-a")
}

func TestCodexCatalogExhaustionPolling(t *testing.T) {
	m, _, c, limits := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	b, _ := m.GetByID("quota-b")
	start := c.entry(a).checked.Add(time.Minute)
	now := start
	c.now = func() time.Time { return now }
	limits[a.ID] = `{"allowed":false,"primary_window":{"used_percent":100,"reset_after_seconds":7200}}`
	c.invalidate(a.ID)
	c.invalidate(b.ID)
	c.Refresh(t.Context(), false)
	limits[a.ID] = `{"allowed":true}`
	now = start.Add(catalogTTL)
	c.Refresh(t.Context(), false)
	if !c.entry(a).checked.Equal(start) || !c.entry(b).checked.Equal(now) {
		t.Fatal("only the exhausted account should wait longer")
	}
	if c.quotaUntil(a, "common", now).IsZero() || len(c.Models(a, nil)) == 0 {
		t.Fatal("exhaustion must block text without expiring the model catalog")
	}
	now = now.Add(catalogRetry)
	c.Refresh(t.Context(), true)
	if !c.entry(a).checked.Equal(start) || !c.entry(b).checked.Equal(now) {
		t.Fatal("client model listing must only accelerate live accounts with quota")
	}
	now = start.Add(catalogExhaustedTTL)
	c.Refresh(t.Context(), false)
	if !c.quotaUntil(a, "common", now).IsZero() || !c.entry(a).checked.Equal(now) {
		t.Fatal("missed early recovery")
	}
	now = now.Add(catalogTTL)
	c.Refresh(t.Context(), false)
	if !c.entry(a).checked.Equal(now) {
		t.Fatal("did not resume the ordinary catalog cadence")
	}
}

func TestCodexCatalogPollDeadlines(t *testing.T) {
	start := time.Unix(1234567, 0)
	a := &Auth{Provider: "codex"}
	prev := accountCatalog{state: "live", checked: start, fetched: start,
		quota: codexQuotaObservation{at: start, until: start.Add(2 * time.Hour)}}
	early := start.Add(catalogRetry)
	if prev.refreshDue(a, early, false) || prev.refreshDue(a, early, true) {
		t.Fatal("model listing must observe the same exhaustion deadline as the background poll")
	}
	recovered := prev
	recovered.quota = codexQuotaObservation{at: early}
	if !recovered.refreshDue(a, early, true) || recovered.refreshDue(a, early, false) {
		t.Fatal("a fresh usage observation should immediately restore interactive model reads")
	}
	a.Quota.ObserveResponseHeadersForProvider("codex", http.Header{
		"X-Codex-Primary-Used-Percent": {"100"}, "X-Codex-Primary-Reset-After-Seconds": {"20"},
	}, start.Add(time.Second))
	reset := start.Add(21 * time.Second)
	if prev.refreshDue(a, reset.Add(-1), false) || !prev.refreshDue(a, reset, false) {
		t.Fatal("newer headers must bring the next poll forward to reset")
	}
	prev.quota = codexQuotaObservation{at: start.Add(2 * time.Second), until: start.Add(30 * time.Second)}
	if prev.refreshDue(a, reset, false) || !prev.refreshDue(a, prev.quota.until, false) {
		t.Fatal("a newer dashboard observation supersedes older headers")
	}
	prev.state = "stale"
	if !prev.refreshDue(a, early, false) || !prev.refreshDue(a, start.Add(-1), false) {
		t.Fatal("transient errors and clock rollback must not wait for a quota reset")
	}
}

func TestCodexFallbackBeforeOutput(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		err                      error
		stream, partial, reroute bool
	}{
		{"quota", &Error{HTTPStatus: 429, Message: "usage_limit_reached"}, false, false, true},
		{"unauthorized", &Error{HTTPStatus: 401, Message: "expired credential"}, false, false, true},
		{"denied", &Error{HTTPStatus: 403, Message: "access denied"}, false, false, true},
		{"capacity", &Error{HTTPStatus: 503, Message: "overloaded"}, true, false, true},
		{"connection", errors.New("dial tcp: connection refused"), false, false, true},
		{"server", &Error{HTTPStatus: 502, Message: "bad gateway"}, false, false, true},
		{"model", &Error{HTTPStatus: 400, Message: `{"error":{"code":"model_not_found","message":"The model does not exist"}}`}, false, false, true},
		{"input", &Error{HTTPStatus: 400, Message: `{"error":{"type":"invalid_request_error","message":"invalid input"}}`}, false, false, false},
		{"already sent", &Error{HTTPStatus: 503, Message: "overloaded"}, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, e, _, _ := quotaTestPool(t, true)
			e.firstErr, e.partial = tc.err, tc.partial
			req := exec.Request{Model: "common"}
			opts := exec.Options{Headers: http.Header{"X-Session-Id": {"fallback"}}}
			var err error
			if tc.stream {
				var result *exec.StreamResult
				result, err = m.ExecuteStream(t.Context(), []string{"codex"}, req, opts)
				if result != nil {
					for chunk := range result.Chunks {
						if chunk.Err != nil {
							err = chunk.Err
						}
					}
				}
			} else {
				_, err = m.Execute(t.Context(), []string{"codex"}, req, opts)
			}
			want := []string{"quota-a/common"}
			if tc.reroute {
				want = append(want, "quota-b/common")
			}
			if (err == nil) != tc.reroute || !slices.Equal(e.attempts, want) {
				t.Fatalf("attempts %v error %v, want %v", e.attempts, err, want)
			}
		})
	}
}
