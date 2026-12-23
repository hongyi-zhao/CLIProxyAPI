package auth

import (
	"context"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func markExhausted(c *CodexCatalog, id string, age time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	item := c.entries[id]
	item.quota = codexQuotaObservation{at: c.now().Add(-age), until: c.now().Add(time.Hour)}
	c.entries[id] = item
}

func TestCodexRecoverySameRequest(t *testing.T) {
	for _, stream := range []bool{false, true} {
		m, e, c, _ := quotaTestPool(t, true)
		markExhausted(c, "quota-a", 0)
		var calls atomic.Int32
		c.get = func(_ context.Context, a *Auth, path, _ string) ([]byte, int) {
			if a.ID != "quota-a" || path != "wham/usage" {
				t.Errorf("not a usage-only read of the pinned account: %s %s", a.ID, path)
			}
			calls.Add(1)
			return []byte(`{"rate_limit":{"allowed":true}}`), 200
		}
		o := exec.Options{Metadata: map[string]any{exec.PinnedAuthMetadataKey: "quota-a"}}
		req := exec.Request{Model: "common"}
		if stream {
			result, err := m.ExecuteStream(t.Context(), []string{"codex"}, req, o)
			if err != nil {
				t.Fatal(err)
			}
			for chunk := range result.Chunks {
				if chunk.Err != nil {
					t.Fatal(chunk.Err)
				}
			}
		} else if _, err := m.Execute(t.Context(), []string{"codex"}, req, o); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 1 || !slices.Equal(e.attempts, []string{"quota-a/common"}) {
			t.Fatalf("stream %v, reads %d, attempts %v", stream, calls.Load(), e.attempts)
		}
	}
}

func TestCodexRecoveryNoHeadOfLineBlocking(t *testing.T) {
	m, e, c, _ := quotaTestPool(t, false)
	markExhausted(c, "quota-a", time.Minute)
	markExhausted(c, "quota-b", time.Minute)
	release := make(chan struct{})
	started := make(chan struct{})
	c.get = func(ctx context.Context, a *Auth, path, _ string) ([]byte, int) {
		if path != "wham/usage" {
			t.Errorf("unexpected %s", path)
		}
		if a.ID == "quota-a" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, 0
			}
			return []byte(`{"rate_limit":{"allowed":false}}`), 200
		}
		select {
		case <-started:
		case <-ctx.Done():
			return nil, 0
		}
		return []byte(`{"rate_limit":{"allowed":true}}`), 200
	}
	resp, err := m.Execute(t.Context(), []string{"codex"}, exec.Request{Model: "common"}, exec.Options{})
	a, _ := m.GetByID("quota-a")
	c.mu.RLock()
	pending := c.probes[accountKey(a)]
	c.mu.RUnlock()
	close(release)
	if pending == nil {
		t.Fatal("waited for the slow account despite a recovered peer")
	}
	<-pending.done
	if err != nil || string(resp.Payload) != "quota-b" || len(e.attempts) != 1 {
		t.Fatalf("response %s %v attempts %v", resp.Payload, err, e.attempts)
	}
}

func TestCodexRecoveryWithHealthyPeer(t *testing.T) {
	m, e, c, _ := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	var calls atomic.Int32
	release := make(chan struct{})
	c.get = func(ctx context.Context, _ *Auth, path, _ string) ([]byte, int) {
		calls.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, 0
		}
		return []byte(`{"rate_limit":{"allowed":true}}`), 200
	}
	markExhausted(c, a.ID, time.Second)
	call := func() string {
		resp, err := m.Execute(t.Context(), []string{"codex"}, exec.Request{Model: "common"}, exec.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return string(resp.Payload)
	}
	if call() != "quota-b" || calls.Load() != 0 {
		t.Fatal("unexpected probe on a recent observation")
	}
	markExhausted(c, a.ID, codexActiveProbe)
	if call() != "quota-b" {
		t.Fatal("held up the available account")
	}
	c.mu.RLock()
	p := c.probes[accountKey(a)]
	c.mu.RUnlock()
	if p == nil {
		t.Fatal("no background probe")
	}
	for range 12 {
		if c.startRecovery(a, 0) != p {
			t.Fatal("concurrent requests did not share the probe")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if waitForCodexRecovery(ctx, []*codexRecovery{p}) != context.Canceled {
		t.Fatal("did not respect waiter cancellation")
	}
	close(release)
	<-p.done
	if !p.recovered || call() != "quota-a" || calls.Load() != 1 {
		t.Fatalf("recovery lost, attempts %v", e.attempts)
	}
}

func TestCodexRecoveryProbeFailuresAndDeadline(t *testing.T) {
	m, e, c, _ := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	now := time.Now()
	c.now = func() time.Time { return now }
	markExhausted(c, a.ID, time.Minute)
	until := c.entry(a).quota.until
	reads := 0
	c.get = func(_ context.Context, _ *Auth, _, _ string) ([]byte, int) {
		reads++
		return []byte(`{"rate_limit":{}}`), 200
	}
	for range 2 {
		_, err := m.Execute(t.Context(), []string{"codex"}, exec.Request{Model: "common"}, exec.Options{Metadata: map[string]any{exec.PinnedAuthMetadataKey: a.ID}})
		if err == nil {
			t.Fatal("partial read unlocked route")
		}
	}
	if reads != 1 || len(e.attempts) != 0 || !c.quotaUntil(a, "common", now).Equal(until) {
		t.Fatal("retried or changed the block")
	}
	c.deferProbe(a, 429, http.Header{"Retry-After": {"600"}})
	now = now.Add(4 * time.Minute)
	if c.startRecovery(a, 0) != nil {
		t.Fatal("ignored Retry-After")
	}
	if !c.quotaUntil(a, "common", until).IsZero() {
		t.Fatal("waited for a timer after the scheduled reset")
	}
}

func TestCodexRecoveryDashboardSignal(t *testing.T) {
	m, _, c, _ := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	markExhausted(c, a.ID, time.Second)
	reads := 0
	c.get = func(_ context.Context, _ *Auth, _, _ string) ([]byte, int) {
		reads++
		return []byte(`{"rate_limit":{"allowed":false,"primary_window":{"used_percent":100,"reset_after_seconds":3600}},"rate_limit_reset_credits":{"available_count":1}}`), 200
	}
	if c.CodexRecovery(t.Context(), a) || reads != 0 {
		t.Fatal("dashboard repeated a recent read")
	}
	markExhausted(c, a.ID, codexPanelProbe)
	if !c.CodexRecovery(t.Context(), a) || reads != 1 || c.quotaUntil(a, "common", time.Now()).IsZero() {
		t.Fatal("a grant must update details without granting permission")
	}
}

func TestCodexRecoveryTimestampTracksOnlyConfirmedUsage(t *testing.T) {
	m, _, c, _ := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	now := time.Now()
	c.now = func() time.Time { return now }
	markExhausted(c, a.ID, 0)
	last := now
	reads := 0
	c.get = func(_ context.Context, _ *Auth, _, _ string) ([]byte, int) {
		reads++
		switch reads {
		case 1:
			return nil, http.StatusServiceUnavailable
		case 2:
			return []byte(`{"rate_limit":{"allowed":false}}`), 200
		default:
			return []byte(`{"rate_limit":{"allowed":true}}`), 200
		}
	}
	check := func(wantReads int, refresh bool) {
		t.Helper()
		s := c.RecoveryStatus(t.Context(), a)
		if reads != wantReads || s.Refresh != refresh || s.UsageCheckedAt == nil ||
			!s.UsageCheckedAt.Equal(last) || s.UsageCheckedAt.Location() != time.UTC {
			t.Fatalf("reads=%d status=%+v want time=%v", reads, s, last)
		}
	}
	now = now.Add(5 * time.Second)
	check(0, false)
	now = last.Add(codexPanelProbe)
	check(1, false)
	now = now.Add(time.Second)
	check(1, false)
	now = now.Add(catalogRetry)
	last = now
	check(2, false)
	now = now.Add(5 * time.Second)
	check(2, false)
	now = last.Add(codexPanelProbe)
	last = now
	check(3, true)
}

func TestCodexRecoveryPreservesNewerDenial(t *testing.T) {
	m, _, c, _ := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	now := time.Now()
	c.now = func() time.Time { return now }
	markExhausted(c, a.ID, time.Minute)
	until := now.Add(2 * time.Hour)
	c.get = func(_ context.Context, _ *Auth, _, _ string) ([]byte, int) {
		now = now.Add(time.Millisecond)
		c.storeUsage(a, codexQuotaObservation{at: now, until: until})
		return []byte(`{"rate_limit":{"allowed":true}}`), 200
	}
	p := c.startRecovery(a, 0)
	<-p.done
	if p.recovered || !c.entry(a).quota.until.Equal(until) {
		t.Fatal("older response replaced a newer denial")
	}
}

func TestCodexRecoveryRespectsIndependentCooldown(t *testing.T) {
	m, _, c, _ := quotaTestPool(t, false)
	a, _ := m.GetByID("quota-a")
	markExhausted(c, a.ID, time.Minute)
	a.Quota.Exceeded = true
	a.Quota.Reason = "credential_quota"
	a.Quota.NextRecoverAt = time.Now().Add(time.Hour)
	if len(m.codexRecoveryForCandidates(t.Context(), []*Auth{a}, "common", time.Now(), nil, true)) != 0 {
		t.Fatal("ignored independent cooldown")
	}
	a.Quota = QuotaState{}
	if len(m.codexRecoveryForCandidates(t.Context(), []*Auth{a}, "gpt-image-2", time.Now(), nil, true)) != 0 {
		t.Fatal("text probe for separately metered images")
	}
}
