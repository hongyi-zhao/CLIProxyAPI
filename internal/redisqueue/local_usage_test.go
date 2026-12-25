package redisqueue

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalUsageModelNames(t *testing.T) {
	for name, want := range map[string]string{
		"claude-opus-5-6":           "claude-opus-5-6",
		"relay/claude-haiku-5-5":    "claude-haiku-5-5",
		"claude-opus-5-6[1m]":       "claude-opus-5-6",
		"claude-haiku-4-5-20251001": "claude-haiku-4-5-20251001",
		"gpt-6.3-astra(high)":       "gpt-6.3-astra",
		"o3":                        "other",
		"o3-mini":                   "o3-mini",
		"private-deployment":        "other",
		"claude-private name":       "other",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CPA_LOCAL_USAGE_DIR", dir)
			d := requestDetail{Timestamp: time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)}
			writeLocalUsage(d, "", "", "apikey", "claude", name, nil)
			data, err := os.ReadFile(filepath.Join(dir, "2026-12.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			var row struct{ Model string }
			if err = json.Unmarshal(data, &row); err != nil {
				t.Fatal(err)
			}
			if row.Model != want {
				t.Fatalf("model = %q, want %q", row.Model, want)
			}
		})
	}
}

func TestLocalUsageQuota(t *testing.T) {
	h := http.Header{}
	h.Set("anthropic-ratelimit-unified-5h-utilization", "0")
	h.Set("anthropic-ratelimit-unified-5h-reset", "1798227000")
	h.Set("anthropic-ratelimit-unified-7d-utilization", "0.43")
	h.Set("anthropic-ratelimit-unified-7d-reset", "1798264800")
	h.Set("anthropic-ratelimit-unified-7d_oi-utilization", "NaN")
	h.Set("anthropic-ratelimit-unified-7d_oi-reset", "1798264800")
	b, err := json.Marshal(localQuota(h))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"5h":{"reset":1798227000,"used":0},"7d":{"reset":1798264800,"used":0.43}}`; string(b) != want {
		t.Fatalf("quota = %s, want %s", b, want)
	}
	if got := localQuota(nil); len(got) != 0 {
		t.Fatalf("quota without headers = %v", got)
	}
}
