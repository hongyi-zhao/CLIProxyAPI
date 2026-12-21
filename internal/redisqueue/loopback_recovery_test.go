package redisqueue

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func TestLoopbackRecoveryLedger(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CPA_LOCAL_USAGE_DIR", dir)
	for _, test := range []struct {
		code   string
		status int
		want   string
	}{{"local_proxy", 503, "local_proxy"}, {"", 401, "access"}, {"", 403, "access"}, {"", 429, "rate_limit"}, {"", 500, "other"}} {
		now := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
		d := requestDetail{Timestamp: now, Failed: true, AuthIndex: "private-account", Fail: coreusage.Failure{Code: test.code, StatusCode: test.status, Body: "private-body"}}
		writeLocalUsage(d, "private-session", "private-execution", "oauth", "codex", "gpt-model", nil)
		data, err := os.ReadFile(filepath.Join(dir, "2026-12.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if strings.Contains(string(data), "private-") || !strings.Contains(lines[len(lines)-1], `"failure":"`+test.want+`"`) {
			t.Fatal("missing failure category or leaked detail")
		}
	}
}
