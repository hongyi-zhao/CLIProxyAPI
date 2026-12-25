package redisqueue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// Local opt-in accounting, independent of the destructive management queue.
// No payloads, URLs, access keys, identities, raw headers or error bodies.
var localModel = regexp.MustCompile(`^(claude-|gpt-|o[1-9])[a-zA-Z0-9.-]{1,70}$`)

func localHash(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

// localQuota keeps the share used and reset time of each plan window that a
// Claude subscription reports on its replies.
func localQuota(h http.Header) map[string]any {
	quota := map[string]any{}
	for _, window := range []string{"5h", "7d", "7d_oi"} {
		prefix := "Anthropic-Ratelimit-Unified-" + window
		used, err := strconv.ParseFloat(h.Get(prefix+"-Utilization"), 64)
		if err != nil || math.IsNaN(used) || used < 0 || used > 100 {
			continue
		}
		reset, err := strconv.ParseInt(h.Get(prefix+"-Reset"), 10, 64)
		if err != nil || reset <= 0 {
			continue
		}
		quota[window] = map[string]any{"used": used, "reset": reset}
	}
	return quota
}

func writeLocalUsage(d requestDetail, session, execution, kind, provider, model string, cost *coreusage.CostDetails) {
	dir := os.Getenv("CPA_LOCAL_USAGE_DIR")
	if !filepath.IsAbs(dir) {
		return
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return
	}
	switch kind {
	case "oauth":
		if provider != "codex" {
			kind = "other"
		}
	case "apikey", "api_key":
		kind = "api_key"
	default:
		kind = "other"
	}
	if i := strings.LastIndexByte(model, '/'); i >= 0 {
		model = model[i+1:]
	}
	// Variants such as claude-opus-5-6[1m] or gpt-6(high) count as their base model.
	if i := strings.IndexAny(model, "[("); i > 0 {
		model = model[:i]
	}
	if !localModel.MatchString(model) {
		model = "other"
	}
	row := map[string]any{
		"at": d.Timestamp.UnixMilli(), "id": localHash(execution), "session": localHash(session),
		"account": localHash(d.AuthIndex), "kind": kind, "model": model, "failed": d.Failed,
		"input": d.Tokens.InputTokens, "cached": d.Tokens.CacheReadTokens, "output": d.Tokens.OutputTokens,
		"tokens": d.Tokens.TotalTokens,
	}
	if d.Failed {
		// Only a fixed category leaves this process. A generic 500 or EOF
		// cannot tell us whether a provider or the network was at fault.
		switch {
		case d.Fail.Code == "local_proxy":
			row["failure"] = "local_proxy"
		case d.Fail.StatusCode == 401 || d.Fail.StatusCode == 403:
			row["failure"] = "access"
		case d.Fail.StatusCode == 429:
			row["failure"] = "rate_limit"
		default:
			row["failure"] = "other"
		}
	}
	if kind == "api_key" && cost != nil && cost.Cost != nil {
		row["reportedCost"] = *cost.Cost
	}
	if quota := localQuota(d.ResponseHeaders); len(quota) > 0 {
		row["quota"] = quota
	}
	b, err := json.Marshal(row)
	if err != nil {
		return
	}
	month := d.Timestamp.In(time.FixedZone("CST", 8*3600)).Format("2006-01")
	f, err := os.OpenFile(filepath.Join(dir, month+".jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	st, err = f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return
	}
	stat := st.Sys().(*syscall.Stat_t)
	if stat.Uid != uint32(os.Getuid()) || stat.Nlink != 1 {
		return
	}
	_, _ = f.Write(append(b, '\n'))
}
