package config

import (
	"strings"
	"testing"
)

func TestRoutingPreferenceValidation(t *testing.T) {
	const prefix = "config-version: 8\nrouting:\n  preference:\n    "
	for _, bad := range []string{"mode: made-up", "mode: preferred", "mode: preferred\n    preferred: raw-auth-name", "accounts: {aaaaaaaaaaaaaaaa: {cost: -1}}", "accounts: {aaaaaaaaaaaaaaaa: {remaining: 0}}", "accounts: {aaaaaaaaaaaaaaaa: {expires-at: now}}", "accounts: {aaaaaaaaaaaaaaaa: {cost: .nan}}"} {
		if _, err := ParseConfigBytes([]byte(prefix + bad + "\n")); err == nil || !strings.Contains(err.Error(), "preference") {
			t.Errorf("invalid policy %s: %v", bad, err)
		}
	}
	cfg, err := ParseConfigBytes([]byte(prefix + "mode: lowest-cost\n    accounts: {aaaaaaaaaaaaaaaa: {cost: 0, free: false, order: 2}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.CloneForRuntime().Routing.Preference
	if !p.Active() || p.Mode != "lowest-cost" || p.Accounts["aaaaaaaaaaaaaaaa"].Cost == nil || *p.Accounts["aaaaaaaaaaaaaaaa"].Cost != 0 {
		t.Fatal("lost explicit zero")
	}
}
