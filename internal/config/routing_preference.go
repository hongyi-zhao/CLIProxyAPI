package config

import (
	"encoding/hex"
	"fmt"
	"math"
	"time"
)

// RoutingPreference narrows a ready tier before its normal distribution strategy.
// The keys are opaque credential indices, never API keys or OAuth tokens.
type RoutingPreference struct {
	Mode      string                    `yaml:"mode" json:"mode"`
	Preferred string                    `yaml:"preferred,omitempty" json:"preferred,omitempty"`
	Accounts  map[string]RoutingProfile `yaml:"accounts,omitempty" json:"accounts,omitempty"`
}

type RoutingProfile struct {
	Order     int      `yaml:"order,omitempty" json:"order,omitempty"`
	Cost      *float64 `yaml:"cost,omitempty" json:"cost,omitempty"`
	Free      *bool    `yaml:"free,omitempty" json:"free,omitempty"`
	ExpiresAt string   `yaml:"expires-at,omitempty" json:"expires-at,omitempty"`
	Remaining *float64 `yaml:"remaining,omitempty" json:"remaining,omitempty"`
	ResetAt   string   `yaml:"reset-at,omitempty" json:"reset-at,omitempty"`
}

func (p *RoutingPreference) Active() bool {
	return p != nil && p.Mode != "" && p.Mode != "off"
}

func (p *RoutingPreference) Validate() error {
	if p == nil {
		return nil
	}
	validIndex := func(s string) bool {
		if len(s) != 16 {
			return false
		}
		_, err := hex.DecodeString(s)
		return err == nil
	}
	switch p.Mode {
	case "", "off", "ordered", "balanced", "earliest-reset", "earliest-expiry", "free-first", "lowest-cost":
	case "preferred":
		if p.Preferred == "" {
			return fmt.Errorf("routing.preference: select a preferred credential")
		}
	default:
		return fmt.Errorf("routing.preference: unsupported mode")
	}
	if p.Preferred != "" && !validIndex(p.Preferred) {
		return fmt.Errorf("routing.preference: invalid preferred index")
	}
	finite := func(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
	for index, entry := range p.Accounts {
		if !validIndex(index) {
			return fmt.Errorf("routing.preference: invalid credential index")
		}
		if entry.Order < 0 || entry.Order > 1000000 {
			return fmt.Errorf("routing.preference: invalid order")
		}
		if entry.Cost != nil && !finite(*entry.Cost) {
			return fmt.Errorf("routing.preference: invalid cost")
		}
		if entry.Remaining != nil && (!finite(*entry.Remaining) || *entry.Remaining > 100 || entry.ResetAt == "") {
			return fmt.Errorf("routing.preference: remaining must be 0..100 with a reset time")
		}
		for _, stamp := range []string{entry.ResetAt, entry.ExpiresAt} {
			if stamp != "" {
				if _, err := time.Parse(time.RFC3339, stamp); err != nil {
					return fmt.Errorf("routing.preference: expected RFC3339 date")
				}
			}
		}
	}
	return nil
}
