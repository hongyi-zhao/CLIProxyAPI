package managementv8

import (
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type preferenceCandidate struct {
	Index    string `json:"index"`
	Provider string `json:"provider"`
	Email    string `json:"email,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	coreauth.RoutingHints
}

// GetRoutingPreferenceHints never polls an upstream or returns credential material.
func (h *Handler) GetRoutingPreferenceHints(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "auth_manager_unavailable"})
		return
	}
	candidates := make([]preferenceCandidate, 0)
	now := time.Now()
	catalog := h.authManager.CodexCatalog()
	for _, a := range h.authManager.List() {
		index := a.EnsureIndex()
		if index == "" {
			continue
		}
		row := preferenceCandidate{Index: index, Provider: a.Provider, Prefix: a.Prefix, Disabled: a.Disabled || a.Status == coreauth.StatusDisabled, RoutingHints: catalog.RoutingHintsFor(a, now)}
		if a.AuthKind() == coreauth.AuthKindOAuth {
			row.Email, _ = a.Metadata["email"].(string)
		}
		candidates = append(candidates, row)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Index < candidates[j].Index })
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"candidates": candidates})
}
