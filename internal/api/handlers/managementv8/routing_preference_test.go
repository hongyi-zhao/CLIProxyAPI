package managementv8

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestRoutingPreferenceHintsProtectSecrets(t *testing.T) {
	m := coreauth.NewManager(nil, nil, nil)
	a := &coreauth.Auth{ID: "sensitive-identifier", Provider: "codex", Attributes: map[string]string{"api_key": "sensitive-key"}, Metadata: map[string]any{"access_token": "sensitive-token", "email": "sensitive@invalid.example"}}
	if _, err := m.Register(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(m)
	e := gin.New()
	e.GET("/hints", h.GetRoutingPreferenceHints)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/hints", nil))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "sensitive") || !strings.Contains(rec.Body.String(), a.EnsureIndex()) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unexpected management view")
	}
}
