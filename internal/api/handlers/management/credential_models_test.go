package management

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestGetAuthFileModelsByAuthIndex(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	auth := &coreauth.Auth{ID: "claude:apikey:models-test", Provider: "claude", Status: coreauth.StatusActive, Attributes: map[string]string{"api_key": "fixture"}}
	if _, err := manager.Register(t.Context(), auth); err != nil {
		t.Fatal(err)
	}
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(auth.ID, "claude", []*registry.ModelInfo{{ID: "claude-live"}})
	t.Cleanup(func() { reg.UnregisterClient(auth.ID) })
	current, _ := manager.GetByID(auth.ID)
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, manager)
	for query, want := range map[string]int{
		"?auth_index=" + current.EnsureIndex(): http.StatusOK,
		"?auth_index=0000000000000000":         http.StatusNotFound,
		"":                                     http.StatusBadRequest,
	} {
		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/v8/management/credentials/models"+query, nil)
		h.GetAuthFileModels(ctx)
		if rec.Code != want || (want == http.StatusOK) != strings.Contains(rec.Body.String(), "claude-live") {
			t.Errorf("%q: %d %s", query, rec.Code, rec.Body.String())
		}
	}
}
