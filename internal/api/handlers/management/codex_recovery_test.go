package management

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestCodexRecoveryRequiresMatchingIndex(t *testing.T) {
	m := coreauth.NewManager(nil, nil, nil)
	h := &Handler{authManager: m}
	check := func(index string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/v8/management/credentials/codex-recovery?auth_index="+index, nil)
		h.GetCodexRecovery(c)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("returned status %d for %q", w.Code, index)
		}
		if status == 200 && w.Body.String() != `{"refresh":false}` {
			t.Fatalf("unexpected response %s", w.Body)
		}
	}
	check("", 400)
	check("missing", 404)
	for _, provider := range []string{"claude", "codex"} {
		a, err := m.Register(t.Context(), &coreauth.Auth{ID: provider + ".json", Provider: provider, Disabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if provider == "codex" {
			check(a.EnsureIndex(), 200)
		} else {
			check(a.EnsureIndex(), 404)
		}
	}
}
