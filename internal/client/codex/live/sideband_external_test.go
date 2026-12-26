package live

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const externalCallID = "rtc_u2_external"

// newExternalCallServers emulates OpenAI: only the owner may join, others get
// refusal. It returns the gateway URL and the accounts that upstream saw.
func newExternalCallServers(t *testing.T, owner string, refusal int, scoped bool) (string, func() []string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	seen := make(chan string, 8)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account := r.Header.Get("Chatgpt-Account-Id")
		seen <- account
		if r.URL.Path != "/v1/live/"+externalCallID || r.Header.Get("OpenAI-Alpha") != "quicksilver=v2" ||
			r.Header.Get("Authorization") != "Bearer "+account+"-token" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if account != owner {
			w.WriteHeader(refusal)
			return
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		kind, payload, err := conn.ReadMessage()
		if err == nil {
			_ = conn.WriteMessage(kind, append([]byte("echo:"), payload...))
		}
	}))
	t.Cleanup(upstream.Close)

	manager := auth.NewManager(nil, nil, nil)
	manager.RegisterExecutor(&captureExecutor{})
	for _, name := range []string{"a", "b", "c-disabled"} {
		registerCredential(t, manager, &auth.Auth{
			ID: name, Provider: "codex", Status: auth.StatusActive, Disabled: name == "c-disabled",
			Metadata: map[string]any{"access_token": name + "-token", "account_id": name},
		})
	}
	handler := NewHandler(manager, nil)
	handler.sidebandAPIBaseURL = "ws" + strings.TrimPrefix(upstream.URL, "http") + "/v1"
	router := gin.New()
	router.Use(func(c *gin.Context) {
		if scoped {
			c.Set(ClientSecretPrincipalContextKey, "principal")
		}
	})
	router.GET("/v1/live/:call_id", handler.HandleSideband)
	router.GET("/backend-api/codex/:call_id", handler.HandleCodexSideband)
	gateway := httptest.NewServer(router)
	t.Cleanup(gateway.Close)
	return "ws" + strings.TrimPrefix(gateway.URL, "http"), func() []string {
		var accounts []string
		for len(seen) > 0 {
			accounts = append(accounts, <-seen)
		}
		return accounts
	}
}

func dialExternal(t *testing.T, url string) (*websocket.Conn, int) {
	t.Helper()
	conn, response, err := websocket.DefaultDialer.Dial(url, http.Header{"OpenAI-Alpha": {"quicksilver=v2"}})
	if response == nil {
		t.Fatalf("dial %s: %v", url, err)
	}
	_ = response.Body.Close()
	return conn, response.StatusCode
}

func TestExternalCallJoinsWithOwningAccount(t *testing.T) {
	for _, path := range []string{"/backend-api/codex/", "/v1/live/"} {
		base, seen := newExternalCallServers(t, "b", http.StatusNotFound, false)
		conn, status := dialExternal(t, base+path+externalCallID)
		if conn == nil {
			t.Fatalf("%s: status %d", path, status)
		}
		if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
			t.Fatal(err)
		}
		if _, payload, err := conn.ReadMessage(); err != nil || string(payload) != "echo:ping" {
			t.Fatalf("%s: relayed %q, %v", path, payload, err)
		}
		_ = conn.Close()
		if got := strings.Join(seen(), ","); got != "a,b" {
			t.Fatalf("%s: tried accounts %s", path, got)
		}
	}
}

func TestExternalCallReportsWhyNoAccountJoined(t *testing.T) {
	for refusal, want := range map[int]int{http.StatusNotFound: http.StatusNotFound, http.StatusServiceUnavailable: http.StatusServiceUnavailable} {
		base, seen := newExternalCallServers(t, "elsewhere", refusal, false)
		if conn, status := dialExternal(t, base+"/backend-api/codex/"+externalCallID); conn != nil || status != want {
			t.Fatalf("refusal %d: status %d, want %d", refusal, status, want)
		}
		if got := strings.Join(seen(), ","); got != "a,b" {
			t.Fatalf("tried accounts %s", got)
		}
	}
}

func TestExternalCallNeverContactsUpstreamOutsideItsScope(t *testing.T) {
	for _, tc := range []struct {
		path   string
		scoped bool
	}{
		{path: "/backend-api/codex/usage"},
		{path: "/v1/live/not-a-codex-call"},
		{path: "/backend-api/codex/" + externalCallID, scoped: true},
	} {
		base, seen := newExternalCallServers(t, "a", http.StatusNotFound, tc.scoped)
		if conn, status := dialExternal(t, base+tc.path); conn != nil || status != http.StatusNotFound {
			t.Fatalf("%s: status %d", tc.path, status)
		}
		if got := seen(); len(got) != 0 {
			t.Fatalf("%s: contacted upstream with %v", tc.path, got)
		}
	}
}
