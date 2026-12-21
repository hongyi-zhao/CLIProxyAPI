package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// TestCodexNativeClientKeepsThinking checks that a Codex client's reasoning settings and
// configuration_update items reach a ChatGPT account as sent, even when the model
// catalog lacks the update flag and the client's effort level, while other clients still
// get the catalog normalization.
func TestCodexNativeClientKeepsThinking(t *testing.T) {
	const (
		authID     = "codex-native-thinking"
		model      = "gpt-native-thinking"
		codexUA    = "codex_exec/0.177.4 (Ubuntu 24.4.0; x86_64) xterm-256color"
		withUpdate = `{"model":"` + model + `","reasoning":{"effort":"max"},"input":[{"type":"configuration_update","reasoning":{"effort":"xhigh"}},{"role":"user","content":"hi"}]}`
		persistent = `{"model":"` + model + `","reasoning":{"effort":"disabled"},"input":[{"role":"user","content":"hi"}]}`
		completed  = `{"type":"response.completed","response":{"id":"resp_1","object":"response","status":"completed","model":"` + model + `","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}`
	)
	registry.GetGlobalRegistry().RegisterClient(authID, "codex", []*registry.ModelInfo{{
		ID: model, Object: "model", OwnedBy: "openai",
		Thinking: &registry.ThinkingSupport{Levels: []string{"low", "medium", "high", "xhigh", "max"}},
	}})
	defer registry.GetGlobalRegistry().UnregisterClient(authID)

	for _, tc := range []struct {
		name, userAgent, body, wantEffort string
		wantUpdate                        bool
	}{
		{name: "codex client keeps updates", userAgent: codexUA, body: withUpdate, wantEffort: "max", wantUpdate: true},
		{name: "codex client keeps persistent effort", userAgent: codexUA, body: persistent, wantEffort: "disabled"},
		{name: "other client gets catalog normalization", userAgent: "OpenAI/Python 1.109.1", body: withUpdate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captured := make(chan []byte, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, errRead := io.ReadAll(r.Body)
				if errRead != nil {
					t.Errorf("read request: %v", errRead)
					return
				}
				captured <- body
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: "+completed+"\n\n")
			}))
			defer server.Close()

			auth := &cliproxyauth.Auth{
				ID:         authID,
				Provider:   "codex",
				Attributes: map[string]string{"base_url": server.URL},
				Metadata:   map[string]any{"type": "codex", "access_token": "tok", "account_id": "acct-1"},
			}
			req := cliproxyexecutor.Request{Model: model, Payload: []byte(tc.body)}
			opts := cliproxyexecutor.Options{
				SourceFormat: sdktranslator.FromString("openai-response"),
				Headers:      http.Header{"User-Agent": []string{tc.userAgent}},
			}
			result, err := NewCodexExecutor(&config.Config{}).ExecuteStream(context.Background(), auth, req, opts)
			if err != nil {
				t.Fatalf("execute stream: %v", err)
			}
			for chunk := range result.Chunks {
				if chunk.Err != nil {
					t.Fatalf("stream chunk: %v", chunk.Err)
				}
			}
			var got []byte
			select {
			case got = <-captured:
			default:
				t.Fatal("upstream request was not captured")
			}
			hasUpdate := ojson.GetBytes(got, "input.0.type").String() == "configuration_update"
			if hasUpdate != tc.wantUpdate {
				t.Fatalf("configuration_update kept = %v, want %v; body=%s", hasUpdate, tc.wantUpdate, got)
			}
			if effort := ojson.GetBytes(got, "reasoning.effort").String(); tc.wantEffort != "" && effort != tc.wantEffort {
				t.Fatalf("reasoning.effort = %q, want %q; body=%s", effort, tc.wantEffort, got)
			}
		})
	}
}
