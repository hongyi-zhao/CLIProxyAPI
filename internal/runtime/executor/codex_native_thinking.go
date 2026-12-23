package executor

import (
	"context"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// applyCodexRequestThinkingDoc applies the request's thinking settings to doc, except
// when codexKeepsClientThinking holds: then the client's settings go upstream as sent.
func applyCodexRequestThinkingDoc(ctx context.Context, auth *cliproxyauth.Auth, doc *ojson.Doc, items []ojson.Result, req cliproxyexecutor.Request, opts cliproxyexecutor.Options, to sdktranslator.Format, backend, updatesChanged bool) (*helps.CodexPersistentTurn, []ojson.Result, error) {
	if codexKeepsClientThinking(ctx, auth, opts.SourceFormat, req, opts) {
		return nil, items, nil
	}
	return helps.ApplyCodexRequestThinkingDocWithItemsContext(ctx, doc, items, req, opts, to, backend, updatesChanged)
}

// codexKeepsClientThinking reports whether a request keeps the reasoning settings and
// configuration_update items its client sent. That holds for an official Codex client
// that sends the Responses protocol to a ChatGPT account: the client already speaks the
// upstream protocol, and the upstream validates these settings itself, as it does when
// Codex connects without a gateway. The model catalog's levels and update flag can lag
// behind the client, so they are not applied to such a request. A thinking suffix on
// the requested model is a gateway setting and is still applied, and an API-key
// upstream keeps its configured capabilities.
func codexKeepsClientThinking(ctx context.Context, auth *cliproxyauth.Auth, from sdktranslator.Format, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) bool {
	if auth == nil || codexAuthUsesAPIKey(auth) || from != sdktranslator.FormatOpenAIResponse {
		return false
	}
	if thinking.HasThinkingSuffix(req.Model) {
		return false
	}
	return cliproxyauth.IsCodexClientRequest(ctx, opts.Headers)
}
