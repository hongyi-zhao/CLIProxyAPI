package live

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/MoeForge/moego/regexp"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// externalJoinTimeout bounds each account's handshake, not the relayed call.
const externalJoinTimeout = 10 * time.Second

// codexCallIDPattern matches the call IDs that Codex accepts from OpenAI.
var codexCallIDPattern = regexp.MustCompile(`^(?:rtc_[A-Za-z0-9_-]{1,124}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)

// HandleCodexSideband serves the stock Codex client, which appends the call ID
// directly to its provider base URL. Other paths keep answering 404.
func (h *Handler) HandleCodexSideband(c *gin.Context) {
	if !codexCallIDPattern.MatchString(c.Param("call_id")) {
		c.Status(http.StatusNotFound)
		return
	}
	h.HandleSideband(c)
}

// canJoinExternalCall limits the fallback to calls that Codex may have created
// itself. Client secrets are scoped to calls recorded by this gateway.
func (h *Handler) canJoinExternalCall(c *gin.Context, style sidebandStyle, callID string) bool {
	if _, scoped := c.Get(ClientSecretPrincipalContextKey); scoped {
		return false
	}
	return style == sidebandFrameless && codexCallIDPattern.MatchString(callID) && !h.authManager.HomeEnabled()
}

// joinExternalCall relays the control channel of a call that Codex negotiated
// directly with ChatGPT. Upstream decides which account owns the call: every
// other account is refused with 404, so trying them in turn cannot misroute it.
func (h *Handler) joinExternalCall(c *gin.Context, style sidebandStyle, callID string) {
	ctx := context.WithValue(c.Request.Context(), "gin", c)
	target := buildSidebandURL(h.sidebandAPIBaseURL, style, callID)

	accounts := h.authManager.List()
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].ID < accounts[j].ID })
	status, tried := http.StatusNotFound, 0
	for _, account := range accounts {
		if account.Provider != "codex" || account.Disabled || account.Status == auth.StatusDisabled || account.AuthKind() != auth.AuthKindOAuth {
			continue
		}
		tried++
		upstream, code, errDial := h.dialExternalCall(ctx, c, account, target)
		if errDial != nil {
			// A different owner is expected. Report anything else if no account succeeds.
			if code != http.StatusNotFound {
				status = code
				log.WithField("status", code).WithError(errDial).Warn("codex live: could not join call with an account")
			}
			if ctx.Err() != nil {
				return
			}
			continue
		}
		logging.SetGinCPATraceID(c, account.EnsureIndex())
		relayExternalCall(c, upstream)
		return
	}
	message := "No signed-in ChatGPT account on this gateway owns this voice call. Add the account that Codex is signed in with."
	if tried > 0 && status != http.StatusNotFound {
		message = "Codex live sideband upstream unavailable"
	}
	writeLiveError(c, status, message)
}

func (h *Handler) dialExternalCall(ctx context.Context, c *gin.Context, account *auth.Auth, target string) (*websocket.Conn, int, error) {
	ctx, cancel := context.WithTimeout(ctx, externalJoinTimeout)
	defer cancel()
	req, errRequest := http.NewRequestWithContext(ctx, http.MethodGet, websocketHTTPURL(target), nil)
	if errRequest != nil {
		return nil, http.StatusInternalServerError, errRequest
	}
	req.Header = protocolHeaders(c.Request.Header)
	setAccountHeader(req.Header, account)
	if errPrepare := h.authManager.PrepareHttpRequest(ctx, account, req); errPrepare != nil {
		return nil, http.StatusBadGateway, errPrepare
	}
	cfg := h.currentConfig()
	authType, authValue := account.AccountInfo()
	helps.RecordAPIWebsocketRequest(ctx, cfg, helps.UpstreamRequestLog{
		URL: target, Method: "WEBSOCKET", Headers: headersForLogging(req.Header), Provider: "codex",
		AuthID: account.ID, AuthLabel: account.Label, AuthType: authType, AuthValue: authValue,
	})
	dialer := newProxyAwareSidebandDialer(cfg, account)
	dialer.Subprotocols = websocket.Subprotocols(c.Request)
	upstream, response, errDial := dialer.DialContext(ctx, target, req.Header)
	code := http.StatusBadGateway
	if response != nil {
		code = response.StatusCode
		helps.RecordAPIWebsocketHandshake(ctx, cfg, code, callResponseHeaders(response.Header))
		if response.Body != nil {
			_ = response.Body.Close()
		}
	}
	return upstream, code, errDial
}

func relayExternalCall(c *gin.Context, upstream *websocket.Conn) {
	closeUpstream := websocketCloseFunc("upstream", upstream)
	defer func() { _ = closeUpstream() }()
	headers := make(http.Header)
	if protocol := upstream.Subprotocol(); protocol != "" {
		headers.Set("Sec-WebSocket-Protocol", protocol)
	}
	downstream, errUpgrade := sidebandUpgrader.Upgrade(c.Writer, c.Request, headers)
	if errUpgrade != nil {
		return
	}
	closeDownstream := websocketCloseFunc("downstream", downstream)
	defer func() { _ = closeDownstream() }()
	if errRelay := relayWebsockets(downstream, upstream); errRelay != nil && !isNormalWebsocketClose(errRelay) {
		log.WithError(errRelay).Debug("codex live external sideband relay closed")
	}
}
