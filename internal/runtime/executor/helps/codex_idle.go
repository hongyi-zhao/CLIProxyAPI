package helps

import (
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
)

// One idle socket per OAuth credential, effective route and wire identity.
// The fence protects the map and epoch. Never hold it across network I/O.
type codexIdleKey struct {
	publisher, generation, epoch uint64
	scope, proxy, addr           string
	identity                     [sha256.Size]byte
}

type codexIdleEntry struct {
	conn  *http2.ClientConn
	timer *time.Timer
}

var (
	codexIdle      = make(map[codexIdleKey]*codexIdleEntry)
	codexIdleEpoch uint64
)

func codexIdleScope(cfg *config.Config, auth *cliproxyauth.Auth, proxyURL string) (key codexIdleKey) {
	if auth == nil || auth.Provider != "codex" || strings.TrimSpace(auth.ID) == "" ||
		auth.AuthKind() != cliproxyauth.AuthKindOAuth || auth.ProxyConnectionPool != nil {
		return key
	}
	setting, err := proxyutil.Parse(proxyURL)
	if err != nil {
		return key
	}
	key.proxy, _ = proxyPoolCacheTarget(setting)
	key.scope = proxyPoolSecretScope("codex:", proxyPoolScope(auth))
	if cfg != nil {
		key.publisher, key.generation = cfg.ProxyPoolPublisher, cfg.ProxyPoolGeneration
	}
	return key
}

func (key codexIdleKey) forRequest(req *http.Request, addr string) (codexIdleKey, bool) {
	token := req.Header.Get("Authorization")
	if key.scope == "" || token == "" || req.Close || req.Method != http.MethodPost || req.URL.Scheme != "https" ||
		(req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host)) ||
		req.URL.Path != "/backend-api/codex/responses" || !strings.EqualFold(req.URL.Hostname(), "chatgpt.com") {
		return key, false
	}
	key.addr = addr
	key.identity = sha256.Sum256([]byte(token + "\x00" + req.Header.Get("ChatGPT-Account-Id")))
	proxyPoolFence.RLock()
	key.epoch = codexIdleEpoch
	proxyPoolFence.RUnlock()
	return key, true
}

func (key codexIdleKey) take() *http2.ClientConn {
	proxyPoolFence.Lock()
	entry := codexIdle[key]
	delete(codexIdle, key)
	proxyPoolFence.Unlock()
	if entry == nil {
		return nil
	}
	entry.timer.Stop()
	if entry.conn.ReserveNewRequest() {
		return entry.conn
	}
	closeCodexConn(entry.conn)
	return nil
}

func (key codexIdleKey) park(cc *http2.ClientConn) bool {
	if !cc.CanTakeNewRequest() {
		return false
	}
	proxyPoolFence.Lock()
	defer proxyPoolFence.Unlock()
	if key.epoch != codexIdleEpoch || (key.generation != 0 && proxyPoolFence.current[key.publisher] != key.generation) ||
		codexIdle[key] != nil || len(codexIdle) >= proxyPoolCapacity {
		return false
	}
	entry := &codexIdleEntry{conn: cc}
	codexIdle[key] = entry
	entry.timer = time.AfterFunc(60*time.Second, func() {
		proxyPoolFence.Lock()
		expired := codexIdle[key] == entry
		if expired {
			delete(codexIdle, key)
		}
		proxyPoolFence.Unlock()
		if expired {
			closeCodexConn(cc)
		}
	})
	return true
}

func detachCodexIdleLocked(publisher uint64, all bool) (retired []*http2.ClientConn) {
	for key, entry := range codexIdle {
		if all || key.publisher == publisher {
			delete(codexIdle, key)
			entry.timer.Stop()
			retired = append(retired, entry.conn)
		}
	}
	return retired
}

func closeCodexIdle(retired []*http2.ClientConn) {
	for _, cc := range retired {
		closeCodexConn(cc)
	}
}

func closeCodexConn(cc *http2.ClientConn) {
	if err := cc.Close(); err != nil {
		log.Debugf("utls: close idle Codex connection: %v", err)
	}
}

// ClientConn.RoundTrip sends once. Never replay a POST after an ambiguous failure.
// The SSE consumer closes at the terminal event, sometimes before stream EOF.
// Closing the HTTP/2 body releases just that stream before returning the lease.
func (key codexIdleKey) roundTrip(req *http.Request, cc *http2.ClientConn) (*http.Response, error) {
	resp, err := cc.RoundTrip(req)
	if err != nil {
		closeCodexConn(cc)
		return nil, err
	}
	body := resp.Body
	success := resp.StatusCode >= 200 && resp.StatusCode < 300 && !resp.Close
	ctx := req.Context()
	lease := &codexLeaseBody{reader: body}
	lease.close = sync.OnceValue(func() error {
		errClose := body.Close()
		if success && errClose == nil && !lease.failed.Load() && ctx.Err() == nil && key.park(cc) {
			return nil
		}
		return errors.Join(errClose, cc.Close())
	})
	resp.Body = lease
	return resp, nil
}

type codexLeaseBody struct {
	reader io.Reader
	failed atomic.Bool
	close  func() error
}

func (b *codexLeaseBody) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	if err != nil && err != io.EOF {
		b.failed.Store(true)
	}
	return n, err
}

func (b *codexLeaseBody) Close() error { return b.close() }
