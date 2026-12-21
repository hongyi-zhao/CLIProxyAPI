package helps

import (
	"context"
	"fmt"
	"syscall"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

func TestLoopbackRecoveryClassification(t *testing.T) {
	r := &UsageReporter{}
	local := fmt.Errorf("utls: %w", &proxyutil.LocalProxyError{Cause: syscall.ECONNREFUSED})
	fail := r.failFromErrors(context.Background(), local)
	if fail.Code != "local_proxy" || fail.StatusCode != 503 || fail.Body != "" {
		t.Fatalf("local failure: %+v", fail)
	}
	if r.failFromErrors(context.Background(), fmt.Errorf("%s", local.Error())).Code == "local_proxy" {
		t.Fatal("remote text classified as local proxy")
	}
}
