package api

import (
	"context"
	"os"
	"strconv"
	"testing"
)

func TestLocalSocketRequiresOwnSingleDescriptor(t *testing.T) {
	t.Setenv("CPA_SYSTEMD_SOCKET", "1")
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+1))
	t.Setenv("LISTEN_FDS", "1")
	if ln, err := gatewayListener("127.0.0.1:0"); err == nil {
		_ = ln.Close()
		t.Fatal("must not bind another socket on activation failure")
	}
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "2")
	if ln, err := gatewayListener("127.0.0.1:0"); err == nil {
		_ = ln.Close()
		t.Fatal("must not choose an arbitrary listener")
	}
}

func TestLocalSocketShutdownPreservesStream(t *testing.T) {
	t.Setenv("CPA_SYSTEMD_SOCKET", "1")
	fx := newShutdownTestServer(t)
	defer fx.releaseHandler()
	done := startSlowRequest(t, fx.addr)
	<-fx.reqStarted
	shutdown := make(chan error, 1)
	entered := make(chan struct{})
	fx.server.server.RegisterOnShutdown(func() { close(entered) })
	go func() { shutdown <- fx.server.Stop(context.Background()) }()
	<-entered
	fx.releaseHandler()
	if err := <-done; err != nil {
		t.Fatalf("stream interrupted during stop: %v", err)
	}
	if err := <-shutdown; err != nil {
		t.Fatal(err)
	}
}
