package api

import (
	"fmt"
	"net"
	"os"
	"strconv"
)

// LocalSocketEnabled only applies to the local systemd-managed gateway.
// Direct use, login commands and embedded SDK users retain normal listeners.
func LocalSocketEnabled() bool {
	return os.Getenv("CPA_SYSTEMD_SOCKET") == "1"
}

func gatewayListener(addr string) (net.Listener, error) {
	if !LocalSocketEnabled() {
		return net.Listen("tcp", addr)
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, fmt.Errorf("expected one systemd listener for this process")
	}
	file := os.NewFile(3, "cliproxyapi.socket")
	if file == nil {
		return nil, fmt.Errorf("missing systemd listener")
	}
	ln, err := net.FileListener(file)
	if errClose := file.Close(); errClose != nil && err == nil {
		_ = ln.Close()
		return nil, fmt.Errorf("close inherited listener descriptor: %w", errClose)
	}
	if err != nil {
		return nil, fmt.Errorf("systemd listener: %w", err)
	}
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() || tcp.String() != addr {
		_ = ln.Close()
		return nil, fmt.Errorf("systemd listener must match the configured loopback address %s", addr)
	}
	return ln, nil
}
