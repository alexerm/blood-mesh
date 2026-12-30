package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

// Simulate a full local datagram queue during an outgoing TCP handshake.
type burstConn struct {
	net.Conn
	drops     int
	forwarded chan struct{}
}

func (c *burstConn) Write(b []byte) (int, error) {
	if c.drops > 0 {
		c.drops--
		return 0, &net.OpError{Op: "write", Net: "unixgram", Err: os.NewSyscallError("send", syscall.ENOBUFS)}
	}
	select {
	case c.forwarded <- struct{}{}:
	default:
	}
	return len(b), nil
}

func TestTCPAfterSocketPressure(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := &burstConn{Conn: a, drops: 2, forwarded: make(chan struct{}, 1)}
	n, err := newNetwork(netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd12::2"), c)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _, _ = n.dialIP(ctx, netip.MustParseAddr("fd12::3"), 22) }()
	select {
	case <-c.forwarded:
	case <-ctx.Done():
		t.Fatal("outbound bridge stopped after transient ENOBUFS")
	}
}

func TestBridgeReportsPermanentError(t *testing.T) {
	a, b := net.Pipe()
	n, err := newNetwork(netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd12::2"), a)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	b.Close()
	select {
	case err := <-n.failed:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("bridge: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener was not notified")
	}
}
