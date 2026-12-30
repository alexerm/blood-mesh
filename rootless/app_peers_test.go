package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func testPeerPacket(generation uint64) []byte {
	b := make([]byte, 80)
	b[0] = 1
	binary.LittleEndian.PutUint64(b[32:], generation)
	return b
}

func assertPeerStreamCloses(t *testing.T, peer *appPeer) func() {
	t.Helper()
	backend, app := net.Pipe()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); app.Close() })
	g := gatewayFixture(t, &recordingConnector{backend: backend}, &atomic.Bool{}, false)
	go g.ServeConn(peer.ctx, "worker", server)
	client.SetDeadline(time.Now().Add(2 * time.Second))
	app.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(client, "BM1 grant web\n"); err != nil {
		t.Fatal(err)
	}
	var reply [3]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || string(reply[:]) != "OK\n" {
		t.Fatal("opening stream", err)
	}
	return func() {
		t.Helper()
		for _, c := range []net.Conn{client, app} {
			if _, err := c.Read(reply[:]); err != io.EOF {
				t.Fatal("stream survived session", err)
			}
		}
	}
}

func TestAppPeerLifecycle(t *testing.T) {
	conn, remote := net.Pipe()
	defer conn.Close()
	defer remote.Close()
	allowed := true
	peers := newAppPeers(context.Background(), conn, netip.MustParseAddr("10.2.0.1"), netip.MustParseAddr("fd12::1"), 9443, nil, func(string) bool { return allowed })
	defer peers.close()
	id := [32]byte{1}
	send := func(frame []byte) *appPeer {
		t.Helper()
		if err := peers.receive(frame); err != nil {
			t.Fatal(err)
		}
		return peers.active[id]
	}
	first := send(testPeerPacket(1))
	if first == nil || send(testPeerPacket(1)) != first {
		t.Fatal("missing or unstable peer")
	}
	closed := assertPeerStreamCloses(t, first)
	second := send(testPeerPacket(2))
	closed()
	if second == nil || second == first || first.ctx.Err() == nil {
		t.Fatal("rejoined key inherited old stack")
	}
	if send(testPeerPacket(1)[:40]) != second || send(testPeerPacket(1)) != second {
		t.Fatal("late generation replaced current session")
	}
	closed = assertPeerStreamCloses(t, second)
	if send(testPeerPacket(2)[:40]) != nil || second.ctx.Err() == nil || send(testPeerPacket(2)) != nil {
		t.Fatal("eviction retained or revived peer")
	}
	closed()
	third := send(testPeerPacket(3))
	if third == nil {
		t.Fatal("rejoin rejected")
	}
	closed = assertPeerStreamCloses(t, third)
	allowed = false
	peers.prune()
	closed()
	if third.ctx.Err() == nil || len(peers.active) != 0 {
		t.Fatal("revoked peer retained")
	}
	for i := 1; i <= 9; i++ {
		packet := testPeerPacket(4)
		packet[0] = byte(i)
		send(packet)
	}
	if len(peers.active) != 8 {
		t.Fatal("denial probe cap")
	}
	for _, peer := range peers.active {
		peer.probeUntil = time.Now().Add(-time.Second)
	}
	peers.prune()
	if len(peers.active) != 0 {
		t.Fatal("expired probe retained")
	}
}

func TestAppPeerRelayLoss(t *testing.T) {
	conn, remote := net.Pipe()
	defer conn.Close()
	defer remote.Close()
	peers := newAppPeers(context.Background(), conn, netip.MustParseAddr("10.2.0.1"), netip.MustParseAddr("fd12::1"), 9443, nil, func(string) bool { return true })
	defer peers.close()
	packet := testPeerPacket(42)
	if err := peers.receive(packet); err != nil {
		t.Fatal(err)
	}
	peer := peers.active[[32]byte{1}]
	closed := assertPeerStreamCloses(t, peer)
	remote.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.network.conn.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	var b [45]byte
	if n, err := remote.Read(b[:]); err != nil || n != 45 || string(b[:40]) != string(packet[:40]) || string(b[40:]) != "reply" {
		t.Fatal("generation omitted from reply", n, err)
	}
	remote.Close()
	if _, err := peer.network.conn.Write([]byte("lost")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-peer.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("relay error retained streams")
	}
	peers.prune()
	closed()
	if len(peers.active) != 0 {
		t.Fatal("failed stack retained")
	}
}
