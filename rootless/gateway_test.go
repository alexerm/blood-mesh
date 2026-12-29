package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type recordingConnector struct {
	resolves, dials atomic.Int32
	session         atomic.Uint64
	resolved        chan struct{}
	backend         net.Conn
}

func (c *recordingConnector) Resolve(ctx context.Context, s ApprovedService) (DNSAnswers, error) {
	c.resolves.Add(1)
	if c.resolved != nil {
		close(c.resolved)
		<-ctx.Done()
		return DNSAnswers{}, ctx.Err()
	}
	return DNSAnswers{Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.12")}}, nil
}
func (c *recordingConnector) Session() uint64 { return 1 + c.session.Load() }
func (c *recordingConnector) Dial(ctx context.Context, t CheckedTarget) (net.Conn, error) {
	c.dials.Add(1)
	if t.Session != c.Session() || t.Address.String() != "10.0.0.12" || t.Service.Port != 443 {
		return nil, errors.New("bad target")
	}
	return c.backend, nil
}
func (c *recordingConnector) Health(context.Context) error { panic("health is a separate probe") }
func (c *recordingConnector) Close() error                 { return nil }

func gatewayFixture(t *testing.T, c *recordingConnector, revoked *atomic.Bool, rejectDNS bool) *Gateway {
	t.Helper()
	g := NewGateway(c, func(peer, grant, service string) (ApprovedService, time.Time, error) {
		if revoked.Load() || peer != "worker" || grant != "grant" || service != "web" {
			return ApprovedService{}, time.Time{}, errors.New("denied")
		}
		return ApprovedService{ID: service, Environment: "dev", Revision: "1", Host: "app.test", Port: 443}, time.Now().Add(time.Minute), nil
	}, func(s ApprovedService, d DNSAnswers) (netip.Addr, error) {
		if rejectDNS {
			return netip.Addr{}, errors.New("bad DNS")
		}
		return d.Addresses[0], nil
	})
	t.Cleanup(func() { g.Close() })
	return g
}

func gatewayOpen(t *testing.T, g *Gateway, peer, frame string) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(4 * time.Second))
	go g.ServeConn(context.Background(), peer, server)
	go func() { io.WriteString(client, frame) }()
	return client
}

func TestGatewayDenial(t *testing.T) {
	for _, tc := range []struct {
		peer, frame string
		dns         bool
	}{
		{"other", "BM1 grant web\n", false}, {"worker", "BM1 grant prod\n", false},
		{"worker", "BM1 grant web 443\n", false}, {"worker", "BM1 grant web\r\n", false},
		{"worker", "BM1 grant " + strings.Repeat("x", 247) + "\n", false},
		{"worker", "BM1 grant web\n", true},
	} {
		c := &recordingConnector{}
		g := gatewayFixture(t, c, &atomic.Bool{}, tc.dns)
		client := gatewayOpen(t, g, tc.peer, tc.frame)
		if line, err := bufio.NewReader(client).ReadString('\n'); err != nil || line != "DENIED\n" {
			t.Fatalf("denial %q %v", line, err)
		}
		if (c.resolves.Load() != 0) != tc.dns || c.dials.Load() != 0 {
			t.Fatal("unexpected network activity")
		}
	}
}

func TestGatewayRevokePending(t *testing.T) {
	var revoked atomic.Bool
	c := &recordingConnector{resolved: make(chan struct{})}
	g := gatewayFixture(t, c, &revoked, false)
	client := gatewayOpen(t, g, "worker", "BM1 grant web\n")
	select {
	case <-c.resolved:
	case <-time.After(2 * time.Second):
		t.Fatal("no DNS request")
	}
	revoked.Store(true)
	if _, err := io.ReadAll(client); err != nil || c.dials.Load() != 0 {
		t.Fatal("pending request survived", err)
	}
}

func TestGatewayChecksAgainBeforeForwarding(t *testing.T) {
	for _, changeAt := range []int32{1, 2, 3} {
		var checks atomic.Int32
		backend, app := net.Pipe()
		c := &recordingConnector{backend: backend}
		g := NewGateway(c, func(peer, grant, id string) (ApprovedService, time.Time, error) {
			deadline := time.Now().Add(time.Minute)
			if checks.Add(1) >= changeAt {
				deadline = time.Now().Add(-time.Second)
			}
			return ApprovedService{ID: id, Revision: "1", Port: 443}, deadline, nil
		}, func(_ ApprovedService, d DNSAnswers) (netip.Addr, error) { return d.Addresses[0], nil })
		client := gatewayOpen(t, g, "worker", "BM1 grant web\n")
		if line, err := bufio.NewReader(client).ReadString('\n'); err != nil || line != "DENIED\n" {
			t.Fatal(changeAt, line, err)
		}
		g.Close()
		if changeAt == 1 && c.resolves.Load() != 0 || changeAt <= 2 && c.dials.Load() != 0 || changeAt == 3 && c.dials.Load() != 1 {
			t.Fatal("wrong stage", changeAt)
		}
		backend.Close()
		app.Close()
	}
}

func TestGatewayLeaseExpiresBeforePoll(t *testing.T) {
	backend, app := net.Pipe()
	defer app.Close()
	deadline := time.Now().Add(150 * time.Millisecond)
	g := NewGateway(&recordingConnector{backend: backend}, func(peer, grant, id string) (ApprovedService, time.Time, error) {
		return ApprovedService{ID: id, Revision: "1", Port: 443}, deadline, nil
	}, func(_ ApprovedService, d DNSAnswers) (netip.Addr, error) { return d.Addresses[0], nil })
	defer g.Close()
	client := gatewayOpen(t, g, "worker", "BM1 grant web\n")
	client.SetDeadline(deadline.Add(500 * time.Millisecond))
	if line, err := bufio.NewReader(client).ReadString('\n'); err != nil || line != "OK\n" {
		t.Fatal(line, err)
	}
	if _, err := io.Copy(io.Discard, client); err != nil || time.Now().Before(deadline) {
		t.Fatal("lease expiry", err)
	}
}

func TestGatewayCloseStreams(t *testing.T) {
	for _, mode := range []string{"idle", "busy", "session", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			var revoked atomic.Bool
			backend, app := net.Pipe()
			defer app.Close()
			app.SetDeadline(time.Now().Add(4 * time.Second))
			c := &recordingConnector{backend: backend}
			g := gatewayFixture(t, c, &revoked, false)
			client := gatewayOpen(t, g, "worker", "BM1 grant web\nhello")
			if line, err := bufio.NewReader(client).ReadString('\n'); err != nil || line != "OK\n" {
				t.Fatal(line, err)
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(app, buf); err != nil || string(buf) != "hello" {
				t.Fatal("pipelined input", err)
			}
			if mode == "busy" {
				go func() {
					for {
						if _, err := app.Write(buf); err != nil {
							return
						}
					}
				}()
			}
			switch mode {
			case "session":
				c.session.Add(1)
			case "shutdown":
				g.Close()
			default:
				revoked.Store(true)
			}
			if _, err := io.Copy(io.Discard, client); err != nil {
				t.Fatal("client still open", err)
			}
			if _, err := io.Copy(io.Discard, app); err != nil {
				t.Fatal("backend still open", err)
			}
		})
	}
}
