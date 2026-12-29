package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"time"
)

type gatewayStream struct {
	peer, grant, service, revision string
}

// Gateway owns a single connector binding. Authorization returns the earliest
// applicable deadline, including the current signed freshness lease.
type Gateway struct {
	observe   func(peer, grant, service string, allowed bool)
	connector Connector
	authorize func(peer, grant, service string) (ApprovedService, time.Time, error)
	check     func(ApprovedService, DNSAnswers) (netip.Addr, error)
	mu        sync.Mutex
	streams   map[*gatewayStream]context.CancelFunc
	closed    bool
	wg        sync.WaitGroup
	once      sync.Once
	closeErr  error
}

func NewGateway(c Connector, authorize func(peer, grant, service string) (ApprovedService, time.Time, error), check func(ApprovedService, DNSAnswers) (netip.Addr, error)) *Gateway {
	return &Gateway{connector: c, authorize: authorize, check: check, streams: make(map[*gatewayStream]context.CancelFunc)}
}

func (g *Gateway) Close() error {
	g.once.Do(func() {
		g.mu.Lock()
		g.closed = true
		for _, cancel := range g.streams {
			cancel()
		}
		g.mu.Unlock()
		g.closeErr = g.connector.Close()
		g.wg.Wait()
	})
	return g.closeErr
}

func (g *Gateway) register(key *gatewayStream, cancel context.CancelFunc) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || len(g.streams) >= 1024 || key.peer == "" {
		return false
	}
	total, pending := 0, 0
	for k := range g.streams {
		if k.peer == key.peer {
			total++
			if k.revision == "" {
				pending++
			}
		}
	}
	if total >= 64 || pending >= 8 {
		return false
	}
	g.streams[key] = cancel
	g.wg.Add(1)
	return true
}

// Revoke cancels matching opens and relays. Empty selectors match every value.
func (g *Gateway) Revoke(peer, grant, service, revision string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, cancel := range g.streams {
		if (peer == "" || peer == k.peer) && (grant == "" || grant == k.grant) && (service == "" || service == k.service) && (revision == "" || revision == k.revision || k.revision == "") {
			cancel()
		}
	}
}

func (g *Gateway) session() uint64 {
	if s, ok := g.connector.(interface{ Session() uint64 }); ok {
		return s.Session()
	}
	return 1
}

func gatewayID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func denyOpen(c net.Conn) {
	c.SetWriteDeadline(time.Now().Add(time.Second))
	io.WriteString(c, "DENIED\n")
}

// ServeConn receives peer exclusively from the authenticated engine channel.
// The open frame cannot identify a device or supply a network destination.
func (g *Gateway) ServeConn(parent context.Context, peer string, conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	key := &gatewayStream{peer: peer}
	if !g.register(key, cancel) {
		denyOpen(conn)
		return
	}
	defer func() {
		cancel()
		conn.Close()
		g.mu.Lock()
		delete(g.streams, key)
		g.mu.Unlock()
		g.wg.Done()
	}()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(conn, 256)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		denyOpen(conn)
		return
	}
	fields := strings.Split(string(line[:len(line)-1]), " ")
	if len(fields) != 3 || fields[0] != "BM1" || !gatewayID(fields[1]) || !gatewayID(fields[2]) {
		denyOpen(conn)
		return
	}
	grant, id := fields[1], fields[2]
	g.mu.Lock()
	key.grant, key.service = grant, id
	g.mu.Unlock()
	session := g.session()
	s, until, err := g.authorize(peer, grant, id)
	if err != nil && g.observe != nil && ctx.Err() == nil {
		g.observe(peer, grant, id, false)
	}
	if err != nil || s.ID != id || s.Revision == "" || s.Port == 0 || session == 0 || !time.Now().Before(until) || ctx.Err() != nil {
		denyOpen(conn)
		return
	}
	valid := func() time.Time {
		current, deadline, err := g.authorize(peer, grant, id)
		if err != nil || !reflect.DeepEqual(s, current) || g.session() != session || ctx.Err() != nil {
			return time.Time{}
		}
		return deadline
	}
	// Keep the expiry timer independent of the authorization lookup. Even a
	// stalled policy refresh must let the old lease expire.
	expire := time.AfterFunc(time.Until(until), cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer expire.Stop()
		poll := time.NewTicker(time.Second)
		defer poll.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
				next := valid()
				if !time.Now().Before(until) || !time.Now().Before(next) || !expire.Reset(time.Until(next)) {
					cancel()
					return
				}
				until = next
			}
		}
	}()
	defer func() { cancel(); <-done }()
	opening, finish := context.WithTimeout(ctx, 10*time.Second)
	defer finish()
	answers, err := g.connector.Resolve(opening, s)
	if err != nil {
		denyOpen(conn)
		return
	}
	address, err := g.check(s, answers)
	if err != nil || !address.Is4() || !time.Now().Before(valid()) || opening.Err() != nil {
		denyOpen(conn)
		return
	}
	upstream, err := g.connector.Dial(opening, CheckedTarget{Service: s, Address: address, Session: session})
	if err != nil {
		denyOpen(conn)
		return
	}
	defer upstream.Close()
	if !time.Now().Before(valid()) || opening.Err() != nil {
		denyOpen(conn)
		return
	}
	finish()
	g.mu.Lock()
	key.revision = s.Revision
	g.mu.Unlock()
	closeUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
	defer closeUpstream()
	if _, err := io.WriteString(conn, "OK\n"); err != nil {
		return
	}
	if g.observe != nil {
		g.observe(peer, grant, id, true)
	}
	conn.SetDeadline(time.Time{})
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, err := io.Copy(upstream, reader)
		if half, ok := upstream.(interface{ CloseWrite() error }); ok && err == nil && half.CloseWrite() == nil {
			return
		}
		cancel()
	}()
	io.Copy(conn, upstream)
	cancel()
	<-copied
}
