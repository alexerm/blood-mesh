package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"time"
)

// appfd is a private ordered datagram socket. A header alone retires a
// session. Replies carry the same header so the engine can reject late sends.
const appHeader = 32 + 8

type appPeers struct {
	ctx     context.Context
	conn    net.Conn
	ip, ip6 netip.Addr
	port    uint16
	gateway *Gateway
	granted func(string) bool
	active  map[[32]byte]*appPeer
	retired map[[32]byte]uint64
}

func newAppPeers(ctx context.Context, conn net.Conn, ip, ip6 netip.Addr, port uint16, g *Gateway, granted func(string) bool) *appPeers {
	return &appPeers{ctx, conn, ip, ip6, port, g, granted, make(map[[32]byte]*appPeer), make(map[[32]byte]uint64)}
}

func (p *appPeers) close() {
	for id, peer := range p.active {
		peer.close()
		delete(p.active, id)
	}
}

func (p *appPeers) prune() {
	for id, peer := range p.active {
		allowed := p.granted(hex.EncodeToString(id[:]))
		if peer.ctx.Err() != nil || (!allowed && !time.Now().Before(peer.probeUntil)) {
			peer.close()
			delete(p.active, id)
		} else if allowed {
			peer.probeUntil = time.Time{}
		}
	}
}

func (p *appPeers) receive(frame []byte) error {
	if len(frame) != appHeader && len(frame) < appHeader+40 {
		return nil
	}
	id := [32]byte(frame[:32])
	generation := binary.LittleEndian.Uint64(frame[32:])
	peer := p.active[id]
	if generation <= p.retired[id] || peer != nil && generation < peer.generation {
		return nil
	}
	if peer != nil && (generation != peer.generation || len(frame) == appHeader || peer.ctx.Err() != nil) {
		peer.close()
		delete(p.active, id)
		peer = nil
	}
	if len(frame) == appHeader {
		// The engine serializes evictions and traffic. Bound the additional
		// duplicate guard independently of the number of short-lived workers.
		if len(p.retired) >= 1024 {
			clear(p.retired)
		}
		p.retired[id] = generation
		return nil
	}
	if peer == nil {
		if len(p.active) >= 256 {
			return nil
		}
		probe := !p.granted(hex.EncodeToString(id[:]))
		if probe {
			// Allow a denial to reach the policy check during enrollment.
			count := 0
			for _, other := range p.active {
				if !other.probeUntil.IsZero() {
					count++
				}
			}
			if count >= 8 {
				return nil
			}
		}
		var err error
		peer, err = attachPeer(p.ctx, p.conn, id, generation, p.ip, p.ip6, p.port, p.gateway)
		if err != nil {
			return err
		}
		if probe {
			peer.probeUntil = time.Now().Add(10 * time.Second)
		}
		p.active[id] = peer
	}
	peer.packets.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := peer.packets.Write(frame[appHeader:]); err != nil {
		peer.close()
		delete(p.active, id)
	}
	return nil
}
