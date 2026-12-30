package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var errAppConfig = errors.New("invalid or unauthorized app configuration")

// The publisher renames the signature and record separately. Allow one
// bounded retry across that window, always verifying the complete pair.
func verifiedRecord(mesh, dir, path string) ([]byte, error) {
	data, err := verifyCopy(mesh, dir, path)
	if errors.Is(err, errAppConfig) {
		return verifyCopy(mesh, dir, path)
	}
	return data, err
}

// Verify a private copy so a concurrent refresh cannot replace verified bytes.
func verifyCopy(mesh, dir, path string) ([]byte, error) {
	data, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	sig, e := os.ReadFile(path + ".sig")
	if e != nil {
		return nil, e
	}
	tmp, e := os.MkdirTemp("", "mesh-record-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(tmp)
	file := filepath.Join(tmp, "record")
	if e = os.WriteFile(file, data, 0600); e != nil {
		return nil, e
	}
	if e = os.WriteFile(file+".sig", sig, 0600); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, mesh, "app-verify", dir, file).Run() != nil {
		return nil, errAppConfig
	}
	return data, nil
}
func ownID(mesh, dir string) (string, error) {
	out, e := exec.Command(mesh, "app-id", dir).Output()
	id := strings.TrimSpace(string(out))
	if _, err := hex.DecodeString(id); e != nil || err != nil || len(id) != 64 {
		return "", errAppConfig
	}
	return id, nil
}

// The Mac build registers a local resolver and stream listener. It consumes
// exactly the same verified profile and dialer as the SOCKS listener.
var nativeApps func(context.Context, string, string, []byte, dialFunc) error

func workerPin(data []byte, id string) (string, error) {
	var profile struct{ Peer, GatewayID string }
	if json.Unmarshal(data, &profile) != nil || profile.Peer != id || !appIdentity(id) || !appIdentity(profile.GatewayID) || profile.GatewayID == id {
		return "", errAppConfig
	}
	return "workerfd:3:" + profile.GatewayID, nil
}

func workerDial(ctx context.Context, mesh, dir string, data []byte, n *network) (dialFunc, error) {
	dial, err := appDialer(data, n)
	if err == nil && nativeApps != nil {
		err = nativeApps(ctx, mesh, dir, data, dial)
	}
	return dial, err
}
func binding(s ApprovedService) SSHConfig {
	return SSHConfig{Mode: s.Connector, Environment: s.Environment, Revision: s.Revision, Resolver: s.Resolver, Address: s.Address, HostKey: s.HostKey, User: s.User, Region: s.Region, Target: s.Target, Profile: s.Profile}
}

type appPeer struct {
	*network
	ctx        context.Context
	generation uint64
	probeUntil time.Time
	packets    net.Conn
	listener   net.Listener
	cancel     context.CancelFunc
}

func (p *appPeer) close() { p.cancel(); p.listener.Close(); p.packets.Close(); p.network.Close() }
func attachPeer(parent context.Context, conn net.Conn, id [32]byte, generation uint64, ip, ip6 netip.Addr, port uint16, g *Gateway) (*appPeer, error) {
	local, file, e := socketPair()
	if e != nil {
		return nil, e
	}
	packets, e := net.FileConn(file)
	file.Close()
	if e != nil {
		local.Close()
		return nil, e
	}
	n, e := newNetwork(ip, ip6, local)
	if e != nil {
		local.Close()
		packets.Close()
		return nil, e
	}
	l, e := gonet.ListenTCP(n.stack, tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFrom16(ip6.As16()), Port: port}, ipv6.ProtocolNumber)
	if e != nil {
		n.Close()
		packets.Close()
		return nil, e
	}
	ctx, cancel := context.WithCancel(parent)
	go func() {
		defer cancel()
		var b [65535 + appHeader]byte
		copy(b[:], id[:])
		binary.LittleEndian.PutUint64(b[32:], generation)
		for {
			size, e := packets.Read(b[appHeader:])
			if e != nil || ctx.Err() != nil {
				return
			}
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			if _, e = conn.Write(b[:appHeader+size]); e != nil {
				return
			}
		}
	}()
	go func() {
		defer cancel()
		peer := hex.EncodeToString(id[:])
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go g.ServeConn(ctx, peer, c)
		}
	}()
	go func() {
		select {
		case <-n.failed:
			cancel()
		case <-ctx.Done():
		}
	}()
	return &appPeer{network: n, ctx: ctx, generation: generation, packets: packets, listener: l, cancel: cancel}, nil
}
func runGateway(mesh, dir, path, local, key string, port uint16, conn net.Conn, ip, ip6 netip.Addr, exited chan error) error {
	own, e := ownID(mesh, dir)
	if e != nil {
		return e
	}
	a := &appAuthority{own: own, state: filepath.Join(dir, "app-generation")}
	if e = a.refresh(mesh, dir, path, local); e != nil {
		return e
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cfg := binding(a.snapshot.Services[0])
	for _, s := range a.snapshot.Services {
		if binding(s) != cfg {
			return errAppConfig
		}
	}
	var connector Connector
	switch cfg.Mode {
	case "", "native":
		connector = NewNativeConnector()
	case "ssh", "ssh-ssm":
		cfg.IdentityFile = key
		connector, e = NewRenewingSSH(ctx, cfg)
		if e != nil {
			return e
		}
	default:
		return errAppConfig
	}
	g := NewGateway(connector, a.authorize, checkAnswers(mesh))
	g.observe = a.observer(mesh, dir)
	defer g.Close()
	peers := newAppPeers(ctx, conn, ip, ip6, port, g, func(id string) bool { return hasGrant(a, id) })
	defer peers.close()
	var b [65535 + appHeader]byte
	next := time.Now().Add(time.Second)
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-exited:
			exited <- e
			return errors.New("gateway engine exited")
		default:
		}
		if !time.Now().Before(next) {
			if e = a.refresh(mesh, dir, path, local); e != nil {
				return e
			}
			peers.prune()
			next = time.Now().Add(time.Second)
		}
		conn.SetReadDeadline(next)
		size, e := conn.Read(b[:])
		if errors.Is(e, os.ErrDeadlineExceeded) {
			continue
		}
		if e != nil {
			return e
		}
		if err := peers.receive(b[:size]); err != nil {
			return err
		}
	}
}
func hasGrant(a *appAuthority, peer string) bool {
	for _, grant := range a.snapshot.Grants {
		if grant.Peer == peer {
			if _, _, e := a.authorize(peer, grant.ID, grant.Service); e == nil {
				return true
			}
		}
	}
	return false
}
