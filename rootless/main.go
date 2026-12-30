package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nic = 1

type network struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	conn   net.Conn
	cancel context.CancelFunc
	dns    netip.Addr
	failed chan error
}

// newNetwork joins the mesh as ip6. ip is this device's IPv4 stand-in, which also names the resolver.
func newNetwork(ip, ip6 netip.Addr, conn net.Conn) (*network, error) {
	if !ip.Is4() || !ip6.Is6() || ip6.Is4In6() {
		return nil, errors.New("a mesh device needs an IPv4 and an IPv6 address")
	}
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	link := channel.New(1024, 1280, "")
	if err := s.CreateNIC(nic, link); err != nil {
		return nil, fmt.Errorf("create NIC: %s", err)
	}
	for _, own := range []netip.Addr{ip, ip6} {
		addr, protocol := endpoint(own, 0)
		if err := s.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: protocol, AddressWithPrefix: addr.Addr.WithPrefix()}, stack.AddressProperties{}); err != nil {
			return nil, fmt.Errorf("add address: %s", err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}, {Destination: header.IPv6EmptySubnet, NIC: nic}})
	d := ip.As4()
	d[2] = 255
	d[3] = 253
	ctx, cancel := context.WithCancel(context.Background())
	n := &network{stack: s, link: link, conn: conn, cancel: cancel, dns: netip.AddrFrom4(d), failed: make(chan error, 1)}
	fail := func(err error) {
		select {
		case n.failed <- err:
		default:
		}
	}
	go func() {
		defer cancel()
		b := make([]byte, 65535)
		for {
			size, err := conn.Read(b)
			if errors.Is(err, syscall.ENOBUFS) {
				time.Sleep(time.Millisecond)
				continue
			}
			if err != nil {
				fail(fmt.Errorf("mesh packet read: %w", err))
				return
			}
			var protocol tcpip.NetworkProtocolNumber
			switch {
			case size >= header.IPv4MinimumSize && b[0]>>4 == 4:
				protocol = ipv4.ProtocolNumber
			case size >= header.IPv6MinimumSize && b[0]>>4 == 6:
				protocol = ipv6.ProtocolNumber
			default:
				continue
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[:size])})
			link.InjectInbound(protocol, p)
			p.DecRef()
		}
	}()
	go func() {
		defer cancel()
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			_, err := conn.Write(view.AsSlice())
			if errors.Is(err, syscall.ENOBUFS) {
				// A full Unix datagram queue can recover as soon as the peer reads.
				// Retry once, then let the transport handle a dropped packet.
				time.Sleep(time.Millisecond)
				_, err = conn.Write(view.AsSlice())
			}
			view.Release()
			p.DecRef()
			if err != nil && !errors.Is(err, syscall.ENOBUFS) {
				fail(fmt.Errorf("mesh packet write: %w", err))
				return
			}
		}
	}()
	return n, nil
}
func (n *network) Close() { n.cancel(); n.conn.Close(); n.link.Close(); n.stack.Close() }
func endpoint(ip netip.Addr, port uint16) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	ip = ip.Unmap()
	if ip.Is4() {
		return tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFrom4(ip.As4()), Port: port}, ipv4.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFrom16(ip.As16()), Port: port}, ipv6.ProtocolNumber
}
func (n *network) dialIP(ctx context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
	addr, protocol := endpoint(ip, port)
	return gonet.DialContextTCP(ctx, n.stack, addr, protocol)
}

// resolve asks the mesh resolver. Devices have an IPv6 address. Hosts reached through an exit or a gateway
// have only IPv4, so any IPv6 address outside the mesh is skipped.
func (n *network) resolve(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return netip.Addr{}, errors.New("an address with a zone is not in the mesh")
		}
		return ip.Unmap(), nil
	}
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if strings.HasPrefix(network, "tcp") {
			return n.dialIP(ctx, n.dns, 53)
		}
		addr, protocol := endpoint(n.dns, 53)
		return gonet.DialUDP(n.stack, nil, &addr, protocol)
	}}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ip.Is6() && ip.As16()[0] == 0xfd {
			return ip, nil
		}
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	return netip.Addr{}, errors.New("no usable address")
}
func (n *network) dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ip, err := n.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	return n.dialIP(ctx, ip, port)
}

type dialFunc func(context.Context, string, uint16) (net.Conn, error)

func socks(c net.Conn, dial dialFunc) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 5 {
		return
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	found := false
	for _, m := range methods {
		if m == 0 {
			found = true
		}
	}
	if !found {
		c.Write([]byte{5, 255})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if req[0] != 5 || req[2] != 0 {
		return
	}
	if req[1] != 1 {
		reply(c, 7)
		return
	}
	var host string
	switch req[3] {
	case 1:
		a := make([]byte, 4)
		if _, err := io.ReadFull(c, a); err != nil {
			return
		}
		host = net.IP(a).String()
	case 3:
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil || b[0] == 0 {
			return
		}
		a := make([]byte, int(b[0]))
		if _, err := io.ReadFull(c, a); err != nil {
			return
		}
		host = string(a)
	case 4:
		a := make([]byte, 16)
		if _, err := io.ReadFull(c, a); err != nil {
			return
		}
		host = netip.AddrFrom16([16]byte(a)).String()
	default:
		reply(c, 8)
		return
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(c, p); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(p)
	if port == 0 {
		reply(c, 1)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	remote, err := dial(ctx, host, port)
	if err != nil {
		reply(c, 5)
		return
	}
	defer remote.Close()
	if err = reply(c, 0); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	done := make(chan struct{}, 1)
	go func() {
		io.Copy(remote, c)
		if w, ok := remote.(interface{ CloseWrite() error }); ok {
			w.CloseWrite()
		}
		done <- struct{}{}
	}()
	io.Copy(c, remote)
	if w, ok := c.(interface{ CloseWrite() error }); ok {
		w.CloseWrite()
	}
	<-done
}
func reply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
func loopback(address string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("listen address must be a loopback IP")
	}
	return net.Listen("tcp", address)
}
func socketPair() (net.Conn, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, nil, err
	}
	if runtime.GOOS == "darwin" {
		// The default 4 KiB queue holds just three full mesh packets.
		// Keep the system default if local limits prevent enlargement.
		for _, fd := range fds {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 256<<10)
		}
	}
	a := os.NewFile(uintptr(fds[0]), "userspace")
	b := os.NewFile(uintptr(fds[1]), "mesh")
	conn, err := net.FileConn(a)
	a.Close()
	if err != nil {
		b.Close()
		return nil, nil, err
	}
	return conn, b, nil
}
func waitAddress(ctx context.Context, mesh, dir string, exited chan error) (ip, ip6 netip.Addr, err error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		cmd := exec.CommandContext(ctx, mesh, "status", dir, "json")
		out, err := cmd.Output()
		if err == nil {
			var status struct {
				Address  string `json:"address"`
				Address6 string `json:"address6"`
			}
			if json.Unmarshal(out, &status) == nil {
				ip, e := netip.ParseAddr(status.Address)
				ip6, e6 := netip.ParseAddr(status.Address6)
				if e == nil && e6 == nil {
					return ip, ip6, nil
				}
			}
		}
		select {
		case err := <-exited:
			exited <- err
			return ip, ip6, fmt.Errorf("mesh exited: %v", err)
		case <-ctx.Done():
			return ip, ip6, fmt.Errorf("waiting for mesh status: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}
func run() error {
	mesh := flag.String("mesh", "mesh", "path to mesh executable")
	dir := flag.String("dir", "", "mesh device directory")
	server := flag.String("server", "", "mesh server host:port")
	listen := flag.String("listen", "127.0.0.1:1080", "SOCKS5 loopback address")
	apps := flag.String("apps", "", "signed worker profile")
	gateway := flag.String("gateway", "", "signed gateway snapshot")
	consent := flag.String("consent", "", "local approved services")
	key := flag.String("identity-file", "", "gateway SSH key path")
	port := flag.Uint("listener", 8443, "gateway mesh TCP port")
	var forwards listFlag
	flag.Var(&forwards, "forward", "loopback-address=mesh-host:port (repeatable)")
	flag.Parse()
	if *dir == "" || *server == "" {
		return errors.New("-dir and -server are required")
	}
	if _, _, err := net.SplitHostPort(*server); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	if (*gateway != "" || *apps != "") && len(forwards) != 0 {
		return errAppConfig
	}
	var listener net.Listener
	var err error
	mode := "fd:3"
	if *gateway != "" {
		if *apps != "" || *consent == "" || *port == 0 || *port > 65535 {
			return errAppConfig
		}
		mode = "appfd:3"
	} else {
		listener, err = loopback(*listen)
		if err != nil {
			return fmt.Errorf("SOCKS listener: %w", err)
		}
		defer listener.Close()
	}
	type forward struct {
		listener net.Listener
		host     string
		port     uint16
	}
	var fs []forward
	for _, spec := range forwards {
		parts := strings.SplitN(spec, "=", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid forward %q", spec)
		}
		host, p, e := net.SplitHostPort(parts[1])
		if e != nil {
			return e
		}
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 {
			return fmt.Errorf("invalid port %q", p)
		}
		l, e := loopback(parts[0])
		if e != nil {
			return e
		}
		defer l.Close()
		fs = append(fs, forward{l, host, uint16(n)})
	}
	var profile []byte
	if *apps != "" {
		profile, err = verifiedRecord(*mesh, *dir, *apps)
		if err != nil {
			return err
		}
		id, e := ownID(*mesh, *dir)
		if e != nil {
			return e
		}
		mode, err = workerPin(profile, id)
		if err != nil {
			return err
		}
	}
	conn, child, err := socketPair()
	if err != nil {
		return err
	}
	defer conn.Close()
	cmd := exec.Command(*mesh, "up", *dir, *server, mode)
	cmd.ExtraFiles = []*os.File{child}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		child.Close()
		return err
	}
	child.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() { cmd.Process.Kill(); <-exited }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	ip, ip6, err := waitAddress(ctx, *mesh, *dir, exited)
	cancel()
	if err != nil {
		return err
	}
	if *gateway != "" {
		return runGateway(*mesh, *dir, *gateway, *consent, *key, uint16(*port), conn, ip, ip6, exited)
	}
	n, err := newNetwork(ip, ip6, conn)
	if err != nil {
		return err
	}
	defer n.Close()
	dial := n.dial
	if *apps != "" {
		appContext, stopApps := context.WithCancel(context.Background())
		defer stopApps()
		dial, err = workerDial(appContext, *mesh, *dir, profile, n)
		if err != nil {
			return err
		}
	}
	log.Printf("SOCKS5 listening on %s (mesh %s)", listener.Addr(), ip6)
	for _, f := range fs {
		go func(f forward) {
			for {
				c, e := f.listener.Accept()
				if e != nil {
					return
				}
				go func() {
					defer c.Close()
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					remote, e := n.dial(ctx, f.host, f.port)
					if e != nil {
						log.Printf("forward: %v", e)
						return
					}
					defer remote.Close()
					done := make(chan struct{}, 1)
					go func() {
						io.Copy(remote, c)
						if w, ok := remote.(interface{ CloseWrite() error }); ok {
							w.CloseWrite()
						}
						done <- struct{}{}
					}()
					io.Copy(c, remote)
					if w, ok := c.(interface{ CloseWrite() error }); ok {
						w.CloseWrite()
					}
					<-done
				}()
			}
		}(f)
	}
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go socks(c, dial)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case <-sig:
		return nil
	case err := <-n.failed:
		return err
	case err := <-exited:
		exited <- err
		if err == nil {
			return errors.New("mesh exited")
		}
		return fmt.Errorf("mesh exited: %w", err)
	}
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
