package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func pair(t *testing.T) (*network, *network) {
	t.Helper()
	a, b, err := socketPair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.FileConn(b)
	b.Close()
	if err != nil {
		t.Fatal(err)
	}
	left, err := newNetwork(netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd12::2"), a)
	if err != nil {
		t.Fatal(err)
	}
	right, err := newNetwork(netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("fd12::3"), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(left.Close)
	t.Cleanup(right.Close)
	return left, right
}
func TestTCPAndSOCKSOverDatagrams(t *testing.T) {
	six := netip.MustParseAddr("fd12::3").As16()
	t.Run("IPv4", func(t *testing.T) { echoOverSOCKS(t, ipv4.ProtocolNumber, []byte{1, 10, 77, 0, 3}) })
	t.Run("IPv6", func(t *testing.T) { echoOverSOCKS(t, ipv6.ProtocolNumber, append([]byte{4}, six[:]...)) })
	t.Run("IPv6 as text", func(t *testing.T) {
		echoOverSOCKS(t, ipv6.ProtocolNumber, append([]byte{3, 7}, "fd12::3"...))
	})
}
func echoOverSOCKS(t *testing.T, protocol tcpip.NetworkProtocolNumber, target []byte) {
	a, b := pair(t)
	listener, err := gonet.ListenTCP(b.stack, tcpip.FullAddress{NIC: nic, Port: 8080}, protocol)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		c, e := listener.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	listener2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener2.Close()
	go func() {
		c, e := listener2.Accept()
		if e == nil {
			socks(c, a.dial)
		}
	}()
	c, err := net.DialTimeout("tcp", listener2.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte{5, 1, 0})
	r := make([]byte, 2)
	if _, err = io.ReadFull(c, r); err != nil || r[1] != 0 {
		t.Fatalf("method %v %v", r, err)
	}
	c.Write(append(append([]byte{5, 1, 0}, target...), 0x1f, 0x90))
	response := make([]byte, 10)
	if _, err = io.ReadFull(c, response); err != nil || response[1] != 0 {
		t.Fatalf("connect %v %v", response, err)
	}
	if _, err = c.Write([]byte("actual TCP transfer\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "actual TCP transfer\n" {
		t.Fatalf("echo %q %v", line, err)
	}
}
func TestMeshDNSOverDatagrams(t *testing.T) {
	four, six := netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("fd12::3")
	outside := netip.MustParseAddr("2001:db8::1")
	t.Run("a device", func(t *testing.T) { resolveOverMesh(t, []netip.Addr{four, six}, "fd12::3") })
	t.Run("IPv4 only", func(t *testing.T) { resolveOverMesh(t, []netip.Addr{four}, "10.77.0.3") })
	t.Run("outside the mesh", func(t *testing.T) { resolveOverMesh(t, []netip.Addr{outside, four}, "10.77.0.3") })
}
func resolveOverMesh(t *testing.T, records []netip.Addr, want string) {
	a, b := pair(t)
	dns := tcpip.AddrFrom4([4]byte{10, 77, 255, 253})
	if err := b.stack.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: dns, PrefixLen: 32}}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s, err := gonet.DialUDP(b.stack, &tcpip.FullAddress{NIC: nic, Addr: dns, Port: 53}, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() {
		q := make([]byte, 512)
		for {
			n, from, e := s.ReadFrom(q)
			if e != nil {
				return
			}
			query := q[:n] // Retain the single DNS question and omit any optional additional record.
			end := 12
			for end < len(query) && query[end] != 0 {
				end += int(query[end]) + 1
			}
			end += 5
			if end > len(query) {
				return
			}
			kind := query[end-3] // 1 asks for IPv4, 28 for IPv6.
			out := append([]byte(nil), query[:end]...)
			answers := 0
			for _, ip := range records {
				if ip.Is4() != (kind == 1) {
					continue
				}
				answers++
				out = append(out, 0xc0, 0x0c, 0, kind, 0, 1, 0, 0, 0, 5, 0, byte(ip.BitLen()/8))
				out = append(out, ip.AsSlice()...)
			}
			binary.BigEndian.PutUint16(out[2:4], 0x8180)
			binary.BigEndian.PutUint16(out[6:8], uint16(answers))
			binary.BigEndian.PutUint16(out[10:12], 0)
			s.WriteTo(out, from)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ip, err := a.resolve(ctx, "web.home.mesh")
	if err != nil || ip.String() != want {
		t.Fatalf("resolve: %v %v", ip, err)
	}
}
func TestLoopbackAndSOCKSRejections(t *testing.T) {
	if l, err := loopback("0.0.0.0:0"); err == nil {
		l.Close()
		t.Fatal("accepted non-loopback listener")
	}
	a, b := net.Pipe()
	defer a.Close()
	go socks(b, func(context.Context, string, uint16) (net.Conn, error) { t.Error("unexpected dial"); return nil, nil })
	a.SetDeadline(time.Now().Add(time.Second))
	a.Write([]byte{5, 1, 2})
	got := make([]byte, 2)
	if _, err := io.ReadFull(a, got); err != nil || got[1] != 255 {
		t.Fatalf("method rejection %v %v", got, err)
	}
}

func TestWaitAddressReportsChildExit(t *testing.T) {
	exited := make(chan error, 1)
	exited <- io.EOF
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, _, err := waitAddress(ctx, "/missing-mesh-executable", t.TempDir(), exited); err == nil {
		t.Fatal("expected child exit error")
	}
	select {
	case <-exited:
	default:
		t.Fatal("child exit was not retained for cleanup")
	}
}
