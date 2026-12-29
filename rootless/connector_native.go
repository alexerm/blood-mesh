package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
)

type nativeConnector struct {
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	streams map[*nativeStream]struct{}
}

func NewNativeConnector() Connector {
	ctx, cancel := context.WithCancel(context.Background())
	return &nativeConnector{ctx: ctx, cancel: cancel, streams: make(map[*nativeStream]struct{})}
}

func (c *nativeConnector) Health(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return c.ctx.Err()
}

func (c *nativeConnector) Resolve(ctx context.Context, s ApprovedService) (DNSAnswers, error) {
	if err := c.Health(ctx); err != nil {
		return DNSAnswers{}, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	return resolveTCP(ctx, s, (&net.Dialer{}).DialContext)
}

type nativeStream struct {
	*net.TCPConn
	owner *nativeConnector
}

func (s *nativeStream) Close() error {
	s.owner.mu.Lock()
	delete(s.owner.streams, s)
	s.owner.mu.Unlock()
	return s.TCPConn.Close()
}

func (c *nativeConnector) Dial(ctx context.Context, t CheckedTarget) (net.Conn, error) {
	if err := c.Health(ctx); err != nil {
		return nil, err
	}
	if t.Session != 1 || !t.Address.Is4() || t.Service.Port == 0 {
		return nil, errors.New("invalid native target")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", netip.AddrPortFrom(t.Address, t.Service.Port).String())
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Health(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	s := &nativeStream{TCPConn: conn.(*net.TCPConn), owner: c}
	c.streams[s] = struct{}{}
	return s, nil
}

func (c *nativeConnector) Close() error {
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	for s := range c.streams {
		s.TCPConn.Close()
		delete(c.streams, s)
	}
	return nil
}

var errDNSAnswer = errors.New("invalid private DNS answer")

// resolveTCP always sends the query to a numeric resolver through the selected
// transport. Fresh lookups on every open also cover zero-TTL answers.
func resolveTCP(ctx context.Context, s ApprovedService, dial func(context.Context, string, string) (net.Conn, error)) (DNSAnswers, error) {
	resolver, err := netip.ParseAddrPort(s.Resolver)
	if err != nil {
		ip, e := netip.ParseAddr(s.Resolver)
		if e != nil {
			return DNSAnswers{}, errors.New("private resolver requires a numeric address")
		}
		resolver = netip.AddrPortFrom(ip, 53)
	}
	if !resolver.Addr().Is4() || resolver.Port() == 0 {
		return DNSAnswers{}, errors.New("invalid IPv4 resolver")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	name := strings.ToLower(strings.TrimSuffix(s.Host, "."))
	seen := map[string]bool{name: true}
	result := DNSAnswers{TTL: time.Duration(1<<32) * time.Second}
	for {
		records, err := privateQuery(ctx, name, resolver.String(), dial)
		if err != nil {
			return DNSAnswers{}, err
		}
		byName := make(map[string][]dns.Resource)
		for _, rr := range records {
			if rr.Header.Class != dns.ClassINET {
				return DNSAnswers{}, errDNSAnswer
			}
			owner := strings.TrimSuffix(strings.ToLower(rr.Header.Name.String()), ".")
			byName[owner] = append(byName[owner], rr)
			result.TTL = min(result.TTL, time.Duration(rr.Header.TTL)*time.Second)
		}
		for {
			set := byName[name]
			if len(set) == 0 {
				return DNSAnswers{}, errDNSAnswer
			}
			delete(byName, name)
			for _, rr := range set {
				switch v := rr.Body.(type) {
				case *dns.AResource:
					result.Addresses = append(result.Addresses, netip.AddrFrom4(v.A))
				case *dns.CNAMEResource:
					name = strings.TrimSuffix(strings.ToLower(v.CNAME.String()), ".")
					if len(set) != 1 || seen[name] || len(result.Aliases) >= 8 || !slices.Contains(s.Aliases, name) {
						return DNSAnswers{}, errDNSAnswer
					}
					seen[name] = true
					result.Aliases = append(result.Aliases, name)
				default:
					return DNSAnswers{}, errDNSAnswer
				}
			}
			if len(result.Addresses) > 0 {
				if len(byName) > 0 {
					return DNSAnswers{}, errDNSAnswer
				}
				return result, nil
			}
			if len(byName) == 0 {
				break
			}
		}
	}
}

func privateQuery(ctx context.Context, name, addr string, dial func(context.Context, string, string) (net.Conn, error)) ([]dns.Resource, error) {
	if name == "" {
		return nil, errDNSAnswer
	}
	qname, err := dns.NewName(name + ".")
	if err != nil {
		return nil, errDNSAnswer
	}
	var id [2]byte
	rand.Read(id[:])
	q := dns.Question{Name: qname, Type: dns.TypeA, Class: dns.ClassINET}
	msg := dns.Message{Header: dns.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dns.Question{q}}
	b, err := msg.Pack()
	if err != nil {
		return nil, errDNSAnswer
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	if n, err := conn.Write(frame); err != nil {
		return nil, err
	} else if n != len(frame) {
		return nil, io.ErrShortWrite
	}
	var size uint16
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	var reply dns.Message
	if reply.Unpack(payload) != nil || reply.ID != msg.ID || !reply.Response || reply.OpCode != 0 || reply.Truncated || reply.RCode != dns.RCodeSuccess || len(reply.Questions) != 1 || reply.Questions[0] != q {
		return nil, errDNSAnswer
	}
	return reply.Answers, nil
}
