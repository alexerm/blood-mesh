package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
)

func dnsFixture(t *testing.T, response func(*dns.Message)) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			func() {
				defer c.Close()
				var n uint16
				if binary.Read(c, binary.BigEndian, &n) != nil {
					return
				}
				b := make([]byte, n)
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				var m dns.Message
				if err := m.Unpack(b); err != nil {
					return
				}
				m.Response = true
				response(&m)
				out, err := m.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(out))))
				c.Write(out)
			}()
		}
	}()
	return l.Addr().String()
}

func fixtureRR(name string, ttl uint32, body dns.ResourceBody) dns.Resource {
	return dns.Resource{Header: dns.ResourceHeader{Name: dns.MustNewName(name + "."), Class: dns.ClassINET, TTL: ttl}, Body: body}
}

func TestNativeConnector(t *testing.T) {
	t.Setenv("PATH", "")
	t.Setenv("AWS_PROFILE", "")
	c := NewNativeConnector()
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s := ApprovedService{Host: "app.test", Aliases: []string{"backend.test"}, Port: uint16(l.Addr().(*net.TCPAddr).Port), Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	s.Resolver = dnsFixture(t, func(m *dns.Message) {
		if m.Questions[0].Name.String() == "app.test." {
			m.Answers = []dns.Resource{fixtureRR("app.test", 5, &dns.CNAMEResource{CNAME: dns.MustNewName("backend.test.")})}
		} else if m.Questions[0].Name.String() == "backend.test." {
			m.Answers = []dns.Resource{fixtureRR("backend.test", 10, &dns.AResource{A: [4]byte{127, 0, 0, 1}})}
		}
	})
	a, err := c.Resolve(ctx, s)
	if err != nil || len(a.Addresses) != 1 || len(a.Aliases) != 1 || a.Aliases[0] != "backend.test" || a.TTL != 5*time.Second {
		t.Fatalf("%+v %v", a, err)
	}
	target := CheckedTarget{Service: s, Address: a.Addresses[0], Session: 1}
	d, err := c.Dial(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	remote, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	target.Session++
	if _, err := c.Dial(ctx, target); err == nil {
		t.Fatal("accepted stale session")
	}
	if err := c.Health(ctx); err != nil {
		t.Fatal(err)
	}
	c.Close()
	remote.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := remote.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected stream closure: %v", err)
	}
	if c.Health(ctx) == nil {
		t.Fatal("closed connector healthy")
	}
	if _, err := c.Resolve(ctx, s); err == nil {
		t.Fatal("closed connector resolved")
	}
}

func TestNativeDNSChecks(t *testing.T) {
	c := NewNativeConnector()
	defer c.Close()
	a := fixtureRR("app.test", 0, &dns.AResource{A: [4]byte{10, 0, 0, 1}})
	for name, change := range map[string]func(*dns.Message){
		"wrongID":     func(m *dns.Message) { m.ID++ },
		"truncated":   func(m *dns.Message) { m.Truncated = true },
		"unrelated":   func(m *dns.Message) { m.Answers[0].Header.Name = dns.MustNewName("else.test.") },
		"mixedFamily": func(m *dns.Message) { m.Answers = append(m.Answers, fixtureRR("app.test", 2, &dns.AAAAResource{})) },
		"alias": func(m *dns.Message) {
			m.Answers = []dns.Resource{fixtureRR("app.test", 2, &dns.CNAMEResource{CNAME: dns.MustNewName("other.test.")})}
		},
		"loop": func(m *dns.Message) {
			m.Answers = []dns.Resource{fixtureRR("app.test", 2, &dns.CNAMEResource{CNAME: dns.MustNewName("app.test.")})}
		},
	} {
		t.Run(name, func(t *testing.T) {
			addr := dnsFixture(t, func(m *dns.Message) { m.Answers = []dns.Resource{a}; change(m) })
			if _, err := c.Resolve(t.Context(), ApprovedService{Host: "app.test", Resolver: addr, Aliases: []string{"app.test"}}); err == nil {
				t.Fatal("accepted invalid answer")
			}
		})
	}
	next := byte(0)
	addr := dnsFixture(t, func(m *dns.Message) {
		next++
		m.Answers = []dns.Resource{a, fixtureRR("app.test", 30, &dns.AResource{A: [4]byte{10, 0, 1, next}})}
	})
	for i := 1; i <= 2; i++ {
		ans, err := c.Resolve(t.Context(), ApprovedService{Host: "app.test", Resolver: addr})
		if err != nil || len(ans.Addresses) != 2 || ans.Addresses[1].As4()[3] != byte(i) || ans.TTL != 0 {
			t.Fatalf("rotation: %+v %v", ans, err)
		}
	}
}

func TestResolveTCPTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	a, b := net.Pipe()
	defer b.Close()
	_, err := resolveTCP(ctx, ApprovedService{Host: "app.test", Resolver: "10.1.1.1"}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "10.1.1.1:53" {
			t.Errorf("unexpected dial %s %s", network, addr)
		}
		return a, nil
	})
	if err == nil || ctx.Err() == nil {
		t.Fatal("DNS did not respect timeout")
	}
}
