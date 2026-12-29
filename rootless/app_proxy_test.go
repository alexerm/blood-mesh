package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const appTestProfile = `{"Subject":"worker","Peer":"abc","Protected":["private.example"],"Apps":[{"Host":"app.private.example","Port":443,"Gateway":"10.12.0.5","Listener":8443,"Service":"web","Grant":"g1","Expiry":4102444800}]}`

func TestAppProxyDeniesBeforeNetworking(t *testing.T) {
	for _, tc := range []struct {
		host string
		port uint16
	}{
		{"127.0.0.1", 443}, {"::1", 443}, {"169.254.169.254", 80}, {"APP.PRIVATE.example.", 80}, {"unknown.private.example", 443}, {"private.example", 443}, {"app.private.example", 443}, {"app.private.example..", 443}, {"localhost", 443}, {"app.private.example\x00", 443},
	} {
		dial, err := newAppDialer([]byte(strings.Replace(appTestProfile, "4102444800", "1", 1)), func(context.Context, netip.Addr, uint16) (net.Conn, error) { panic("unexpected mesh dial") }, func(context.Context, string, uint16) (net.Conn, error) { panic("unexpected public DNS") })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dial(context.Background(), tc.host, tc.port); err == nil {
			t.Fatal(tc)
		}
	}
}

func TestAppProxyFrame(t *testing.T) {
	for _, response := range []string{"OK\nTLS", "DENIED\n", "OK "} {
		client, server := net.Pipe()
		defer client.Close()
		dial, err := newAppDialer([]byte(appTestProfile), func(_ context.Context, ip netip.Addr, port uint16) (net.Conn, error) {
			if ip.String() != "10.12.0.5" || port != 8443 {
				t.Fatal(ip, port)
			}
			return client, nil
		}, func(context.Context, string, uint16) (net.Conn, error) { panic("unexpected public DNS") })
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer server.Close()
			server.SetDeadline(time.Now().Add(time.Second))
			if line, _ := bufio.NewReader(server).ReadString('\n'); line != "BM1 g1 web\n" {
				t.Error(line)
				return
			}
			io.WriteString(server, response)
		}()
		c, err := dial(context.Background(), "App.Private.example.", 443)
		if response != "OK\nTLS" {
			if err == nil {
				t.Fatal(response)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(c)
		if err != nil || string(b) != "TLS" {
			t.Fatal(string(b), err)
		}
	}
}

func TestAppProxyPublic(t *testing.T) {
	called := false
	dial, err := newAppDialer([]byte(appTestProfile), nil, func(_ context.Context, host string, port uint16) (net.Conn, error) {
		called = host == "notprivate.example" && port == 443
		return nil, io.EOF
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = dial(context.Background(), "notprivate.example", 443); err != io.EOF || !called {
		t.Fatal(err)
	}
	for _, ip := range []string{"10.12.0.5", "127.0.0.1", "169.254.169.254", "::ffff:192.168.0.5", "100.64.0.1", "fc00::1"} {
		if publicAppIP(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
}

func TestAppProxyInvalidProfile(t *testing.T) {
	for _, bad := range []string{strings.Replace(appTestProfile, "g1", `g1\n`, 1), strings.Replace(appTestProfile, "web", strings.Repeat("x", 255), 1), strings.Replace(appTestProfile, "10.12.0.5", "bad", 1), `{}`, strings.Replace(appTestProfile, "private.example", "", 1)} {
		if _, err := appDialer([]byte(bad), nil); err == nil {
			t.Fatal(bad)
		}
	}
}
