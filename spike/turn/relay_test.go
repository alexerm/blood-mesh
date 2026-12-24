package turntest

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pion/turn/v5"
)

const loop = "127.0.0.1"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func socket(t *testing.T) net.PacketConn {
	c, err := net.ListenPacket("udp4", loop+":0")
	check(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

// Each client obtains a separate relayed UDP address, even over TURN/TLS.
func allocations(t *testing.T, secure bool) [2]net.PacketConn {
	const realm = "mesh.test"
	users := map[string]string{"a": rand.Text(), "b": rand.Text()}
	cfg := turn.ServerConfig{Realm: realm, AuthHandler: func(r *turn.RequestAttributes) (string, []byte, bool) {
		pw, ok := users[r.Username]
		return r.Username, turn.GenerateAuthKey(r.Username, realm, pw), ok && r.Realm == realm
	}}
	gen := &turn.RelayAddressGeneratorStatic{RelayAddress: net.ParseIP(loop), Address: loop}
	permit := func(_ net.Addr, ip net.IP) bool { return ip.Equal(net.ParseIP(loop)) }
	var addr string
	var clientTLS *tls.Config
	if secure {
		// Trust only Go's test certificate, including its loopback IP SAN.
		fixture := httptest.NewTLSServer(nil)
		fixture.Close()
		pool := x509.NewCertPool()
		pool.AddCert(fixture.Certificate())
		clientTLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		l, err := tls.Listen("tcp4", loop+":0", &tls.Config{Certificates: fixture.TLS.Certificates, MinVersion: tls.VersionTLS13})
		check(t, err)
		t.Cleanup(func() { l.Close() })
		addr = l.Addr().String()
		cfg.ListenerConfigs = []turn.ListenerConfig{{Listener: l, RelayAddressGenerator: gen, PermissionHandler: permit}}
	} else {
		c := socket(t)
		addr = c.LocalAddr().String()
		cfg.PacketConnConfigs = []turn.PacketConnConfig{{PacketConn: c, RelayAddressGenerator: gen, PermissionHandler: permit}}
	}
	s, err := turn.NewServer(cfg)
	check(t, err)
	t.Cleanup(func() { s.Close() })
	var clients [2]*turn.Client
	var conns [2]net.PacketConn
	for i, name := range []string{"a", "b"} {
		var transport net.PacketConn
		if secure {
			conn, err := tls.Dial("tcp4", addr, clientTLS)
			check(t, err)
			t.Cleanup(func() {
				// Let the server return its close_notify before closing TCP.
				defer conn.Close()
				check(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
				check(t, conn.CloseWrite())
				_, err := io.Copy(io.Discard, conn)
				check(t, err)
			})
			transport = turn.NewSTUNConn(conn)
		} else {
			transport = socket(t)
		}
		c, err := turn.NewClient(&turn.ClientConfig{Conn: transport, TURNServerAddr: addr, Username: name, Password: users[name]})
		check(t, err)
		t.Cleanup(c.Close)
		check(t, c.Listen())
		a, err := c.Allocate()
		check(t, err)
		t.Cleanup(func() { a.Close() })
		clients[i], conns[i] = c, a
	}
	for i, c := range clients {
		check(t, c.CreatePermission(conns[1-i].LocalAddr()))
	}
	if s.AllocationCount() != 2 {
		t.Fatal("expected two allocations")
	}
	return conns
}
