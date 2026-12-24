package secure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type serverResult struct {
	conn net.Conn
	peer []byte
	err  error
}

func connect(t *testing.T, clientPrivate, serverPrivate, expected []byte) (net.Conn, serverResult, error) {
	t.Helper()
	a, b := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	a.SetDeadline(deadline)
	b.SetDeadline(deadline)
	ch := make(chan serverResult, 1)
	go func() { c, p, err := Server(b, serverPrivate); ch <- serverResult{c, p, err} }()
	c, err := Client(a, clientPrivate, expected)
	r := <-ch
	return c, r, err
}

func TestDuplexAndIdentity(t *testing.T) {
	cp, cs, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	sp, ss, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	derived, err := Public(cs)
	if err != nil || !bytes.Equal(derived, cp) {
		t.Fatalf("derived public: %v", err)
	}
	c, s, err := connect(t, cs, ss, sp)
	if err != nil || s.err != nil {
		t.Fatalf("handshake: client %v, server %v", err, s.err)
	}
	defer c.Close()
	defer s.conn.Close()
	if !bytes.Equal(s.peer, cp) {
		t.Fatal("incorrect client identity")
	}
	state := c.(*tls.Conn).ConnectionState()
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("unexpected TLS parameters: %+v", state)
	}
	clientData, serverData := bytes.Repeat([]byte("c"), 100000), bytes.Repeat([]byte("s"), 100000)
	errs := make(chan error, 4)
	go func() { errs <- writeFull(c, clientData) }()
	go func() { errs <- writeFull(s.conn, serverData) }()
	go func() {
		buf := make([]byte, len(serverData))
		_, e := io.ReadFull(c, buf)
		if e == nil && !bytes.Equal(buf, serverData) {
			e = io.ErrUnexpectedEOF
		}
		errs <- e
	}()
	go func() {
		buf := make([]byte, len(clientData))
		_, e := io.ReadFull(s.conn, buf)
		if e == nil && !bytes.Equal(buf, clientData) {
			e = io.ErrUnexpectedEOF
		}
		errs <- e
	}()
	for i := 0; i < 4; i++ {
		if e := <-errs; e != nil {
			t.Fatal(e)
		}
	}
}

func TestRejectWrongAndMalformedKeys(t *testing.T) {
	_, cs, _ := Generate()
	sp, ss, _ := Generate()
	wrong, _, _ := Generate()
	c, s, err := connect(t, cs, ss, wrong)
	if err == nil || s.err == nil {
		if c != nil {
			c.Close()
		}
		if s.conn != nil {
			s.conn.Close()
		}
		t.Fatalf("wrong identity accepted: client %v, server %v", err, s.err)
	}
	if _, err := Public([]byte{1}); err == nil {
		t.Fatal("short private key accepted")
	}
	c, s, err = connect(t, []byte{1}, ss, sp)
	if err == nil || s.err == nil {
		t.Fatalf("invalid private key accepted: client %v, server %v", err, s.err)
	}
}

func TestConcurrentHandshakes(t *testing.T) {
	cp, cs, _ := Generate()
	sp, ss, _ := Generate()
	for i := 0; i < 8; i++ {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			t.Parallel()
			c, s, err := connect(t, cs, ss, sp)
			if err != nil || s.err != nil {
				t.Fatalf("handshake: client %v, server %v", err, s.err)
			}
			defer c.Close()
			defer s.conn.Close()
			if !bytes.Equal(s.peer, cp) {
				t.Fatal("incorrect identity")
			}
		})
	}
}

func TestRejectEachForgedSignature(t *testing.T) {
	_, clientPrivate, _ := Generate()
	serverPublic, serverPrivate, _ := Generate()
	for _, offset := range []int{publicSize, publicSize + ed25519.SignatureSize} {
		t.Run(map[int]string{publicSize: "ed25519", publicSize + ed25519.SignatureSize: "mldsa87"}[offset], func(t *testing.T) {
			a, b := net.Pipe()
			deadline := time.Now().Add(10 * time.Second)
			a.SetDeadline(deadline)
			b.SetDeadline(deadline)
			serverDone := make(chan error, 1)
			go func() {
				defer b.Close()
				cfg, err := config(true)
				if err != nil {
					serverDone <- err
					return
				}
				c := tls.Server(b, cfg)
				if err := c.Handshake(); err != nil {
					serverDone <- err
					return
				}
				ed, pq, pub, err := keys(serverPrivate)
				if err != nil {
					serverDone <- err
					return
				}
				binding, err := binding(c, 'S')
				if err != nil {
					serverDone <- err
					return
				}
				msg := append(pub, ed25519.Sign(ed, binding)...)
				sig := make([]byte, mldsa87.SignatureSize)
				if err := mldsa87.SignTo(pq, binding, nil, true, sig); err != nil {
					serverDone <- err
					return
				}
				msg = append(msg, sig...)
				msg[offset] ^= 1
				serverDone <- writeFull(c, msg)
			}()
			c, err := Client(a, clientPrivate, serverPublic)
			if c != nil {
				c.Close()
			}
			if err == nil {
				t.Fatal("forged signature accepted")
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}
