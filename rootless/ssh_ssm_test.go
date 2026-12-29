package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"
)

func TestAWSBridge(t *testing.T) {
	if os.Getenv("BM_TEST_SSM") == "" {
		t.Skip("helper process")
	}
	c, err := net.Dial("tcp", os.Getenv("BM_TEST_SSM"))
	if err != nil {
		os.Exit(1)
	}
	go func() { io.Copy(c, os.Stdin); c.Close() }()
	io.Copy(os.Stdout, c)
	os.Exit(0)
}

func testSSHKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	return signer, path
}

func testBastion(t *testing.T, app string) (SSHConfig, chan net.Conn) {
	t.Helper()
	host, _ := testSSHKey(t)
	user, path := testSSHKey(t)
	srv := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "worker" || !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, io.EOF
		}
		return nil, nil
	}}
	srv.AddHostKey(host)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	sessions := make(chan net.Conn, 8)
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_, chans, reqs, err := ssh.NewServerConn(raw, srv)
				if err != nil {
					return
				}
				sessions <- raw
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					var req struct {
						Host   string
						Port   uint32
						Source string
						From   uint32
					}
					if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &req) != nil {
						ch.Reject(ssh.Prohibited, "invalid")
						continue
					}
					var backend net.Conn
					switch {
					case req.Host == "10.20.1.1" && req.Port == 53:
					case req.Host == "10.20.1.2" && req.Port == 443:
						backend, err = net.Dial("tcp", app)
						if err != nil {
							ch.Reject(ssh.ConnectionFailed, "down")
							continue
						}
					default:
						ch.Reject(ssh.Prohibited, "denied")
						continue
					}
					c, r, e := ch.Accept()
					if e != nil {
						if backend != nil {
							backend.Close()
						}
						continue
					}
					go ssh.DiscardRequests(r)
					if backend == nil {
						go testSSHDNS(c)
						continue
					}
					go func() { defer backend.Close(); defer c.Close(); go io.Copy(c, backend); io.Copy(backend, c) }()
				}
			}()
		}
	}()
	return SSHConfig{Mode: "ssh", Environment: "test", Revision: "1", Resolver: "10.20.1.1", Address: l.Addr().String(), User: "worker", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), IdentityFile: path}, sessions
}

func testSSHDNS(c ssh.Channel) {
	defer c.Close()
	var size uint16
	if binary.Read(c, binary.BigEndian, &size) != nil {
		return
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(c, b); err != nil {
		return
	}
	var msg dnsmessage.Message
	if msg.Unpack(b) != nil || len(msg.Questions) != 1 || msg.Questions[0].Name.String() != "example.com." {
		return
	}
	msg.Response = true
	msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{10, 20, 1, 2}}}}
	b, _ = msg.Pack()
	binary.Write(c, binary.BigEndian, uint16(len(b)))
	c.Write(b)
}

func TestSSHTransports(t *testing.T) {
	for _, mode := range []string{"ssh", "ssh-ssm"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "private") }))
			defer app.Close()
			cfg, sessions := testBastion(t, app.Listener.Addr().String())
			if mode == "ssh-ssm" {
				cfg.Mode = mode
				cfg.Profile = "test"
				cfg.Target = "i-abcdef123456789ab"
				cfg.Region = "eu-west-1"
				dir := t.TempDir()
				exe, _ := os.Executable()
				t.Setenv("BM_TEST_SSM", cfg.Address)
				t.Setenv("BM_TEST_EXE", exe)
				t.Setenv("PATH", dir)
				cfg.Address = "bastion.invalid:22"
				if err := os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\n[ \"$*\" = 'ssm start-session --target i-abcdef123456789ab --document-name AWS-StartSSHSession --parameters portNumber=22 --region eu-west-1 --profile test' ] || exit 1\nexec \"$BM_TEST_EXE\" -test.run=^TestAWSBridge$\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			bad := cfg
			other, _ := testSSHKey(t)
			bad.HostKey = string(ssh.MarshalAuthorizedKey(other.PublicKey()))
			if _, err := NewSSHConnector(ctx, bad); err == nil {
				t.Fatal("untrusted host")
			}
			bad = cfg
			_, bad.IdentityFile = testSSHKey(t)
			if _, err := NewSSHConnector(ctx, bad); err == nil {
				t.Fatal("unauthorized credentials")
			}
			client, err := NewSSHConnector(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			svc := ApprovedService{Environment: "test", Revision: "1", Resolver: cfg.Resolver, Host: "example.com", Port: 443, ID: "web"}
			svc.Connector, svc.Address, svc.HostKey, svc.User, svc.Region, svc.Target, svc.Profile = cfg.Mode, cfg.Address, cfg.HostKey, cfg.User, cfg.Region, cfg.Target, cfg.Profile
			wrong := svc
			wrong.Environment = "other"
			if _, err = client.Resolve(ctx, wrong); err == nil {
				t.Fatal("cross-environment DNS")
			}
			answers, err := client.Resolve(ctx, svc)
			if err != nil || len(answers.Addresses) != 1 {
				t.Fatalf("DNS %v %v", answers, err)
			}
			target := CheckedTarget{Service: svc, Address: netip.MustParseAddr("10.20.1.3"), Session: client.(interface{ Session() uint64 }).Session()}
			if _, err = client.Dial(ctx, target); err == nil {
				t.Fatal("forwarding refusal")
			}
			target.Address = answers.Addresses[0]
			sibling, err := client.Dial(ctx, target)
			if err != nil {
				t.Fatal(err)
			}
			defer sibling.Close()
			roots := x509.NewCertPool()
			roots.AddCert(app.Certificate())
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return client.Dial(ctx, target) }}
			defer tr.CloseIdleConnections()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://example.com/", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != "private" {
				t.Fatal("wrong backend")
			}
			if err := sibling.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := client.Resolve(ctx, svc); err != nil {
				t.Fatalf("closing a channel ended the shared session: %v", err)
			}
			select {
			case conn := <-sessions:
				conn.Close()
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			for client.Health(context.Background()) == nil {
				select {
				case <-ctx.Done():
					t.Fatal("lost session reported healthy")
				case <-time.After(time.Millisecond):
				}
			}
			if _, err = client.Dial(ctx, target); err == nil {
				t.Fatal("session loss")
			}
			fresh, err := NewSSHConnector(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer fresh.Close()
			if _, err = fresh.Dial(ctx, target); err == nil {
				t.Fatal("old session target")
			}
		})
	}
}

func TestSSHNoFallback(t *testing.T) {
	cfg, _ := testBastion(t, "")
	cfg.Mode = "ssh-ssm"
	if _, err := NewSSHConnector(t.Context(), cfg); err == nil {
		t.Fatal("missing SSM parameters")
	}
	cfg.Region = "eu-west-1"
	cfg.Target = "i-abcdef123456789ab"
	cfg.Profile = "test"
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, reason := range []string{"ExpiredToken", "TargetNotConnected"} {
		if err := os.WriteFile(filepath.Join(dir, "aws"), []byte("#!/bin/sh\necho "+reason+" >&2\nexit 1\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := NewSSHConnector(t.Context(), cfg); err == nil || strings.Contains(err.Error(), reason) {
			t.Fatal("unexpected success or leaked AWS diagnostics")
		}
	}
}
