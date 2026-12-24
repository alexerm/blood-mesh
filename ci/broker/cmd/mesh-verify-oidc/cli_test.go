package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// MESH_CLI points to the installed CLI, including its packaged verifier.
// All processes trust only the fixture certificate, without keychain changes.
func TestInstalledEnrollment(t *testing.T) {
	cli := os.Getenv("MESH_CLI")
	if cli == "" {
		t.Skip("set MESH_CLI to the installed mesh executable")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	must(err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES512, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "fixture"))
	must(err)
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	ca := filepath.Join(dir, "ca.pem")
	must(os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600))
	issue := func(subject, email string, verified bool) string {
		now := time.Now()
		raw, err := jwt.Signed(signer).Claims(map[string]any{"iss": srv.URL, "aud": "myapp", "sub": subject, "email": email, "email_verified": verified, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}).Serialize()
		must(err)
		return raw
	}
	idToken := issue("alice", "alice@example.com", true)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"ES512"}, "device_authorization_endpoint": srv.URL + "/device", "token_endpoint": srv.URL + "/token"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "fixture", Algorithm: "ES512", Use: "sig"}}})
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "myapp" || r.FormValue("scope") != "openid email" {
			t.Error("wrong device authorization request")
		}
		json.NewEncoder(w).Encode(map[string]any{"verification_uri": srv.URL + "/verify", "user_code": "ABC-123", "device_code": "test-device", "expires_in": 30, "interval": 1})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("device_code") != "test-device" {
			t.Error("wrong device code")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "test-access", "id_token": idToken, "token_type": "Bearer"})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	home := func(name string) string { return filepath.Join(dir, name) }
	mesh := func(who string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, cli, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "MESH_HOME="+home(who), "SSL_CERT_FILE="+ca, "SSL_CERT_DIR="+home("empty"), "GODEBUG=x509sslcertoverrideplatform=1", "NO_PROXY=127.0.0.1")
		cmd.WaitDelay = time.Second
		return cmd
	}
	start := func(ready func() bool, args ...string) {
		t.Helper()
		cmd := mesh("owner", args...)
		cmd.Stderr = os.Stderr
		must(cmd.Start())
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		t.Cleanup(func() { cmd.Process.Kill(); <-done })
		deadline := time.Now().Add(10 * time.Second)
		for !ready() {
			select {
			case err := <-done:
				done <- err
				t.Fatalf("%s exited during startup: %v", args[0], err)
			case <-time.After(50 * time.Millisecond):
				if time.Now().After(deadline) {
					t.Fatalf("%s startup timeout", args[0])
				}
			}
		}
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(err)
	port := udp.LocalAddr().(*net.UDPAddr).Port
	must(udp.Close())
	start(func() bool { _, err := os.Stat(home("owner/endpoint")); return err == nil }, "setup", "--foreground", "--port", strconv.Itoa(port))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	addr := listener.Addr().String()
	must(listener.Close())
	out, err := mesh("owner", "invite", "team", "--count", "2", "--segment", "team", "--issuer", srv.URL, "--audience", "myapp", "--domain", "example.com", "--url", "https://"+addr, "--output", home("batch")).CombinedOutput()
	if err != nil {
		t.Fatalf("invite failed: %v %s", err, out)
	}
	start(func() bool {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, "enrollment", "serve", "--bind", "127.0.0.1")
	invite := home("batch/team.enroll")
	login, err := mesh("laptop", "enroll", invite, "--login", srv.URL, "myapp").CombinedOutput()
	if strings.Contains(string(login), idToken) {
		t.Fatal("ID token printed")
	}
	if err != nil || !strings.Contains(string(login), "ABC-123") {
		t.Fatalf("device flow failed: %v %s", err, login)
	}
	identity, err := mesh("laptop", "identity", home("laptop/device")).Output()
	must(err)
	if !strings.HasSuffix(string(identity), " team-001\n") {
		t.Fatal("approved identity missing")
	}
	t.Log("Device login and approved identity verified")
	for _, tc := range []struct {
		name, token string
		allowed     bool
	}{
		{"unverified", issue("bob", "bob@example.com", false), false},
		{"wrong-domain", issue("bob", "bob@other.example", true), false},
		{"duplicate", issue("alice", "renamed@example.com", true), false},
		{"second", issue("bob", "bob@example.com", true), true},
		{"over-cap", issue("chris", "chris@example.com", true), false},
	} {
		tokenFile := home(tc.name + ".jwt")
		must(os.WriteFile(tokenFile, []byte(tc.token), 0600))
		msg, err := mesh(tc.name, "enroll", invite, "--identity", tokenFile).CombinedOutput()
		if strings.Contains(string(msg), tc.token) {
			t.Fatal("identity token printed")
		}
		if (err == nil) != tc.allowed {
			t.Fatalf("%s: unexpected result: %v %s", tc.name, err, msg)
		}
		_, err = os.Stat(home(tc.name + "/device/device.key"))
		if tc.allowed != (err == nil) {
			t.Fatalf("%s: unexpected installed state", tc.name)
		}
		t.Logf("%s allowed=%t", tc.name, tc.allowed)
	}
}
