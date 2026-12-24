package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestBroker(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var issuer *httptest.Server
	issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "jwks_uri": issuer.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "RS256", Use: "sig"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuer.Close()
	ctx := oidc.ClientContext(context.Background(), issuer.Client())
	p, err := oidc.NewProvider(ctx, issuer.URL)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	c := config{audience: "mesh", repoID: "12", ownerID: "34", ref: "refs/heads/main", workflow: "owner/repo/.github/workflows/test.yml@refs/heads/main", admin: filepath.Join(base, "admin"), server: filepath.Join(base, "server"), state: filepath.Join(base, "state"), segment: "ci", lifetime: time.Minute, idle: 30 * time.Second}
	for _, d := range []string{c.admin, c.server, c.state} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(c.admin, "network.map"), []byte("initial"), 0600); err != nil {
		t.Fatal(err)
	}
	var minted int
	tickets := map[string]bool{}
	b := &broker{c: c, verifier: p.Verifier(&oidc.Config{ClientID: c.audience})}
	b.run = func(_ context.Context, args ...string) error {
		switch args[0] {
		case "ticket":
			minted++
			tickets[args[2]] = true
			if err := os.WriteFile(filepath.Join(c.admin, args[2]+".ticket"), make([]byte, 148), 0600); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(c.admin, "network.map"), []byte(args[2]), 0600)
		case "revoke":
			delete(tickets, args[2])
			return os.WriteFile(filepath.Join(c.admin, "network.map"), []byte("revoked"), 0600)
		}
		return fmt.Errorf("unexpected command")
	}
	b.exists = func(_ context.Context, name string) (bool, error) { return tickets[name], nil }
	sign := func(overrides map[string]any) string {
		v := map[string]any{"iss": issuer.URL, "aud": "mesh", "sub": "job", "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "jti": "once", "repository_id": "12", "repository_owner_id": "34", "ref": "refs/heads/main", "workflow_ref": c.workflow}
		for k, x := range overrides {
			v[k] = x
		}
		signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
		if e != nil {
			t.Fatal(e)
		}
		s, e := jwt.Signed(signer).Claims(v).Serialize()
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	request := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://broker/v1/join", nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		b.serveHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		name    string
		changes map[string]any
	}{
		{"repository", map[string]any{"repository_id": "13"}}, {"owner", map[string]any{"repository_owner_id": "35"}}, {"ref", map[string]any{"ref": "refs/heads/other"}}, {"workflow", map[string]any{"workflow_ref": "other"}}, {"audience", map[string]any{"aud": "other"}}, {"issuer", map[string]any{"iss": "https://wrong.example"}}, {"expired", map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}}, {"missing jti", map[string]any{"jti": ""}}, {"future issued", map[string]any{"iat": time.Now().Add(time.Hour).Unix()}}, {"long token", map[string]any{"exp": time.Now().Add(time.Hour).Unix()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w := request(sign(tc.changes)); w.Code != 401 {
				t.Fatalf("status %d", w.Code)
			}
		})
	}
	bad := sign(map[string]any{"jti": "tampered"})
	bad = bad[:len(bad)-1] + "!"
	if w := request(bad); w.Code != 401 {
		t.Fatal("accepted invalid signature")
	}
	token := sign(nil)
	w := request(token)
	if w.Code != 200 || w.Body.Len() != 148 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d length %d", w.Code, w.Body.Len())
	}
	data, err := os.ReadFile(filepath.Join(c.server, "network.map"))
	if err != nil || !tickets[string(data)] {
		t.Fatal("ticket map was not published")
	}
	if w = request(token); w.Code != 401 || minted != 1 {
		t.Fatal("replay accepted")
	}
	// Recreate the broker to verify that replay protection is persistent.
	b = &broker{c: c, verifier: p.Verifier(&oidc.Config{ClientID: c.audience}), run: b.run, exists: b.exists}
	if w = request(token); w.Code != 401 || minted != 1 {
		t.Fatal("replay accepted after restart")
	}
	// Identical concurrent tokens still mint exactly one ticket.
	concurrent := sign(map[string]any{"jti": "concurrent"})
	var wg sync.WaitGroup
	statuses := make(chan int, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); statuses <- request(concurrent).Code }()
	}
	wg.Wait()
	close(statuses)
	ok := 0
	for status := range statuses {
		if status == 200 {
			ok++
		} else if status != 401 {
			t.Fatalf("status %d", status)
		}
	}
	if ok != 1 || minted != 2 {
		t.Fatalf("minted %d successes %d", minted, ok)
	}
	entries, _ := os.ReadDir(c.state)
	for _, e := range entries {
		path := filepath.Join(c.state, e.Name())
		raw, _ := os.ReadFile(path)
		var rec record
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		rec.Expires = time.Now().Add(-time.Second)
		raw, _ = json.Marshal(rec)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.cleanup(ctx); err != nil || len(tickets) != 0 {
		t.Fatalf("cleanup %v, remaining %d", err, len(tickets))
	}
	data, err = os.ReadFile(filepath.Join(c.server, "network.map"))
	if err != nil || string(data) != "revoked" {
		t.Fatal("revoked map not published")
	}
}

func TestRejectsMethodsAndMalformedAuthorization(t *testing.T) {
	b := &broker{}
	for _, method := range []string{"GET", "PUT"} {
		w := httptest.NewRecorder()
		b.serveHTTP(w, httptest.NewRequest(method, "https://broker/v1/join", nil))
		if w.Code != 405 {
			t.Fatal(w.Code)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "https://broker/v1/join", strings.NewReader(""))
	b.serveHTTP(w, r)
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
}
