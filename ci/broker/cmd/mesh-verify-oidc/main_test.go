package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestVerifiedIdentity(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES512, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		root := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": root, "jwks_uri": root + "/keys", "id_token_signing_alg_values_supported": []string{"ES512"}})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "fixture", Use: "sig", Algorithm: "ES512"}}})
		case "/redirect/.well-known/openid-configuration":
			http.Redirect(w, r, root+"/.well-known/openid-configuration", 302)
		case "/insecure/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": root + "/insecure", "jwks_uri": "http://" + r.Host + "/keys"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name   string
		policy map[string]any
		claims map[string]any
		pass   bool
	}{
		{"domain", map[string]any{"domain": "example.org"}, nil, true},
		{"subject", map[string]any{"subject": "employee"}, nil, true},
		{"wrong subject", map[string]any{"subject": "someone"}, nil, false},
		{"wrong domain", map[string]any{"domain": "example.org"}, map[string]any{"email": "worker@sub.example.org"}, false},
		{"unverified", map[string]any{"domain": "example.org"}, map[string]any{"email_verified": false}, false},
		{"ambiguous", map[string]any{"domain": "example.org", "subject": "employee"}, nil, false},
		{"no selector", nil, nil, false},
		{"repo from non GitHub", map[string]any{"repository": "o/r", "ref": "refs/heads/main"}, nil, false},
		{"wrong audience", map[string]any{"subject": "employee"}, map[string]any{"aud": "other"}, false},
		{"wrong issuer", map[string]any{"subject": "employee"}, map[string]any{"iss": "https://other.invalid"}, false},
		{"future", map[string]any{"subject": "employee"}, map[string]any{"iat": time.Now().Add(time.Hour).Unix()}, false},
		{"expired", map[string]any{"subject": "employee"}, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}, false},
		{"issuer HTTP", map[string]any{"subject": "employee", "issuer": "http://127.0.0.1"}, nil, false},
		{"redirect", map[string]any{"subject": "employee", "issuer": srv.URL + "/redirect"}, nil, false},
		{"insecure JWKS", map[string]any{"subject": "employee", "issuer": srv.URL + "/insecure"}, nil, false},
		{"invalid token", map[string]any{"subject": "employee", "token": "fake.invalid.signature"}, nil, false},
		{"unknown field", map[string]any{"subject": "employee", "other": true}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			claims := map[string]any{"iss": srv.URL, "aud": "mesh", "sub": "employee", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "email": "worker@EXAMPLE.ORG", "email_verified": true, "repository": "o/r", "ref": "refs/heads/main"}
			for k, v := range tc.claims {
				claims[k] = v
			}
			token, err := jwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			input := map[string]any{"issuer": srv.URL, "audience": "mesh", "token": token}
			for k, v := range tc.policy {
				input[k] = v
			}
			raw, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			ok := verify(bytes.NewReader(raw), &output, srv.Client())
			if ok != tc.pass || (!ok && output.Len() != 0) || (ok && output.String() != "{\"subject\":\"employee\"}\n") {
				t.Fatal("unexpected authorization result", ok)
			}
		})
	}
}

func TestGitHub(t *testing.T) {
	p := request{Issuer: "https://token.actions.githubusercontent.com", Repository: "o/r", Ref: "refs/heads/main"}
	claims := identity{Repository: p.Repository, Ref: p.Ref}
	if !p.matches("job", claims) {
		t.Fatal("exact GitHub claims rejected")
	}
	claims.Ref = "refs/heads/dev"
	if p.matches("job", claims) {
		t.Fatal("wrong ref accepted")
	}
	claims.Ref = p.Ref
	claims.Repository = "other/r"
	if p.matches("job", claims) {
		t.Fatal("wrong repository accepted")
	}
	p.Ref = ""
	if p.matches("job", claims) {
		t.Fatal("missing policy ref accepted")
	}
}

func TestOfflineSkill(t *testing.T) {
	raw, err := os.ReadFile("SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if !command([]string{"skill"}, nil, &out) || !bytes.Equal(raw, out.Bytes()) {
		t.Fatal("embedded skill differs")
	}
	out.Reset()
	if !command([]string{"--help"}, nil, &out) || !strings.Contains(out.String(), "skill") {
		t.Fatal("skill absent from help")
	}
}
