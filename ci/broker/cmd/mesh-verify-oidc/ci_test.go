package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type discoveryHandler http.HandlerFunc

func (h discoveryHandler) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h(w, r)
	return w.Result(), nil
}

func TestCI(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES512, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "job"))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: discoveryHandler(func(w http.ResponseWriter, r *http.Request) {
		root := "https://" + r.URL.Host
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{"issuer": root, "jwks_uri": root + "/keys", "id_token_signing_alg_values_supported": []string{"ES512"}})
		case "/keys":
			json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "job", Use: "sig", Algorithm: "ES512"}}})
		default:
			http.NotFound(w, r)
		}
	})}
	now := time.Now().Unix()
	policy := map[string]any{"kind": "ci", "issuer": issuer, "audience": "mesh", "repository": "o/r", "repository_id": "123", "owner_id": "456", "ref": "refs/heads/main", "workflow_ref": "o/r/.github/workflows/test.yml@refs/heads/main"}
	claims := map[string]any{"iss": issuer, "aud": "mesh", "sub": "job", "iat": now, "exp": now + 300, "jti": "one", "repository": "o/r", "repository_id": "123", "repository_owner_id": "456", "ref": "refs/heads/main", "workflow_ref": policy["workflow_ref"]}
	check := func(t *testing.T, p, c map[string]any, pass bool) {
		t.Helper()
		token, err := jwt.Signed(signer).Claims(c).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		p = maps.Clone(p)
		p["token"] = token
		input, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		ok := verify(bytes.NewReader(input), &out, client)
		if ok != pass || (!pass && out.Len() != 0) {
			t.Fatalf("authorization = %t, want %t", ok, pass)
		}
		if pass {
			var result map[string]any
			if json.Unmarshal(out.Bytes(), &result) != nil || len(result) != 3 || result["subject"] != "job" || result["jti"] != c["jti"] || result["expires"] != float64(now+300) {
				t.Fatal("wrong CI verification result")
			}
		}
	}
	check(t, policy, claims, true)
	for k, v := range map[string]any{"repository": "o/r2", "repository_id": "124", "repository_owner_id": "457", "workflow_ref": "o/r/.github/workflows/other.yml@refs/heads/main", "ref": "refs/heads/dev", "iat": now - 301, "exp": now - 1, "nbf": now + 60, "jti": "", "sub": "", "aud": "other", "iss": "https://other.invalid"} {
		t.Run("reject "+k, func(t *testing.T) {
			c := maps.Clone(claims)
			c[k] = v
			check(t, policy, c, false)
		})
	}
	c := maps.Clone(claims)
	c["jti"] = strings.Repeat("x", 1025)
	check(t, policy, c, false)
	delete(c, "jti")
	check(t, policy, c, false)
	c = maps.Clone(claims)
	p := maps.Clone(policy)
	p["issuer"] = "https://other.invalid"
	c["iss"] = p["issuer"]
	check(t, p, c, false)
	for _, k := range []string{"kind", "repository", "repository_id", "owner_id", "ref", "workflow_ref"} {
		t.Run("missing "+k, func(t *testing.T) {
			p := maps.Clone(policy)
			delete(p, k)
			check(t, p, claims, false)
		})
	}
}
