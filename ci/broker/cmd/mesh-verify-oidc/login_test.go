package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestDeviceLogin(t *testing.T) {
	for _, mode := range []string{"success", "denied", "expired", "redirect", "http", "insecure prompt", "bad interval", "control character", "wrong subject token"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES512, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "test"))
			if err != nil {
				t.Fatal(err)
			}
			var polls atomic.Int32
			var token string
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			defer server.Close()
			root := server.URL
			aud := "mesh"
			if mode == "wrong subject token" {
				aud = "other-client"
			}
			now := time.Now()
			token, err = jwt.Signed(signer).Claims(map[string]any{"iss": root, "aud": aud, "sub": "alice", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				endpoint := root + "/token"
				if mode == "http" {
					endpoint = "http://" + r.Host + "/token"
				}
				json.NewEncoder(w).Encode(map[string]any{"issuer": root, "jwks_uri": root + "/keys", "id_token_signing_alg_values_supported": []string{"ES512"}, "device_authorization_endpoint": root + "/auth", "token_endpoint": endpoint})
			})
			mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
				if r.FormValue("client_id") != "mesh" || r.FormValue("scope") != "openid email" {
					t.Error("wrong request")
				}
				if mode == "redirect" {
					http.Redirect(w, r, root+"/redirect", http.StatusTemporaryRedirect)
					return
				}
				reply := map[string]any{"verification_uri": root + "/verify", "user_code": "ABCD-EFGH", "device_code": "private-code", "expires_in": 10, "interval": 1}
				switch mode {
				case "expired":
					reply["expires_in"] = -1
				case "bad interval":
					reply["interval"] = -1
				case "insecure prompt":
					reply["verification_uri"] = "http://example.org"
				case "control character":
					reply["user_code"] = "\x1b[2J"
				}
				json.NewEncoder(w).Encode(reply)
			})
			mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { t.Error("redirect followed") })
			mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test", Algorithm: "ES512", Use: "sig"}}})
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				if r.FormValue("device_code") != "private-code" || r.FormValue("client_id") != "mesh" || r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
					t.Error("bad token request")
				}
				w.Header().Set("Content-Type", "application/json")
				if mode == "denied" {
					w.WriteHeader(400)
					io.WriteString(w, `{"error":"access_denied","error_description":"private-code"}`)
					return
				}
				if polls.Add(1) == 1 && mode == "success" {
					w.WriteHeader(400)
					io.WriteString(w, `{"error":"authorization_pending"}`)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"access_token": "private-access", "id_token": token, "token_type": "Bearer"})
			})
			input := strings.NewReader(fmt.Sprintf(`{"issuer":%q,"audience":"mesh"}`, root))
			var prompt bytes.Buffer
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			ok := login(input, write, &prompt, server.Client())
			write.Close()
			result, err := io.ReadAll(read)
			if err != nil {
				t.Fatal(err)
			}
			if ok != (mode == "success") || (!ok && len(result) > 0) {
				t.Fatal("unexpected login outcome")
			}
			if ok && (string(result) != token+"\n" || !strings.Contains(prompt.String(), "ABCD-EFGH") || !strings.Contains(prompt.String(), root+"/verify") || polls.Load() != 2) {
				t.Fatal("missing instructions or token")
			}
			if strings.Contains(prompt.String(), "private-") || strings.Contains(prompt.String(), token) || strings.Contains(prompt.String(), "\x1b") {
				t.Fatal("unsafe login prompt")
			}
		})
	}
}

func TestLoginRequiresPipe(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if login(nil, f, io.Discard, http.DefaultClient) {
		t.Fatal("wrote token to file")
	}
}
