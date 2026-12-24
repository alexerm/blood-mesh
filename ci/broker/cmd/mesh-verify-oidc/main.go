// mesh-verify-oidc reads one policy and ID token from stdin.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

//go:embed SKILL.md
var skill []byte

const githubIssuer = "https://token.actions.githubusercontent.com"

type request struct {
	Kind         string `json:"kind"`
	RepositoryID string `json:"repository_id"`
	OwnerID      string `json:"owner_id"`
	WorkflowRef  string `json:"workflow_ref"`
	Issuer       string `json:"issuer"`
	Audience     string `json:"audience"`
	Token        string `json:"token"`
	Domain       string `json:"domain"`
	Subject      string `json:"subject"`
	Repository   string `json:"repository"`
	Ref          string `json:"ref"`
}

type identity struct {
	token           *oidc.IDToken
	Email           string `json:"email"`
	Verified        bool   `json:"email_verified"`
	Repository      string `json:"repository"`
	Ref             string `json:"ref"`
	AuthorizedParty string `json:"azp"`
	NotBefore       int64  `json:"nbf"`
}

func (p request) validKind() bool {
	switch p.Kind {
	case "":
		return p.RepositoryID == "" && p.OwnerID == "" && p.WorkflowRef == ""
	case "ci":
		return p.Issuer == githubIssuer && p.Repository != "" && p.Ref != "" &&
			p.RepositoryID != "" && p.OwnerID != "" && p.WorkflowRef != "" &&
			p.Domain == "" && p.Subject == ""
	default:
		return false
	}
}

func (p request) matches(subject string, c identity) bool {
	if subject == "" {
		return false
	}
	if p.Repository != "" || p.Ref != "" {
		return p.Issuer == githubIssuer && p.Domain == "" && p.Subject == "" &&
			p.Repository != "" && p.Ref != "" && c.Repository == p.Repository && c.Ref == p.Ref
	}
	if p.Subject != "" {
		return p.Domain == "" && subject == p.Subject
	}
	if !c.Verified || p.Domain == "" {
		return false
	}
	addr, err := mail.ParseAddress(c.Email)
	if err != nil || addr.Address != c.Email {
		return false
	}
	_, domain, ok := strings.Cut(c.Email, "@")
	return ok && strings.EqualFold(domain, p.Domain)
}

func httpsEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func readInput(in io.Reader, value any) bool {
	const limit = 128 * 1024
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit {
		return false
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	return d.Decode(value) == nil && d.Decode(new(any)) == io.EOF
}

func issuerContext(ctx context.Context, client *http.Client) context.Context {
	transport := *client
	transport.Timeout = 8 * time.Second
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return oidc.ClientContext(ctx, &transport)
}

func verify(in io.Reader, out io.Writer, client *http.Client) bool {
	var p request
	if !readInput(in, &p) || !p.validKind() || !httpsEndpoint(p.Issuer) || strings.Contains(p.Issuer, "?") || p.Audience == "" || p.Token == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ctx = issuerContext(ctx, client)
	provider, err := oidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return false
	}
	var metadata oidc.ProviderConfig
	if provider.Claims(&metadata) != nil || !httpsEndpoint(metadata.JWKSURL) {
		return false
	}
	subject, claims := verifiedIdentity(ctx, provider, p.Issuer, p.Audience, p.Token)
	if !p.matches(subject, claims) {
		return false
	}
	if p.Kind == "ci" {
		return p.verifyJob(claims.token, out)
	}
	return json.NewEncoder(out).Encode(map[string]string{"subject": subject}) == nil
}

// Decode the job-specific claims only for CI. Other providers may use different types.
func (p request) verifyJob(id *oidc.IDToken, out io.Writer) bool {
	var c struct {
		RepositoryID string `json:"repository_id"`
		OwnerID      string `json:"repository_owner_id"`
		WorkflowRef  string `json:"workflow_ref"`
		JTI          string `json:"jti"`
	}
	if id.Claims(&c) != nil || c.RepositoryID != p.RepositoryID || c.OwnerID != p.OwnerID ||
		c.WorkflowRef != p.WorkflowRef || c.JTI == "" || len(c.JTI) > 1024 ||
		id.IssuedAt.Unix() <= 0 || !id.Expiry.After(id.IssuedAt) || id.Expiry.Sub(id.IssuedAt) > 10*time.Minute {
		return false
	}
	return json.NewEncoder(out).Encode(map[string]any{"subject": id.Subject, "jti": c.JTI, "expires": id.Expiry.Unix()}) == nil
}

// Both device login and enrollment require the same issuer, audience and time checks.
// An empty subject always means rejection.
func verifiedIdentity(ctx context.Context, provider *oidc.Provider, issuer, audience, token string) (string, identity) {
	id, err := provider.Verifier(&oidc.Config{ClientID: audience}).Verify(ctx, token)
	if err != nil || id.Subject == "" || id.Issuer != issuer || id.IssuedAt.IsZero() || len(id.Audience) != 1 {
		return "", identity{}
	}
	now := time.Now()
	var c identity
	if id.Claims(&c) != nil || id.IssuedAt.After(now) || !now.Before(id.Expiry) || c.NotBefore > now.Unix() ||
		(c.AuthorizedParty != "" && c.AuthorizedParty != audience) {
		return "", identity{}
	}
	c.token = id
	return id.Subject, c
}

func command(args []string, in io.Reader, out io.Writer) bool {
	if len(args) == 0 {
		return verify(in, out, http.DefaultClient)
	}
	if len(args) == 1 {
		switch args[0] {
		case "login":
			pipe, ok := out.(*os.File)
			return ok && login(in, pipe, os.Stderr, http.DefaultClient)
		case "skill":
			_, err := out.Write(skill)
			return err == nil
		case "--help", "-h":
			fmt.Fprintln(out, "mesh-verify-oidc  Read JSON from stdin and print the verified subject.\nmesh-verify-oidc login  Sign in on another device and pipe the ID token to mesh.\nmesh-verify-oidc skill  Print the offline input schema and usage.")
			return true
		}
	}
	return false
}

func main() {
	if !command(os.Args[1:], os.Stdin, os.Stdout) {
		fmt.Fprintln(os.Stderr, "OIDC verification failed")
		os.Exit(1)
	}
}
