package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

const githubIssuer = "https://token.actions.githubusercontent.com"

type config struct {
	issuer, audience, repoID, ownerID, ref, workflow       string
	mesh, admin, server, state, segment, cert, key, listen string
	lifetime, idle                                         time.Duration
}

type claims struct {
	RepositoryID string `json:"repository_id"`
	OwnerID      string `json:"repository_owner_id"`
	Ref          string `json:"ref"`
	WorkflowRef  string `json:"workflow_ref"`
	JTI          string `json:"jti"`
	IssuedAt     int64  `json:"iat"`
}

type record struct {
	Name    string
	Expires time.Time
}
type broker struct {
	c        config
	verifier *oidc.IDTokenVerifier
	mu       sync.Mutex
	run      func(context.Context, ...string) error
	exists   func(context.Context, string) (bool, error)
}

func (b *broker) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/v1/join" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	header := r.Header.Values("Authorization")
	if len(header) != 1 || !strings.HasPrefix(header[0], "Bearer ") || len(header[0]) > 16384 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token, err := b.verifier.Verify(r.Context(), strings.TrimPrefix(header[0], "Bearer "))
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var c claims
	if token.Claims(&c) != nil || c.RepositoryID != b.c.repoID || c.OwnerID != b.c.ownerID || c.Ref != b.c.ref || c.WorkflowRef != b.c.workflow || c.JTI == "" || len(c.JTI) > 1024 || c.IssuedAt <= 0 || time.Unix(c.IssuedAt, 0).After(time.Now().Add(30*time.Second)) || !token.Expiry.After(time.Unix(c.IssuedAt, 0)) || token.Expiry.Sub(time.Unix(c.IssuedAt, 0)) > 10*time.Minute || token.Expiry.Before(time.Now()) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := b.cleanup(ctx); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if !time.Now().Before(token.Expiry) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	hash := sha256.Sum256([]byte(c.JTI))
	path := filepath.Join(b.c.state, hex.EncodeToString(hash[:])+".json")
	nameBytes := make([]byte, 12)
	if _, err = rand.Read(nameBytes); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	name := "ci" + hex.EncodeToString(nameBytes)
	until := time.Now().Add(b.c.lifetime + time.Minute)
	if token.Expiry.After(until) {
		until = token.Expiry
	}
	data, _ := json.Marshal(record{Name: name, Expires: until})
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = syncDir(b.c.state)
	}
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	ticketPath := filepath.Join(b.c.admin, name+".ticket")
	defer os.Remove(ticketPath)
	// The replay record is durable before invoking mesh, even if the command fails.
	if err = b.run(ctx, "ticket", b.c.admin, name, duration(b.c.lifetime), duration(b.c.idle), b.c.segment); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	ticket, err := os.ReadFile(ticketPath)
	if err != nil || len(ticket) != 148 {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if err = b.publish(); err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(ticket)
}

func duration(d time.Duration) string { return fmt.Sprintf("%ds", int64(d/time.Second)) }

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (b *broker) publish() error {
	data, err := os.ReadFile(filepath.Join(b.c.admin, "network.map"))
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(b.c.server, ".network-map-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0644); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(b.c.server, "network.map")); err != nil {
		return err
	}
	return syncDir(b.c.server)
}

func (b *broker) cleanup(ctx context.Context) error {
	entries, err := os.ReadDir(b.c.state)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(b.c.state, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var rec record
		if json.Unmarshal(data, &rec) != nil || len(rec.Name) != 26 || !strings.HasPrefix(rec.Name, "ci") || rec.Expires.IsZero() {
			return errors.New("invalid state")
		}
		if _, err := hex.DecodeString(rec.Name[2:]); err != nil {
			return err
		}
		// Removing a leftover secret is safe even if issuance stopped mid-command.
		if err := os.Remove(filepath.Join(b.c.admin, rec.Name+".ticket")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if time.Now().Before(rec.Expires) {
			continue
		}
		// A failed issuance may have recorded the JTI before the ticket existed.
		exists, err := b.exists(ctx, rec.Name)
		if err != nil {
			return err
		}
		if exists {
			if err := b.run(ctx, "revoke", b.c.admin, rec.Name); err != nil {
				return err
			}
		}
		// Also publish after a prior revoke succeeded but its publication failed.
		if err := b.publish(); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := syncDir(b.c.state); err != nil {
			return err
		}
	}
	return nil
}

func command(mesh string) func(context.Context, ...string) error {
	return func(ctx context.Context, args ...string) error {
		cmd := exec.CommandContext(ctx, mesh, args...)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		return cmd.Run()
	}
}

func main() {
	var c config
	flag.StringVar(&c.audience, "audience", "", "expected OIDC audience")
	flag.StringVar(&c.repoID, "repository-id", "", "GitHub numeric repository ID")
	flag.StringVar(&c.ownerID, "owner-id", "", "GitHub numeric repository owner ID")
	flag.StringVar(&c.ref, "ref", "", "exact Git ref")
	flag.StringVar(&c.workflow, "workflow-ref", "", "exact workflow_ref claim")
	flag.StringVar(&c.mesh, "mesh", "", "absolute path to mesh executable")
	flag.StringVar(&c.admin, "admin-dir", "", "private mesh admin directory")
	flag.StringVar(&c.server, "server-dir", "", "mesh server directory")
	flag.StringVar(&c.state, "state-dir", "", "private persistent broker state directory")
	flag.StringVar(&c.segment, "segment", "", "preconfigured isolated segment")
	flag.StringVar(&c.cert, "tls-cert", "", "TLS certificate file")
	flag.StringVar(&c.key, "tls-key", "", "TLS key file")
	flag.StringVar(&c.listen, "listen", ":8443", "HTTPS listen address")
	flag.DurationVar(&c.lifetime, "ticket-lifetime", 15*time.Minute, "ticket lifetime, 30s to 1h")
	flag.DurationVar(&c.idle, "ticket-idle", 60*time.Second, "ticket idle limit, at least 30s")
	flag.Parse()
	for _, v := range []string{c.audience, c.repoID, c.ownerID, c.ref, c.workflow, c.mesh, c.admin, c.server, c.state, c.segment, c.cert, c.key} {
		if v == "" {
			log.Fatal("all configuration flags are required")
		}
	}
	if !filepath.IsAbs(c.mesh) || !filepath.IsAbs(c.admin) || !filepath.IsAbs(c.server) || !filepath.IsAbs(c.state) || c.lifetime < 30*time.Second || c.lifetime > time.Hour || c.idle < 30*time.Second || c.idle > c.lifetime || c.lifetime%time.Second != 0 || c.idle%time.Second != 0 || c.segment == "all" || strings.Contains(c.segment, ",") {
		log.Fatal("invalid configuration")
	}
	info, err := os.Stat(c.state)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		log.Fatal("state directory must exist and be private")
	}
	info, err = os.Stat(c.admin)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		log.Fatal("admin directory must exist and be private")
	}
	lock, err := os.OpenFile(filepath.Join(c.admin, "broker.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatal("admin directory already in use")
	}
	c.issuer = githubIssuer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, c.issuer)
	if err != nil {
		log.Fatal("OIDC discovery failed")
	}
	b := &broker{c: c, verifier: provider.Verifier(&oidc.Config{ClientID: c.audience}), run: command(c.mesh)}
	b.exists = func(ctx context.Context, name string) (bool, error) {
		out, err := exec.CommandContext(ctx, c.mesh, "list", c.admin).Output()
		if err != nil {
			return false, err
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "ticket "+name+" segments ") {
				return true, nil
			}
		}
		return false, nil
	}
	if err := b.run(context.Background(), "isolate", c.admin, c.segment, "on"); err != nil {
		log.Fatal("segment isolation failed")
	}
	if err := b.publish(); err != nil {
		log.Fatal("map publication failed")
	}
	server := &http.Server{Addr: c.listen, Handler: http.HandlerFunc(b.serveHTTP), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			b.mu.Lock()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := b.cleanup(ctx)
			cancel()
			b.mu.Unlock()
			if err != nil {
				log.Print("cleanup failed")
			}
		}
	}()
	log.Fatal(server.ListenAndServeTLS(c.cert, c.key))
}
