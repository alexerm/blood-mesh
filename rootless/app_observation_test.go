package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppObservation(t *testing.T) {
	dir := t.TempDir()
	core := "../.blood/mesh-core"
	if _, err := os.Stat(core); err != nil {
		t.Skip("requires built Blood engine")
	}
	if err := exec.Command(core, "keygen", dir).Run(); err != nil {
		t.Fatal(err)
	}
	own, err := ownID(core, dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	peer, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
	s := ApprovedService{ID: "web", Environment: "test", Revision: "1", Host: "app.test", Port: 443, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Resolver: "10.1.1.1"}
	g := accessGrant{"job", peer, "web", "test", "1", 443, now.Unix() - 1, now.Unix() + 600}
	a := &appAuthority{own: own, state: filepath.Join(dir, "generation")}
	p := appSnapshot{1, now.Unix(), own, []ApprovedService{s}, []accessGrant{g}}
	if err := a.install(p, p.Services, now); err != nil {
		t.Fatal(err)
	}
	a.deadline = now.Add(-time.Second)
	if _, ok := a.observation(other, "job", "web", false); ok {
		t.Fatal("expired authority produced a denial")
	}
	a.deadline = now.Add(25 * time.Second)
	observe := a.observer(core, dir)
	observe(peer, "job", "web", false)
	observe(other, "bad", "web", false)
	observe(other, "job", "web", true)
	for _, result := range []string{"allowed", "denied"} {
		file := filepath.Join(dir, "app-"+result+".json")
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal("unexpected proof")
		}
		who := peer
		if result == "denied" {
			who = other
		}
		observe(who, "job", "web", result == "allowed")
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var r map[string]any
		if json.Unmarshal(data, &r) != nil || r["Peer"] != who || r["Result"] != result || r["Gateway"] != own || r["Grant"] != "job" {
			t.Fatal(r)
		}
		if err := exec.Command(core, "app-proof", own, file).Run(); err != nil {
			t.Fatal(err)
		}
	}
}
