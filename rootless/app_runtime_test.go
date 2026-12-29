package main

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAppAuthority(t *testing.T) {
	now := time.Now()
	peer := strings.Repeat("a", 64)
	s := ApprovedService{ID: "web", Environment: "test", Revision: "1", Host: "app.test", Port: 443, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, Resolver: "10.1.1.1"}
	g := accessGrant{"job", peer, "web", "test", "1", 443, now.Unix() - 1, now.Unix() + 600}
	a := &appAuthority{own: strings.Repeat("b", 64), state: t.TempDir() + "/generation"}
	p := appSnapshot{1, now.Unix(), a.own, []ApprovedService{s}, []accessGrant{g}}
	if a.install(p, nil, now) == nil {
		t.Fatal("missing consent")
	}
	if err := a.install(p, p.Services, now); err != nil {
		t.Fatal(err)
	}
	if a.install(p, p.Services, now) == nil {
		t.Fatal("replay")
	}
	if _, _, err := a.authorize(peer, "job", "web"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.authorize(a.own, "job", "web"); err == nil {
		t.Fatal("copied grant")
	}
	b := &appAuthority{own: a.own, state: a.state}
	if b.install(p, p.Services, now) == nil {
		t.Fatal("restart replay")
	}
	p.Generation++
	p.Issued -= 31
	if a.install(p, p.Services, now) == nil {
		t.Fatal("stale")
	}
	p.Issued = now.Unix()
	p.Grants = nil
	if err := a.install(p, p.Services, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.authorize(peer, "job", "web"); err == nil {
		t.Fatal("revoked")
	}
}

func TestRecordPublication(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/record"
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sig", []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	// Model a writer that completes the rename during the first verification.
	check := dir + "/verify"
	if err := os.WriteFile(check, []byte("#!/bin/sh\nif ! cmp -s \"$3\" \"$3.sig\"; then cp \"$3.sig\" \"$2/record\"; exit 1; fi\n"), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := verifiedRecord(check, dir, path)
	if err != nil || string(data) != "new" {
		t.Fatal("failed to load completed record", err)
	}
}

func TestWorkerPin(t *testing.T) {
	peer := strings.Repeat("a", 64)
	gateway := strings.Repeat("b", 64)
	profile := []byte(`{"Peer":"` + peer + `","GatewayID":"` + gateway + `"}`)
	if pin, err := workerPin(profile, peer); err != nil || pin != "workerfd:3:"+gateway {
		t.Fatal(pin, err)
	}
	for _, bad := range [][]byte{[]byte("{}"), []byte(`{"Peer":"` + peer + `"}`), profile} {
		if _, err := workerPin(bad, gateway); err == nil {
			t.Fatal("unbound profile")
		}
	}
}
