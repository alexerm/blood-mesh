package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"meshscale/directory"
)

func TestPinAcrossRestarts(t *testing.T) {
	key := filepath.Join(t.TempDir(), "device.key")
	if err := os.WriteFile(key, []byte("device"), 0600); err != nil {
		t.Fatal(err)
	}
	admin, sign, err := directory.Generate()
	if err != nil {
		t.Fatal(err)
	}
	head := func(n uint64, suffix byte) directory.Head {
		tree, err := directory.Build(sign, n, [6]byte{0xfd, suffix}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return tree.Head()
	}
	pin := pinHead(key, admin)
	for _, n := range []uint64{1, 2, 2} {
		if err := pin(head(n, 1)); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []directory.Head{head(1, 1), head(2, 2)} {
		if pinHead(key, admin)(h) == nil {
			t.Fatal("accepted rollback or conflicting head")
		}
	}
	if err := os.WriteFile(key+".head", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if pin(head(3, 1)) == nil {
		t.Fatal("ignored corrupt local head")
	}
}

func TestDirectoryCommands(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	adminKey, adminPub := path("admin.key"), path("admin.pub")
	devKey, devPub := path("dev.key"), path("dev.pub")
	if err := keygen([]string{"-type", "admin", "-private", adminKey, "-public", adminPub}); err != nil {
		t.Fatal(err)
	}
	if err := keygen([]string{"-private", devKey, "-public", devPub}); err != nil {
		t.Fatal(err)
	}
	statePath, snapshot := path("state"), path("snapshot")
	if err := initDir([]string{"-admin-private", adminKey, "-state", statePath, "-snapshot", snapshot, "-prefix", "fd42:1234:5678::/48"}); err != nil {
		t.Fatal(err)
	}
	args := []string{"-admin-private", adminKey, "-state", statePath, "-snapshot", snapshot, "-name", "laptop", "-public", devPub, "-segment", "1"}
	if err := mutate(args, false); err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile(adminPub)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := directory.Parse(public, data)
	if err != nil {
		t.Fatal(err)
	}
	if tree.Head().Version != 2 {
		t.Fatalf("version = %d", tree.Head().Version)
	}
	if _, ok := tree.Lookup("laptop"); !ok {
		t.Fatal("added device missing")
	}
	if err := mutate(args, false); err == nil {
		t.Fatal("duplicate accepted")
	}
	if err := mutate([]string{"-admin-private", adminKey, "-state", statePath, "-snapshot", snapshot, "-name", "laptop"}, true); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	tree, err = directory.Parse(public, data)
	if err != nil {
		t.Fatal(err)
	}
	if tree.Head().Version != 3 {
		t.Fatalf("version = %d", tree.Head().Version)
	}
	if _, ok := tree.Lookup("laptop"); ok {
		t.Fatal("revoked device remains")
	}
}

func TestDefaultULA(t *testing.T) {
	a, e := prefixValue("")
	if e != nil || a[0] != 0xfd {
		t.Fatalf("default ULA: %x %v", a, e)
	}
	b, e := prefixValue("")
	if e != nil || a == b {
		t.Fatal("networks share a default prefix")
	}
}

func TestIPv4FlowsExpire(t *testing.T) {
	f := newFlows()
	now := time.Now()
	f.track("old", now)
	if !f.matches("old", now) {
		t.Fatal("missing reply mapping")
	}
	if f.matches("old", now.Add(24*time.Hour)) {
		t.Fatal("stale reply mapping")
	}
	for i := 0; i <= flowLimit; i++ {
		f.track(strconv.Itoa(i), now)
	}
	if len(f.m) != flowLimit || f.matches("0", now) || !f.matches("1", now) {
		t.Fatal("unbounded or incorrect eviction")
	}
}

func TestFlowKeyMatchesIPv4TranslatedReplies(t *testing.T) {
	out := make([]byte, 48)
	out[0] = 0x60
	out[6] = 58
	out[23] = 1
	out[39] = 2
	out[40] = 128
	binary.BigEndian.PutUint16(out[44:46], 37)
	in := make([]byte, 48)
	copy(in, out)
	copy(in[8:24], out[24:40])
	copy(in[24:40], out[8:24])
	in[40] = 129
	if flowKey(out, false) == "" || flowKey(out, false) != flowKey(in, true) {
		t.Fatal("ICMP request and reply did not match")
	}
}
