package directory

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
)

var prefix = [6]byte{0xfd, 1, 2, 3, 4, 5}

func record(i int) Record {
	key := make([]byte, 8)
	binary.BigEndian.PutUint64(key, uint64(i+1))
	return Record{Name: fmt.Sprintf("device-%d", i), Key: key, IP: Address(prefix, key), Segments: []uint32{1, uint32(i + 2)}}
}
func keys(t *testing.T) ([]byte, []byte) {
	t.Helper()
	pub, priv, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}
func build(t *testing.T, priv []byte, records []Record) *Tree {
	t.Helper()
	tree, err := Build(priv, 7, prefix, []byte("policy"), records)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestRoundTripAndTampering(t *testing.T) {
	pub, priv := keys(t)
	records := []Record{record(0), record(1), record(2)}
	tree := build(t, priv, records)
	head := tree.Head()
	p, ok := tree.Lookup(records[2].Name)
	if !ok {
		t.Fatal("missing name")
	}
	byIP, ok := tree.LookupIP(records[2].IP)
	if !ok || byIP.Record.Name != p.Record.Name {
		t.Fatal("missing IP")
	}
	data, err := json.Marshal(struct {
		Head  Head
		Proof Proof
	}{head, p})
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Head  Head
		Proof Proof
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if err := VerifyHead(pub, 7, wire.Head); err != nil {
		t.Fatal(err)
	}
	if err := Verify(wire.Head, wire.Proof); err != nil {
		t.Fatal(err)
	}
	if VerifyHead(pub, 8, head) == nil {
		t.Fatal("accepted old version")
	}
	for _, edit := range []func(*Head){
		func(h *Head) { h.Version++ }, func(h *Head) { h.Prefix[0]++ }, func(h *Head) { h.Policy[0]++ }, func(h *Head) { h.Root[0]++ }, func(h *Head) { h.Count++ },
		func(h *Head) { h.Ed25519Signature[0]++ }, func(h *Head) { h.MLDSA87Signature[0]++ },
	} {
		h := tree.Head()
		edit(&h)
		if VerifyHead(pub, 0, h) == nil {
			t.Fatal("accepted changed head")
		}
	}
	for _, edit := range []func(*Proof){func(p *Proof) { p.Record.Name += "x" }, func(p *Proof) { p.Record.Key[0]++ }, func(p *Proof) { p.Record.Segments[0]++ }, func(p *Proof) { p.Index = 3 }, func(p *Proof) { p.Siblings[0][0]++ }, func(p *Proof) { p.Siblings = append(p.Siblings, [32]byte{}) }} {
		p, _ := tree.Lookup(records[2].Name)
		edit(&p)
		if Verify(head, p) == nil {
			t.Fatal("accepted changed proof")
		}
	}
	records[2].Key[0]++
	records[2].Segments[0]++
	head.Policy[0]++
	p.Record.Key[0]++
	fresh := tree.Head()
	proof, _ := tree.Lookup("device-2")
	if err := VerifyHead(pub, 7, fresh); err != nil {
		t.Fatal(err)
	}
	if err := Verify(fresh, proof); err != nil {
		t.Fatal(err)
	}
}

func TestValidationAndEmpty(t *testing.T) {
	pub, priv := keys(t)
	a := record(0)
	b := record(1)
	badName := a
	badName.Name = ""
	badIP := a
	badIP.IP[15]++
	badKey := a
	badKey.Key = nil
	badSegments := a
	badSegments.Segments = []uint32{1, 1}
	duplicateName := b
	duplicateName.Name = a.Name
	duplicateIP := a
	duplicateIP.Name = "other"
	for _, records := range [][]Record{{badName}, {badIP}, {badKey}, {badSegments}, {a, duplicateName}, {a, duplicateIP}} {
		if _, err := Build(priv, 1, prefix, nil, records); err == nil {
			t.Fatal("accepted invalid records")
		}
	}
	if _, err := Build(nil, 1, prefix, nil, nil); err == nil {
		t.Fatal("accepted invalid private key")
	}
	tree := build(t, priv, nil)
	if err := VerifyHead(pub, 7, tree.Head()); err != nil {
		t.Fatal(err)
	}
	if _, ok := tree.Lookup("missing"); ok {
		t.Fatal("found missing record")
	}
	if Verify(tree.Head(), Proof{}) == nil {
		t.Fatal("accepted empty tree proof")
	}
}

func TestFiftyThousandRecords(t *testing.T) {
	pub, priv := keys(t)
	records := make([]Record, 50000)
	for i := range records {
		records[i] = record(i)
	}
	tree := build(t, priv, records)
	head := tree.Head()
	if err := VerifyHead(pub, 7, head); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1, 12345, 49999} {
		p, ok := tree.LookupIP(records[i].IP)
		if !ok || p.Record.Name != records[i].Name {
			t.Fatalf("missing %d", i)
		}
		if err := Verify(head, p); err != nil {
			t.Fatal(err)
		}
		if len(p.Siblings) > 16 {
			t.Fatalf("unexpected proof length %d", len(p.Siblings))
		}
	}
}
