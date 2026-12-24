// Package directory implements an immutable signed directory of mesh devices.
package directory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type Record struct {
	Name     string
	IP       [16]byte
	Key      []byte
	Segments []uint32
}

// Head is authenticated with both signatures. VerifyHead must be called before Verify.
type Head struct {
	Version          uint64
	Prefix           [6]byte
	Policy           []byte
	Root             [32]byte
	Count            uint64
	Ed25519Signature []byte
	MLDSA87Signature []byte
}

type Proof struct {
	Record   Record
	Index    uint64
	Siblings [][32]byte
}

type Tree struct {
	head    Head
	records []Record
	levels  [][][32]byte
	byName  map[string]int
	byIP    map[[16]byte]int
}

// Generate returns concatenated Ed25519 and ML-DSA-87 public and private keys.
func Generate() (public, private []byte, err error) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pqPub, pqPriv, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return append(edPub, pqPub.Bytes()...), append(edPriv, pqPriv.Bytes()...), nil
}

// Address derives the 80-bit host portion from the complete device key.
func Address(prefix [6]byte, key []byte) [16]byte {
	h := sha512.New512_256()
	h.Write([]byte("blood-mesh/directory/address/v1\x00"))
	h.Write(key)
	sum := h.Sum(nil)
	var ip [16]byte
	copy(ip[:6], prefix[:])
	copy(ip[6:], sum[:10])
	return ip
}

func cloneRecord(r Record) Record {
	r.Key = bytes.Clone(r.Key)
	r.Segments = append([]uint32(nil), r.Segments...)
	return r
}

func validateRecord(prefix [6]byte, r Record) error {
	if r.Name == "" || !utf8.ValidString(r.Name) {
		return errors.New("empty or invalid name")
	}
	if len(r.Key) == 0 {
		return errors.New("empty device key")
	}
	if Address(prefix, r.Key) != r.IP {
		return errors.New("address does not match key and prefix")
	}
	seen := make(map[uint32]struct{}, len(r.Segments))
	for _, segment := range r.Segments {
		if _, ok := seen[segment]; ok {
			return errors.New("duplicate segment")
		}
		seen[segment] = struct{}{}
	}
	return nil
}

func appendBytes(b, data []byte) []byte {
	b = binary.BigEndian.AppendUint64(b, uint64(len(data)))
	return append(b, data...)
}
func leaf(r Record) [32]byte {
	b := []byte("blood-mesh/directory/leaf/v1\x00")
	b = appendBytes(b, []byte(r.Name))
	b = append(b, r.IP[:]...)
	b = appendBytes(b, r.Key)
	b = binary.BigEndian.AppendUint64(b, uint64(len(r.Segments)))
	for _, s := range r.Segments {
		b = binary.BigEndian.AppendUint32(b, s)
	}
	return sha512.Sum512_256(b)
}
func node(left, right [32]byte) [32]byte {
	b := make([]byte, 0, 100)
	b = append(b, "blood-mesh/directory/node/v1\x00"...)
	b = append(b, left[:]...)
	b = append(b, right[:]...)
	return sha512.Sum512_256(b)
}
func headMessage(h Head) []byte {
	b := []byte("blood-mesh/directory/head/v1\x00")
	b = binary.BigEndian.AppendUint64(b, h.Version)
	b = append(b, h.Prefix[:]...)
	b = binary.BigEndian.AppendUint64(b, h.Count)
	b = append(b, h.Root[:]...)
	policyHash := sha512.Sum512_256(h.Policy)
	return append(b, policyHash[:]...)
}

func Build(private []byte, version uint64, prefix [6]byte, policy []byte, records []Record) (*Tree, error) {
	if len(private) != ed25519.PrivateKeySize+mldsa87.PrivateKeySize {
		return nil, errors.New("invalid private key length")
	}
	edPriv := ed25519.PrivateKey(private[:ed25519.PrivateKeySize])
	if !bytes.Equal(edPriv, ed25519.NewKeyFromSeed(edPriv[:ed25519.SeedSize])) {
		return nil, errors.New("invalid Ed25519 private key")
	}
	var pqPriv mldsa87.PrivateKey
	if err := pqPriv.UnmarshalBinary(private[ed25519.PrivateKeySize:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA private key: %w", err)
	}
	t, err := index(version, prefix, policy, records)
	if err != nil {
		return nil, err
	}
	msg := headMessage(t.head)
	t.head.Ed25519Signature = ed25519.Sign(edPriv, msg)
	t.head.MLDSA87Signature = make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(&pqPriv, msg, nil, true, t.head.MLDSA87Signature); err != nil {
		return nil, err
	}
	return t, nil
}

func index(version uint64, prefix [6]byte, policy []byte, records []Record) (*Tree, error) {
	t := &Tree{head: Head{Version: version, Prefix: prefix, Policy: bytes.Clone(policy), Count: uint64(len(records))}, records: make([]Record, len(records)), byName: make(map[string]int, len(records)), byIP: make(map[[16]byte]int, len(records))}
	for i, r := range records {
		if err := validateRecord(prefix, r); err != nil {
			return nil, fmt.Errorf("record %d: %w", i, err)
		}
		t.records[i] = cloneRecord(r)
	}
	sort.Slice(t.records, func(i, j int) bool { return t.records[i].Name < t.records[j].Name })
	leaves := make([][32]byte, len(records))
	for i, r := range t.records {
		if _, ok := t.byName[r.Name]; ok {
			return nil, errors.New("duplicate name")
		}
		if _, ok := t.byIP[r.IP]; ok {
			return nil, errors.New("duplicate address or key")
		}
		t.byName[r.Name] = i
		t.byIP[r.IP] = i
		leaves[i] = leaf(r)
	}
	if len(leaves) == 0 {
		t.head.Root = sha512.Sum512_256([]byte("blood-mesh/directory/empty/v1\x00"))
	} else {
		t.levels = append(t.levels, leaves)
		for len(leaves) > 1 {
			next := make([][32]byte, (len(leaves)+1)/2)
			for i := range next {
				left := leaves[2*i]
				right := left
				if 2*i+1 < len(leaves) {
					right = leaves[2*i+1]
				}
				next[i] = node(left, right)
			}
			t.levels = append(t.levels, next)
			leaves = next
		}
		t.head.Root = leaves[0]
	}
	return t, nil
}

type snapshot struct {
	Head    Head
	Records []Record
}

func (t *Tree) MarshalBinary() ([]byte, error) { return json.Marshal(snapshot{t.head, t.records}) }
func Parse(public, data []byte) (*Tree, error) {
	var s snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	h := s.Head
	if err := VerifyHead(public, 1, h); err != nil {
		return nil, err
	}
	if h.Count != uint64(len(s.Records)) {
		return nil, errors.New("directory length mismatch")
	}
	t, err := index(h.Version, h.Prefix, h.Policy, s.Records)
	if err != nil {
		return nil, err
	}
	if t.head.Root != h.Root {
		return nil, errors.New("directory root mismatch")
	}
	t.head = h
	return t, nil
}

func (t *Tree) Head() Head {
	h := t.head
	h.Policy = bytes.Clone(h.Policy)
	h.Ed25519Signature = bytes.Clone(h.Ed25519Signature)
	h.MLDSA87Signature = bytes.Clone(h.MLDSA87Signature)
	return h
}
func (t *Tree) proof(i int) Proof {
	p := Proof{Record: cloneRecord(t.records[i]), Index: uint64(i)}
	for _, level := range t.levels[:len(t.levels)-1] {
		sibling := i ^ 1
		if sibling >= len(level) {
			sibling = i
		}
		p.Siblings = append(p.Siblings, level[sibling])
		i /= 2
	}
	return p
}
func (t *Tree) Lookup(name string) (Proof, bool) {
	i, ok := t.byName[name]
	if !ok {
		return Proof{}, false
	}
	return t.proof(i), true
}
func (t *Tree) LookupIP(ip [16]byte) (Proof, bool) {
	i, ok := t.byIP[ip]
	if !ok {
		return Proof{}, false
	}
	return t.proof(i), true
}

func VerifyHead(public []byte, minVersion uint64, h Head) error {
	if len(public) != ed25519.PublicKeySize+mldsa87.PublicKeySize {
		return errors.New("invalid public key length")
	}
	if h.Version < minVersion {
		return errors.New("directory version is too old")
	}
	var pqPub mldsa87.PublicKey
	if err := pqPub.UnmarshalBinary(public[ed25519.PublicKeySize:]); err != nil {
		return fmt.Errorf("invalid ML-DSA public key: %w", err)
	}
	msg := headMessage(h)
	if !ed25519.Verify(ed25519.PublicKey(public[:ed25519.PublicKeySize]), msg, h.Ed25519Signature) {
		return errors.New("invalid Ed25519 signature")
	}
	if !mldsa87.Verify(&pqPub, msg, nil, h.MLDSA87Signature) {
		return errors.New("invalid ML-DSA signature")
	}
	return nil
}

// Verify checks membership against an already authenticated head.
func Verify(h Head, p Proof) error {
	if err := validateRecord(h.Prefix, p.Record); err != nil {
		return err
	}
	if h.Count == 0 || p.Index >= h.Count {
		return errors.New("invalid proof index")
	}
	value := leaf(p.Record)
	index, width := p.Index, h.Count
	step := 0
	for width > 1 {
		if step >= len(p.Siblings) {
			return errors.New("short proof")
		}
		sibling := p.Siblings[step]
		if index&1 == 1 {
			value = node(sibling, value)
		} else {
			if index+1 == width && sibling != value {
				return errors.New("invalid duplicated node")
			}
			value = node(value, sibling)
		}
		index /= 2
		width = width/2 + width%2
		step++
	}
	if step != len(p.Siblings) || value != h.Root {
		return errors.New("invalid proof")
	}
	return nil
}
