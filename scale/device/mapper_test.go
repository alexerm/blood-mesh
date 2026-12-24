package device

import (
	"encoding/binary"
	"sync"
	"testing"
)

// checkSum is an independent byte-by-byte Internet checksum oracle.
func checkSum(parts ...[]byte) uint16 {
	var sum uint64
	var high bool = true
	for _, part := range parts {
		for _, b := range part {
			if high {
				sum += uint64(b) << 8
			} else {
				sum += uint64(b)
			}
			high = !high
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + sum>>16
	}
	return ^uint16(sum)
}

func TestTranslation(t *testing.T) {
	a := [16]byte{0xfd, 1, 2, 3, 4, 5, 15: 1}
	b := a
	b[15] = 2
	ma, mb := NewMapper(a), NewMapper(b)
	alias, err := ma.Alias(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, proto := range []byte{1, 6, 17} {
		n := 8
		if proto == 6 {
			n = 20
		}
		p := make([]byte, 20+n+3)
		p[0] = 0x45
		p[8] = 37
		p[9] = proto
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		copy(p[12:16], []byte{100, 64, 0, 1})
		copy(p[16:20], alias[:])
		if proto == 1 {
			p[20] = 8
		}
		if proto == 6 {
			p[32] = 0x50
		}
		if proto == 17 {
			binary.BigEndian.PutUint16(p[24:], uint16(n+3))
		}
		v6, err := ma.ToIPv6(p)
		if err != nil {
			t.Fatalf("proto %d: %v", proto, err)
		}
		if v6[0]>>4 != 6 || v6[7] != 37 || [16]byte(v6[8:24]) != a || [16]byte(v6[24:40]) != b {
			t.Fatalf("bad IPv6 header %x", v6[:40])
		}
		pseudo := []byte{0, 0, byte((len(v6) - 40) >> 8), byte(len(v6) - 40), 0, 0, 0, v6[6]}
		if checkSum(v6[8:40], pseudo, v6[40:]) != 0 {
			t.Fatalf("bad IPv6 transport checksum for %d", proto)
		}
		v4, err := mb.ToIPv4(v6)
		if err != nil {
			t.Fatal(err)
		}
		if v4[0] != 0x45 || v4[9] != proto || v4[8] != 37 || checkSum(v4[:20]) != 0 {
			t.Fatalf("bad IPv4 header %x", v4[:20])
		}
		if proto == 1 && v4[20] != 8 {
			t.Fatal("incorrect ICMP translation")
		}
		if proto == 1 && checkSum(v4[20:]) != 0 {
			t.Fatal("bad ICMP checksum")
		}
		pseudo4 := []byte{0, proto, byte((len(v4) - 20) >> 8), byte(len(v4) - 20)}
		if proto != 1 && checkSum(v4[12:20], pseudo4, v4[20:]) != 0 {
			t.Fatal("bad transport checksum")
		}
	}
}

func TestAliasConcurrencyAndLimit(t *testing.T) {
	m := NewMapper([16]byte{0xfd})
	peer := [16]byte{0xfd, 15: 1}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a, e := m.Alias(peer); e != nil || a != [4]byte{100, 64, 0, 2} {
				t.Errorf("alias %v: %v", a, e)
			}
		}()
	}
	wg.Wait()
	for i := 2; i <= 65534; i++ {
		p := [16]byte{0xfd}
		binary.BigEndian.PutUint32(p[12:], uint32(i))
		if _, err := m.Alias(p); err != nil {
			t.Fatalf("peer %d: %v", i, err)
		}
	}
	if _, err := m.Alias([16]byte{1}); err == nil {
		t.Fatal("alias limit not enforced")
	}
	if a, err := m.Alias(peer); err != nil || a != [4]byte{100, 64, 0, 2} {
		t.Fatal("existing alias unavailable after exhaustion")
	}
}

func TestMalformedPacketsDoNotAllocate(t *testing.T) {
	own := [16]byte{0xfd, 15: 1}
	m := NewMapper(own)
	for _, tc := range []struct {
		proto   byte
		payload []byte
	}{{6, make([]byte, 19)}, {17, make([]byte, 8)}, {58, []byte{1, 0, 0, 0, 0, 0, 0, 0}}, {44, make([]byte, 8)}} {
		p := make([]byte, 40+len(tc.payload))
		p[0] = 0x60
		p[6] = tc.proto
		binary.BigEndian.PutUint16(p[4:], uint16(len(tc.payload)))
		p[8] = 0xfd
		p[23] = 2
		copy(p[24:40], own[:])
		copy(p[40:], tc.payload)
		if _, err := m.ToIPv4(p); err == nil {
			t.Errorf("protocol %d accepted", tc.proto)
		}
	}
	if len(m.byPeer) != 0 {
		t.Fatal("invalid packets allocated aliases")
	}
}

func TestMalformedAndAliases(t *testing.T) {
	own := [16]byte{0xfd, 15: 1}
	m := NewMapper(own)
	if a, e := m.Alias(own); e != nil || a != [4]byte{100, 64, 0, 1} {
		t.Fatal(a, e)
	}
	if _, e := m.ToIPv4([]byte{0x60}); e == nil {
		t.Fatal("short IPv6 accepted")
	}
	if _, e := m.ToIPv6([]byte{0x45}); e == nil {
		t.Fatal("short IPv4 accepted")
	}
	if len(m.byPeer) != 0 {
		t.Fatal("malformed packet allocated an alias")
	}
	p := make([]byte, 40)
	p[0] = 0x60
	p[6] = 44
	copy(p[24:], own[:])
	if _, e := m.ToIPv4(p); e == nil {
		t.Fatal("fragment accepted")
	}
	if len(m.byPeer) != 0 {
		t.Fatal("unsupported packet allocated an alias")
	}
}
