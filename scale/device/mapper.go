// Package device provides packet devices and device-local IPv4 aliases.
package device

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

var ownAlias = [4]byte{100, 64, 0, 1}

// Mapper translates packets addressed to the local node. Aliases are local to
// one mapper, stable for its lifetime, and allocated lazily from 100.64.0.0/16.
// The mapping is limited to 65,534 peers and is safe for concurrent use.
type Mapper struct {
	mu      sync.Mutex
	own     [16]byte
	byPeer  map[[16]byte][4]byte
	byAlias map[[4]byte][16]byte
	next    uint32
}

func NewMapper(own [16]byte) *Mapper {
	return &Mapper{own: own, byPeer: make(map[[16]byte][4]byte), byAlias: make(map[[4]byte][16]byte), next: 2}
}

func (m *Mapper) Alias(peer [16]byte) ([4]byte, error) {
	if peer == m.own {
		return ownAlias, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.byPeer[peer]; ok {
		return a, nil
	}
	if m.next > 65535 {
		return [4]byte{}, errors.New("device: IPv4 alias pool exhausted")
	}
	a := [4]byte{100, 64, byte(m.next >> 8), byte(m.next)}
	m.next++
	m.byPeer[peer] = a
	m.byAlias[a] = peer
	return a, nil
}

func (m *Mapper) peer(a [4]byte) ([16]byte, error) {
	if a == ownAlias {
		return m.own, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.byAlias[a]
	if !ok {
		return p, errors.New("device: unknown IPv4 alias")
	}
	return p, nil
}

// ToIPv6 translates an unfragmented IPv4 TCP, UDP, or ICMP echo packet.
func (m *Mapper) ToIPv6(p []byte) ([]byte, error) {
	if len(p) < 20 || p[0] != 0x45 || int(binary.BigEndian.Uint16(p[2:4])) != len(p) || len(p) > 65535 || binary.BigEndian.Uint16(p[6:8])&0xbfff != 0 {
		return nil, errors.New("device: invalid, fragmented, or option-bearing IPv4 packet")
	}
	if [4]byte(p[12:16]) != ownAlias {
		return nil, errors.New("device: IPv4 source is not local")
	}
	proto := p[9]
	payload := p[20:]
	if err := validateTransport(proto, payload, false); err != nil {
		return nil, err
	}
	dest, err := m.peer([4]byte(p[16:20]))
	if err != nil {
		return nil, err
	}
	v6 := make([]byte, 40+len(payload))
	v6[0] = 0x60 | p[1]>>4
	v6[1] = p[1] << 4
	binary.BigEndian.PutUint16(v6[4:6], uint16(len(payload)))
	v6[6] = proto
	v6[7] = p[8]
	copy(v6[8:24], m.own[:])
	copy(v6[24:40], dest[:])
	copy(v6[40:], payload)
	if proto == 1 {
		v6[6] = 58
		if v6[40] == 8 {
			v6[40] = 128
		} else {
			v6[40] = 129
		}
	}
	setTransportChecksum(v6[8:24], v6[24:40], v6[6], v6[40:])
	return v6, nil
}

// ToIPv4 translates an unfragmented IPv6 TCP, UDP, or ICMP echo packet
// addressed to the local node. Unsupported extension headers are rejected.
func (m *Mapper) ToIPv4(p []byte) ([]byte, error) {
	if len(p) < 40 || p[0]>>4 != 6 || int(binary.BigEndian.Uint16(p[4:6])) != len(p)-40 || len(p)-40 > 65515 {
		return nil, errors.New("device: invalid IPv6 packet")
	}
	if [16]byte(p[24:40]) != m.own {
		return nil, errors.New("device: IPv6 destination is not local")
	}
	proto := p[6]
	payload := p[40:]
	if err := validateTransport(proto, payload, true); err != nil {
		return nil, err
	}
	src, err := m.Alias([16]byte(p[8:24]))
	if err != nil {
		return nil, err
	}
	v4 := make([]byte, 20+len(payload))
	v4[0] = 0x45
	v4[1] = p[0]<<4 | p[1]>>4
	binary.BigEndian.PutUint16(v4[2:4], uint16(len(v4)))
	v4[8] = p[7]
	v4[9] = proto
	copy(v4[12:16], src[:])
	copy(v4[16:20], ownAlias[:])
	copy(v4[20:], payload)
	if proto == 58 {
		v4[9] = 1
		if v4[20] == 128 {
			v4[20] = 8
		} else {
			v4[20] = 0
		}
	}
	setTransportChecksum(v4[12:16], v4[16:20], v4[9], v4[20:])
	binary.BigEndian.PutUint16(v4[10:12], checksum(v4[:20]))
	return v4, nil
}

func validateTransport(proto byte, p []byte, v6 bool) error {
	switch proto {
	case 6:
		if len(p) < 20 || int(p[12]>>4)*4 < 20 || int(p[12]>>4)*4 > len(p) {
			return errors.New("device: invalid TCP header")
		}
	case 17:
		if len(p) < 8 || int(binary.BigEndian.Uint16(p[4:6])) != len(p) {
			return errors.New("device: invalid UDP length")
		}
	case 1:
		if v6 || len(p) < 8 || (p[0] != 0 && p[0] != 8) || p[1] != 0 {
			return errors.New("device: unsupported ICMP message")
		}
	case 58:
		if !v6 || len(p) < 8 || (p[0] != 128 && p[0] != 129) || p[1] != 0 {
			return errors.New("device: unsupported ICMPv6 message")
		}
	default:
		return fmt.Errorf("device: unsupported IP protocol %d", proto)
	}
	return nil
}

func checksum(p []byte) uint16 {
	var s uint32
	for len(p) >= 2 {
		s += uint32(binary.BigEndian.Uint16(p))
		p = p[2:]
	}
	if len(p) == 1 {
		s += uint32(p[0]) << 8
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}
func transportChecksum(src, dst []byte, proto byte, p []byte) uint16 {
	pseudo := make([]byte, 0, len(src)+len(dst)+8+len(p))
	pseudo = append(pseudo, src...)
	pseudo = append(pseudo, dst...)
	if len(src) == 16 {
		pseudo = append(pseudo, byte(len(p)>>24), byte(len(p)>>16), byte(len(p)>>8), byte(len(p)), 0, 0, 0, proto)
	} else {
		pseudo = append(pseudo, 0, proto, byte(len(p)>>8), byte(len(p)))
	}
	pseudo = append(pseudo, p...)
	return checksum(pseudo)
}
func setTransportChecksum(src, dst []byte, proto byte, p []byte) {
	off := 2
	if proto == 6 {
		off = 16
	} else if proto == 17 {
		off = 6
	}
	p[off] = 0
	p[off+1] = 0
	var c uint16
	if proto == 1 {
		c = checksum(p)
	} else {
		c = transportChecksum(src, dst, proto, p)
	}
	if proto == 17 && c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(p[off:], c)
}
