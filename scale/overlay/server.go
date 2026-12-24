// Package overlay connects authenticated IPv6 peers on demand.
package overlay

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"meshscale/directory"
	"meshscale/secure"
	"net"
	"strconv"
	"sync"
	"time"
)

const handshake = 10 * time.Second

var denied = errors.New("unknown or unauthorized device")

type request struct {
	Name string
	IP   [16]byte
	Port int
}
type response struct {
	Proof   directory.Proof
	Address string
}
type registration struct {
	Head  directory.Head
	Proof directory.Proof
}
type entry struct {
	address string
	raw     net.Conn
}
type Server struct {
	mu      sync.RWMutex
	tree    *directory.Tree
	private []byte
	live    map[[16]byte]*entry
}

func NewServer(tree *directory.Tree, private []byte) *Server {
	return &Server{tree: tree, private: private, live: make(map[[16]byte]*entry)}
}
func (s *Server) Count() int { s.mu.RLock(); defer s.mu.RUnlock(); return len(s.live) }
func (s *Server) Update(tree *directory.Tree) error {
	s.mu.Lock()
	if tree.Head().Version <= s.tree.Head().Version || tree.Head().Prefix != s.tree.Head().Prefix || len(tree.Head().Policy) != 0 {
		s.mu.Unlock()
		return errors.New("invalid directory update")
	}
	old := s.live
	s.tree = tree
	s.live = make(map[[16]byte]*entry)
	s.mu.Unlock()
	for _, e := range old {
		e.raw.Close()
	}
	return nil
}
func (s *Server) Serve(l net.Listener) error {
	pending := make(chan struct{}, 128)
	for {
		raw, err := l.Accept()
		if err != nil {
			return err
		}
		select {
		case pending <- struct{}{}:
			go s.handle(raw, pending)
		default:
			raw.Close()
		}
	}
}
func shared(a, b directory.Record) bool {
	for _, x := range a.Segments {
		for _, y := range b.Segments {
			if x == y && x != 0 {
				return true
			}
		}
	}
	return false
}
func writeFrame(c net.Conn, p []byte) error {
	if len(p) > 65535 || len(p) == 0 {
		return errors.New("invalid frame size")
	}
	b := make([]byte, len(p)+2)
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	n, err := c.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
func readFrame(c net.Conn, limit int) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n == 0 || n > limit {
		return nil, errors.New("invalid frame length")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(c, p)
	return p, err
}
func send(c net.Conn, v any) error {
	p, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFrame(c, p)
}
func receive(c net.Conn, v any, limit int) error {
	p, err := readFrame(c, limit)
	if err != nil {
		return err
	}
	return json.Unmarshal(p, v)
}
func (s *Server) handle(raw net.Conn, pending chan struct{}) {
	defer raw.Close()
	started := false
	defer func() {
		if !started {
			<-pending
		}
	}()
	raw.SetDeadline(time.Now().Add(handshake))
	c, key, err := secure.Server(raw, s.private)
	if err != nil {
		return
	}
	s.mu.RLock()
	tree := s.tree
	s.mu.RUnlock()
	h := tree.Head()
	own, ok := tree.LookupIP(directory.Address(h.Prefix, key))
	if !ok || !bytes.Equal(own.Record.Key, key) || len(h.Policy) != 0 {
		return
	}
	var hello request
	if receive(c, &hello, 1024) != nil || hello.Name != own.Record.Name || hello.Port < 0 || hello.Port > 65535 {
		return
	}
	e := &entry{raw: raw}
	if hello.Port != 0 {
		host := "127.0.0.1"
		if a, ok := raw.RemoteAddr().(*net.TCPAddr); ok {
			host = a.IP.String()
		}
		e.address = net.JoinHostPort(host, strconv.Itoa(hello.Port))
	}
	ip := own.Record.IP
	s.mu.Lock()
	if s.tree != tree || s.live[ip] != nil {
		s.mu.Unlock()
		return
	}
	s.live[ip] = e
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.live[ip] == e {
			delete(s.live, ip)
		}
		s.mu.Unlock()
	}()
	if send(c, registration{h, own}) != nil {
		return
	}
	started = true
	<-pending
	raw.SetDeadline(time.Time{})
	for {
		var q request
		if receive(c, &q, 1024) != nil {
			return
		}
		var proof directory.Proof
		if q.Name != "" {
			proof, ok = tree.Lookup(q.Name)
		} else {
			proof, ok = tree.LookupIP(q.IP)
		}
		var resp response
		if ok && shared(own.Record, proof.Record) {
			s.mu.RLock()
			target := s.live[proof.Record.IP]
			s.mu.RUnlock()
			if target != nil {
				resp = response{proof, target.address}
			}
		}
		c.SetWriteDeadline(time.Now().Add(handshake))
		if send(c, resp) != nil {
			return
		}
	}
}
