package overlay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"meshscale/directory"
	"meshscale/secure"
	"net"
	"strings"
	"sync"
	"time"
)

type Client struct {
	control         net.Conn
	private         []byte
	reg             registration
	listener        net.Listener
	done            chan struct{}
	packets         chan []byte
	replies         chan response
	query, dial, mu sync.Mutex
	links           map[[16]byte]*link
	once            sync.Once
}
type link struct {
	net.Conn
	outgoing bool
}

func Connect(address string, serverPublic, adminPublic, private []byte, name string, listen net.Listener) (*Client, error) {
	return ConnectChecked(address, serverPublic, adminPublic, private, name, listen, nil)
}

// ConnectChecked calls check after verifying membership and before serving peer traffic.
func ConnectChecked(address string, serverPublic, adminPublic, private []byte, name string, listen net.Listener, check func(directory.Head) error) (*Client, error) {
	network := "tcp"
	if strings.HasPrefix(address, "unix:") {
		network = "unix"
		address = strings.TrimPrefix(address, "unix:")
	}
	var port int
	if listen != nil {
		a, ok := listen.Addr().(*net.TCPAddr)
		if !ok {
			return nil, errors.New("expected TCP peer listener")
		}
		port = a.Port
	}
	raw, err := net.DialTimeout(network, address, handshake)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			raw.Close()
		}
	}()
	raw.SetDeadline(time.Now().Add(handshake))
	conn, err := secure.Client(raw, private, serverPublic)
	if err != nil {
		return nil, err
	}
	if err = send(conn, request{Name: name, Port: port}); err != nil {
		return nil, err
	}
	var reg registration
	if err = receive(conn, &reg, 65535); err != nil {
		return nil, err
	}
	if err = directory.VerifyHead(adminPublic, 1, reg.Head); err != nil {
		return nil, err
	}
	if err = directory.Verify(reg.Head, reg.Proof); err != nil {
		return nil, err
	}
	own := reg.Proof.Record
	pub, err := secure.Public(private)
	if err != nil || len(reg.Head.Policy) != 0 || own.Name != name || !bytes.Equal(own.Key, pub) {
		return nil, denied
	}
	if check != nil {
		if err := check(reg.Head); err != nil {
			return nil, err
		}
	}
	raw.SetDeadline(time.Time{})
	c := &Client{control: conn, private: bytes.Clone(private), reg: reg, listener: listen, done: make(chan struct{}), packets: make(chan []byte, 16), replies: make(chan response), links: make(map[[16]byte]*link)}
	success = true
	go c.controlLoop()
	if listen != nil {
		go c.accept()
	}
	return c, nil
}
func (c *Client) controlLoop() {
	defer c.Close()
	for {
		var reply response
		if receive(c.control, &reply, 65535) != nil {
			return
		}
		select {
		case c.replies <- reply:
		case <-c.done:
			return
		}
	}
}
func (c *Client) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.control.Close()
		if c.listener != nil {
			c.listener.Close()
		}
		c.mu.Lock()
		for ip, p := range c.links {
			p.Close()
			delete(c.links, ip)
		}
		c.mu.Unlock()
	})
	return nil
}
func (c *Client) Done() <-chan struct{}  { return c.done }
func (c *Client) Packets() <-chan []byte { return c.packets }
func (c *Client) Peers() int             { c.mu.Lock(); defer c.mu.Unlock(); return len(c.links) }
func (c *Client) Own() directory.Record {
	r := c.reg.Proof.Record
	r.Key = bytes.Clone(r.Key)
	r.Segments = append([]uint32(nil), r.Segments...)
	return r
}
func (c *Client) lookup(q request) (response, error) {
	c.query.Lock()
	defer c.query.Unlock()
	c.control.SetWriteDeadline(time.Now().Add(handshake))
	if err := send(c.control, q); err != nil {
		c.Close()
		return response{}, err
	}
	select {
	case <-c.done:
		return response{}, net.ErrClosed
	case <-time.After(handshake):
		c.Close()
		return response{}, errors.New("lookup timeout")
	case r := <-c.replies:
		d := r.Proof.Record
		if directory.Verify(c.reg.Head, r.Proof) != nil || !shared(c.reg.Proof.Record, d) || (q.Name != "" && q.Name != d.Name) || (q.Name == "" && q.IP != d.IP) {
			return response{}, denied
		}
		return r, nil
	}
}
func (c *Client) Lookup(name string) (directory.Record, error) {
	r, err := c.lookup(request{Name: name})
	return r.Proof.Record, err
}
func (c *Client) accept() {
	slots := make(chan struct{}, 32)
	for {
		raw, err := c.listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				raw.SetDeadline(time.Now().Add(handshake))
				conn, key, e := secure.Server(raw, c.private)
				if e != nil {
					raw.Close()
					return
				}
				var p directory.Proof
				if receive(conn, &p, 65535) != nil || directory.Verify(c.reg.Head, p) != nil || !bytes.Equal(key, p.Record.Key) || !shared(c.reg.Proof.Record, p.Record) || p.Record.IP == c.reg.Proof.Record.IP {
					conn.Close()
					return
				}
				if send(conn, c.reg.Proof) != nil {
					conn.Close()
					return
				}
				c.attach(p.Record.IP, &link{conn, false})
			}()
		default:
			raw.Close()
		}
	}
}

const idle = 2 * time.Minute

func (c *Client) attach(ip [16]byte, p *link) *link {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		p.Close()
		return nil
	default:
	}
	if old := c.links[ip]; old != nil {
		own := c.reg.Proof.Record.IP
		// If both peers dial simultaneously, keep the same direction on both ends.
		if old.outgoing != p.outgoing && p.outgoing != (bytes.Compare(own[:], ip[:]) < 0) {
			p.Close()
			return old
		}
		old.Close()
	}
	c.links[ip] = p
	p.SetDeadline(time.Now().Add(idle))
	go c.readPackets(ip, p)
	return p
}
func valid(p []byte, src, dst [16]byte) bool {
	return len(p) >= 40 && len(p) <= 1280 && p[0]>>4 == 6 && int(binary.BigEndian.Uint16(p[4:])) == len(p)-40 && [16]byte(p[8:24]) == src && [16]byte(p[24:40]) == dst
}
func (c *Client) readPackets(ip [16]byte, p *link) {
	defer func() {
		p.Close()
		c.mu.Lock()
		if c.links[ip] == p {
			delete(c.links, ip)
		}
		c.mu.Unlock()
	}()
	for {
		packet, err := readFrame(p, 1280)
		if err != nil || !valid(packet, ip, c.reg.Proof.Record.IP) {
			return
		}
		p.SetReadDeadline(time.Now().Add(idle))
		select {
		case c.packets <- packet:
		case <-c.done:
			return
		default:
		}
	}
}
func (c *Client) peer(ip [16]byte) (*link, error) {
	c.dial.Lock()
	defer c.dial.Unlock()
	c.mu.Lock()
	p := c.links[ip]
	c.mu.Unlock()
	if p != nil {
		return p, nil
	}
	r, err := c.lookup(request{IP: ip})
	if err != nil {
		return nil, err
	}
	if r.Address == "" {
		return nil, errors.New("peer has no listener")
	}
	raw, err := net.DialTimeout("tcp", r.Address, handshake)
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(handshake))
	conn, err := secure.Client(raw, c.private, r.Proof.Record.Key)
	if err != nil {
		return nil, err
	}
	var proof directory.Proof
	if send(conn, c.reg.Proof) != nil || receive(conn, &proof, 65535) != nil || directory.Verify(c.reg.Head, proof) != nil || proof.Record.IP != ip {
		conn.Close()
		return nil, denied
	}
	p = c.attach(ip, &link{conn, true})
	if p == nil {
		return nil, net.ErrClosed
	}
	return p, nil
}
func (c *Client) Send(packet []byte) error {
	if len(packet) < 40 {
		return denied
	}
	dst := [16]byte(packet[24:40])
	if !valid(packet, c.reg.Proof.Record.IP, dst) || dst == c.reg.Proof.Record.IP {
		return denied
	}
	p, err := c.peer(dst)
	if err != nil {
		return err
	}
	p.SetReadDeadline(time.Now().Add(idle))
	p.SetWriteDeadline(time.Now().Add(handshake))
	if err = writeFrame(p, packet); err != nil {
		p.Close()
	}
	return err
}
