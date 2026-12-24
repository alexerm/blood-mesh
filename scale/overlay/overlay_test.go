package overlay

import (
	"bytes"
	"meshscale/directory"
	"meshscale/secure"
	"net"
	"testing"
	"time"
)

func TestMembershipAndRevocation(t *testing.T) {
	admin, sign, err := directory.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := secure.Generate()
	if err != nil {
		t.Fatal(err)
	}
	prefix := [6]byte{0xfd, 1}
	var records []directory.Record
	var keys [][]byte
	for i, name := range []string{"a", "b", "isolated"} {
		pk, sk, err := secure.Generate()
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, directory.Record{Name: name, Key: pk, IP: directory.Address(prefix, pk), Segments: []uint32{uint32(1 + i/2)}})
		keys = append(keys, sk)
	}
	build := func(version uint64, rs []directory.Record) *directory.Tree {
		tree, e := directory.Build(sign, version, prefix, nil, rs)
		if e != nil {
			t.Fatal(e)
		}
		data, e := tree.MarshalBinary()
		if e != nil {
			t.Fatal(e)
		}
		altered := bytes.Replace(data, []byte("isolated"), []byte("modified"), 1)
		if !bytes.Equal(data, altered) {
			if _, e = directory.Parse(admin, altered); e == nil {
				t.Fatal("accepted changed directory")
			}
		}
		tree, e = directory.Parse(admin, data)
		if e != nil {
			t.Fatal(e)
		}
		return tree
	}
	tree := build(1, records)
	server := NewServer(tree, priv)
	listen := func() net.Listener {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	l := listen()
	go server.Serve(l)
	connect := func(i int) (*Client, error) {
		return Connect(l.Addr().String(), pub, admin, keys[i], records[i].Name, listen())
	}
	var clients []*Client
	for i := range records {
		c, e := connect(i)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	a, b := clients[0], clients[1]
	if _, e := a.Lookup("isolated"); e == nil {
		t.Fatal("cross-segment lookup")
	}
	if a.Peers() != 0 {
		t.Fatal("unexpected tunnel before first packet")
	}
	packet := make([]byte, 40)
	packet[0] = 0x60
	packet[6] = 59
	copy(packet[8:], records[2].IP[:])
	copy(packet[24:], records[1].IP[:])
	if a.Send(packet) == nil {
		t.Fatal("wrong sender accepted")
	}
	copy(packet[8:], records[0].IP[:])
	if e := a.Send(packet); e != nil {
		t.Fatal(e)
	}
	select {
	case p := <-b.Packets():
		if !bytes.Equal(packet, p) {
			t.Fatal("packet mismatch")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("delivery timeout")
	}
	if server.Update(tree) == nil {
		t.Fatal("accepted stale directory")
	}
	if e := server.Update(build(2, records[:1])); e != nil {
		t.Fatal(e)
	}
	for _, c := range clients {
		select {
		case <-c.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("stale connection remained open")
		}
	}
	if c, e := connect(1); e == nil {
		c.Close()
		t.Fatal("revoked client joined")
	}
	fresh, e := connect(0)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	if e := fresh.Send(packet); e == nil {
		t.Fatal("revoked peer reached")
	}
}
