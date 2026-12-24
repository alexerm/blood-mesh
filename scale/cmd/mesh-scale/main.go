package main

import (
	"bytes"
	"container/list"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"meshscale/device"
	"meshscale/directory"
	"meshscale/overlay"
	"meshscale/secure"
)

type state struct {
	Version uint64
	Prefix  [6]byte
	Records []directory.Record
}
type stringsFlag []string

func (s *stringsFlag) String() string     { return strings.Join(*s, ",") }
func (s *stringsFlag) Set(v string) error { *s = append(*s, v); return nil }
func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	return f
}
func required(values ...string) error {
	for _, v := range values {
		if v == "" {
			return errors.New("missing required flag")
		}
	}
	return nil
}
func read(path string) ([]byte, error) { return os.ReadFile(path) }
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	if x := f.Close(); e == nil {
		e = x
	}
	if e != nil {
		os.Remove(path)
	}
	return e
}
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".mesh-scale-*")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	if x := f.Close(); e == nil {
		e = x
	}
	if e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
func parse(f *flag.FlagSet, args []string) error {
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	return nil
}
func keygen(args []string) error {
	f := flags("keygen")
	kind := f.String("type", "device", "key type: device or admin")
	priv := f.String("private", "", "private key output")
	pub := f.String("public", "", "public key output")
	if e := parse(f, args); e != nil {
		return e
	}
	if e := required(*priv, *pub); e != nil {
		return e
	}
	var p, k []byte
	var e error
	switch *kind {
	case "device":
		p, k, e = secure.Generate()
	case "admin":
		p, k, e = directory.Generate()
	default:
		return errors.New("key type must be device or admin")
	}
	if e != nil {
		return e
	}
	if e = writeNew(*priv, k, 0600); e != nil {
		return e
	}
	if e = writeNew(*pub, p, 0644); e != nil {
		os.Remove(*priv)
		return e
	}
	return nil
}
func prefixValue(s string) ([6]byte, error) {
	var p [6]byte
	if s == "" {
		p[0] = 0xfd
		_, err := rand.Read(p[1:])
		return p, err
	}
	prefix, e := netip.ParsePrefix(s)
	if e != nil {
		return p, e
	}
	if !prefix.Addr().Is6() || prefix.Bits() != 48 || prefix != prefix.Masked() || !prefix.Addr().IsPrivate() {
		return p, errors.New("prefix must be a masked ULA IPv6 /48")
	}
	a := prefix.Addr().As16()
	if a[0]&0xfe != 0xfc {
		return p, errors.New("prefix must be ULA")
	}
	copy(p[:], a[:6])
	return p, nil
}
func loadState(path string) (state, error) {
	var s state
	b, e := read(path)
	if e != nil {
		return s, e
	}
	e = json.Unmarshal(b, &s)
	return s, e
}
func save(s state, key []byte, statePath, snapshotPath string, create bool) error {
	tree, e := directory.Build(key, s.Version, s.Prefix, nil, s.Records)
	if e != nil {
		return e
	}
	snapshot, e := tree.MarshalBinary()
	if e != nil {
		return e
	}
	data, e := json.MarshalIndent(s, "", "  ")
	if e != nil {
		return e
	}
	data = append(data, '\n')
	if create {
		if e = writeNew(statePath, data, 0600); e != nil {
			return e
		}
		if e = writeNew(snapshotPath, snapshot, 0644); e != nil {
			os.Remove(statePath)
			return e
		}
		return nil
	}
	if e = atomicWrite(snapshotPath, snapshot, 0644); e != nil {
		return e
	}
	return atomicWrite(statePath, data, 0600)
}
func initDir(args []string) error {
	f := flags("init")
	key := f.String("admin-private", "", "admin private key")
	statePath := f.String("state", "", "admin state output")
	snap := f.String("snapshot", "", "signed snapshot output")
	prefix := f.String("prefix", "", "ULA /48 (random by default)")
	if e := parse(f, args); e != nil {
		return e
	}
	if e := required(*key, *statePath, *snap); e != nil {
		return e
	}
	p, e := prefixValue(*prefix)
	if e != nil {
		return e
	}
	k, e := read(*key)
	if e != nil {
		return e
	}
	return save(state{Version: 1, Prefix: p}, k, *statePath, *snap, true)
}
func mutate(args []string, revoke bool) error {
	name := "add"
	if revoke {
		name = "revoke"
	}
	f := flags(name)
	key := f.String("admin-private", "", "admin private key")
	statePath := f.String("state", "", "admin state")
	snap := f.String("snapshot", "", "signed snapshot output")
	deviceName := f.String("name", "", "device name")
	pub := f.String("public", "", "device public key")
	var segs stringsFlag
	f.Var(&segs, "segment", "nonzero segment ID (repeatable)")
	if e := parse(f, args); e != nil {
		return e
	}
	if e := required(*key, *statePath, *snap, *deviceName); e != nil {
		return e
	}
	s, e := loadState(*statePath)
	if e != nil {
		return e
	}
	k, e := read(*key)
	if e != nil {
		return e
	}
	if len(k) != ed25519.PrivateKeySize+mldsa87.PrivateKeySize {
		return errors.New("invalid admin private key length")
	}
	var pqAdmin mldsa87.PrivateKey
	if e = pqAdmin.UnmarshalBinary(k[ed25519.PrivateKeySize:]); e != nil {
		return fmt.Errorf("invalid admin private key: %w", e)
	}
	adminPublic := append([]byte(nil), ed25519.PrivateKey(k[:ed25519.PrivateKeySize]).Public().(ed25519.PublicKey)...)
	adminPublic = append(adminPublic, pqAdmin.Public().(*mldsa87.PublicKey).Bytes()...)
	old, e := read(*snap)
	if e != nil {
		return e
	}
	tree, e := directory.Parse(adminPublic, old)
	if e != nil {
		return fmt.Errorf("snapshot: %w", e)
	}
	check, e := directory.Build(k, s.Version, s.Prefix, nil, s.Records)
	if e != nil {
		return e
	}
	if tree.Head().Version != s.Version || tree.Head().Root != check.Head().Root || tree.Head().Prefix != s.Prefix || len(tree.Head().Policy) != 0 {
		return errors.New("state and signed snapshot disagree")
	}
	if s.Version == ^uint64(0) {
		return errors.New("directory version exhausted")
	}
	index := -1
	var addedIP [16]byte
	for i, r := range s.Records {
		if r.Name == *deviceName {
			index = i
			break
		}
	}
	if revoke {
		if index < 0 {
			return errors.New("device not found")
		}
		s.Records = append(s.Records[:index], s.Records[index+1:]...)
	} else {
		if index >= 0 {
			return errors.New("device already exists")
		}
		if e = required(*pub); e != nil {
			return e
		}
		p, e := read(*pub)
		if e != nil {
			return e
		}
		if len(p) != ed25519.PublicKeySize+mldsa87.PublicKeySize {
			return errors.New("invalid device public key length")
		}
		var pq mldsa87.PublicKey
		if e = pq.UnmarshalBinary(p[ed25519.PublicKeySize:]); e != nil {
			return fmt.Errorf("invalid device public key: %w", e)
		}
		if len(segs) == 0 {
			return errors.New("at least one segment is required")
		}
		var ids []uint32
		for _, v := range segs {
			n, e := strconv.ParseUint(v, 10, 32)
			if e != nil || n == 0 {
				return errors.New("segment must be a nonzero uint32")
			}
			ids = append(ids, uint32(n))
		}
		ip := directory.Address(s.Prefix, p)
		s.Records = append(s.Records, directory.Record{Name: *deviceName, IP: ip, Key: p, Segments: ids})
		addedIP = ip
	}
	s.Version++
	if e = save(s, k, *statePath, *snap, false); e != nil {
		return e
	}
	if !revoke {
		fmt.Fprintln(os.Stdout, netip.AddrFrom16(addedIP))
	}
	return nil
}
func server(args []string) error {
	f := flags("server")
	key := f.String("private", "", "server private key")
	admin := f.String("admin-public", "", "admin public key")
	snapshot := f.String("snapshot", "", "signed snapshot")
	address := f.String("listen", ":7443", "TCP listen address")
	if e := parse(f, args); e != nil {
		return e
	}
	if e := required(*key, *admin, *snapshot); e != nil {
		return e
	}
	k, e := read(*key)
	if e != nil {
		return e
	}
	p, e := read(*admin)
	if e != nil {
		return e
	}
	load := func() (*directory.Tree, error) {
		b, e := read(*snapshot)
		if e != nil {
			return nil, e
		}
		t, e := directory.Parse(p, b)
		if e != nil {
			return nil, e
		}
		if len(t.Head().Policy) != 0 {
			return nil, errors.New("unsupported policy")
		}
		return t, nil
	}
	t, e := load()
	if e != nil {
		return e
	}
	l, e := net.Listen("tcp", *address)
	if e != nil {
		return e
	}
	defer l.Close()
	srv := overlay.NewServer(t, k)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	defer signal.Stop(signals)
	go func() {
		for range signals {
			t, e := load()
			if e == nil {
				e = srv.Update(t)
			}
			if e != nil {
				fmt.Fprintln(os.Stderr, "reload:", e)
			} else {
				fmt.Fprintln(os.Stderr, "directory reloaded")
			}
		}
	}()
	fmt.Fprintln(os.Stderr, "listening", l.Addr())
	return srv.Serve(l)
}

// Bound the IPv4 reply mappings independently of the size of the directory.
const flowLimit = 4096

type mapping struct {
	key  string
	last time.Time
}
type flows struct {
	sync.Mutex
	m      map[string]*list.Element
	recent list.List
}

func newFlows() *flows { return &flows{m: make(map[string]*list.Element)} }
func (f *flows) track(key string, now time.Time) {
	f.Lock()
	defer f.Unlock()
	if elem := f.m[key]; elem != nil {
		elem.Value = mapping{key, now}
		f.recent.MoveToFront(elem)
		return
	}
	if len(f.m) == flowLimit {
		delete(f.m, f.recent.Remove(f.recent.Back()).(mapping).key)
	}
	f.m[key] = f.recent.PushFront(mapping{key, now})
}
func (f *flows) matches(key string, now time.Time) bool {
	f.Lock()
	defer f.Unlock()
	elem := f.m[key]
	if elem == nil {
		return false
	}
	if now.Sub(elem.Value.(mapping).last) >= 24*time.Hour {
		f.recent.Remove(elem)
		delete(f.m, key)
		return false
	}
	return true
}

func flowKey(p []byte, incoming bool) string {
	if len(p) < 48 || p[0]>>4 != 6 {
		return ""
	}
	proto := p[6]
	off := 40
	var a, b uint16
	switch proto {
	case 58:
		if p[off] != 128 && p[off] != 129 {
			return ""
		}
		a = binary.BigEndian.Uint16(p[off+4:])
	case 6, 17:
		a = binary.BigEndian.Uint16(p[off:])
		b = binary.BigEndian.Uint16(p[off+2:])
		if incoming {
			a, b = b, a
		}
	default:
		return ""
	}
	peer := p[24:40]
	if incoming {
		peer = p[8:24]
	}
	return fmt.Sprintf("%x/%d/%d/%d", peer, proto, a, b)
}

// Serialize the read and replacement on the stable key inode, not the replaced file.
func pinHead(key string, admin []byte) func(directory.Head) error {
	return func(h directory.Head) error {
		lock, err := os.Open(key)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			return err
		}
		path := key + ".head"
		data, err := os.ReadFile(path)
		if err == nil {
			var prior directory.Head
			if json.Unmarshal(data, &prior) != nil || directory.VerifyHead(admin, 1, prior) != nil {
				return errors.New("invalid saved directory head")
			}
			if h.Version < prior.Version {
				return errors.New("directory rollback")
			}
			if h.Version == prior.Version {
				if prior.Root != h.Root || prior.Prefix != h.Prefix || prior.Count != h.Count || !bytes.Equal(prior.Policy, h.Policy) {
					return errors.New("conflicting directory heads")
				}
				return nil
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		data, err = json.Marshal(h)
		if err != nil {
			return err
		}
		if err = atomicWrite(path, data, 0600); err != nil {
			return err
		}
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer dir.Close()
		return dir.Sync()
	}
}

func up(args []string) error {
	f := flags("up")
	name := f.String("name", "", "device name")
	key := f.String("private", "", "device private key")
	serverPub := f.String("server-public", "", "server public key")
	adminPub := f.String("admin-public", "", "admin public key")
	serverAddr := f.String("server", "", "server address")
	listen := f.String("listen", ":0", "peer TCP listen address")
	tun := f.String("tun", "mesh0", "TUN interface")
	var peers stringsFlag
	f.Var(&peers, "peer", "resolve peer and allocate IPv4 alias (repeatable)")
	if e := parse(f, args); e != nil {
		return e
	}
	if e := required(*name, *key, *serverPub, *adminPub, *serverAddr); e != nil {
		return e
	}
	k, e := read(*key)
	if e != nil {
		return e
	}
	sp, e := read(*serverPub)
	if e != nil {
		return e
	}
	ap, e := read(*adminPub)
	if e != nil {
		return e
	}
	l, e := net.Listen("tcp", *listen)
	if e != nil {
		return e
	}
	defer l.Close()
	c, e := overlay.ConnectChecked(*serverAddr, sp, ap, k, *name, l, pinHead(*key, ap))
	if e != nil {
		return e
	}
	defer c.Close()
	own := c.Own()
	mapper := device.NewMapper(own.IP)
	for _, name := range peers {
		r, e := c.Lookup(name)
		if e != nil {
			return e
		}
		a, e := mapper.Alias(r.IP)
		if e != nil {
			return e
		}
		fmt.Fprintf(os.Stdout, "peer %s %s %s\n", name, netip.AddrFrom16(r.IP), netip.AddrFrom4(a))
	}
	d, e := device.Open(*tun, own.IP)
	if e != nil {
		return e
	}
	defer d.Close()
	fmt.Fprintf(os.Stdout, "up %s %s\n", *name, netip.AddrFrom16(own.IP))
	flows := newFlows()
	errCh := make(chan error, 2)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, e := d.Read(buf)
			if e != nil {
				errCh <- e
				return
			}
			p := bytes.Clone(buf[:n])
			if len(p) == 0 {
				continue
			}
			if p[0]>>4 == 4 {
				p, e = mapper.ToIPv6(p)
				if e != nil {
					fmt.Fprintln(os.Stderr, "translate:", e)
					continue
				}
				key := flowKey(p, false)
				if key != "" {
					flows.track(key, time.Now())
				}
			}
			if e = c.Send(p); e != nil {
				fmt.Fprintln(os.Stderr, "send:", e)
			}
		}
	}()
	go func() {
		for p := range c.Packets() {
			key := flowKey(p, true)
			v4 := flows.matches(key, time.Now())
			var e error
			if v4 {
				p, e = mapper.ToIPv4(p)
				if e != nil {
					fmt.Fprintln(os.Stderr, "translate:", e)
					continue
				}
			}
			if _, e = d.Write(p); e != nil {
				errCh <- e
				return
			}
		}
		errCh <- io.EOF
	}()
	select {
	case e := <-errCh:
		return e
	case <-c.Done():
		return errors.New("overlay disconnected")
	}
}
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mesh-scale {keygen|init|add|revoke|server|up} [flags]")
		os.Exit(2)
	}
	var e error
	switch os.Args[1] {
	case "keygen":
		e = keygen(os.Args[2:])
	case "init":
		e = initDir(os.Args[2:])
	case "add":
		e = mutate(os.Args[2:], false)
	case "revoke":
		e = mutate(os.Args[2:], true)
	case "server":
		e = server(os.Args[2:])
	case "up":
		e = up(os.Args[2:])
	default:
		e = errors.New("unknown command")
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
