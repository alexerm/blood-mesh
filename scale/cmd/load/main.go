// Command load exercises the stage 1 overlay with real authenticated connections.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"meshscale/directory"
	"meshscale/overlay"
	"meshscale/secure"
)

const activePeers = 10
const workers = 12

var prefix = [6]byte{0xfd, 0x42, 0x10, 0x20, 0x30, 0x40}

type identity struct {
	public, private []byte
	record          directory.Record
}
type callerConfig struct {
	Address                            string
	ServerPublic, AdminPublic, Private []byte
	Name                               string
	IP                                 [16]byte
	PeerNames                          []string
}
type event struct {
	Kind      string
	Index     int
	LatencyNS int64
	HeapBytes uint64
	Peers     int
	Error     string
}

func main() {
	caller := flag.Bool("caller", false, "internal measured client process")
	small := flag.Int("small", 100, "first network size")
	large := flag.Int("large", 50000, "second network size")
	flag.Parse()
	var err error
	if *caller {
		err = runCaller()
	} else {
		err = run(*small, *large)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(small, large int) error {
	if small < activePeers+1 || large < small {
		return errors.New("network sizes must be ascending and at least 11")
	}
	if err := checkFiles(large); err != nil {
		return err
	}
	a, err := stage(small)
	if err != nil {
		return err
	}
	b, err := stage(large)
	if err != nil {
		return err
	}
	fmt.Printf("heap comparison: %d devices=%d bytes, %d devices=%d bytes, delta=%+d bytes (%.1f%%)\n", small, a, large, b, int64(b)-int64(a), 100*float64(int64(b)-int64(a))/float64(a))
	// Allow process-level GC variation, but catch retaining even a few bytes per directory entry.
	if b > a+128*1024 {
		return errors.New("caller heap grew by more than 128 KiB")
	}
	return nil
}

func checkFiles(n int) error {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		return fmt.Errorf("file descriptor limit: %w", err)
	}
	needed := uint64(2*n + 256)
	fmt.Printf("file descriptors: soft=%d hard=%d estimated-needed=%d\n", limit.Cur, limit.Max, needed)
	if limit.Cur < needed && limit.Max >= needed {
		limit.Cur = needed
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
			return fmt.Errorf("raise file descriptor limit: %w", err)
		}
	}
	if limit.Cur < needed {
		return fmt.Errorf("file descriptor limit %d below estimated requirement %d", limit.Cur, needed)
	}
	return nil
}

func stage(n int) (heap uint64, result error) {
	start := time.Now()
	var done atomic.Int64
	var phase atomic.Value
	var phaseStart atomic.Int64
	phaseStart.Store(start.UnixNano())
	phase.Store("generating identities")
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				count := done.Load()
				elapsed := time.Since(start)
				eta := "unknown"
				if count > 0 {
					phaseElapsed := time.Since(time.Unix(0, phaseStart.Load()))
					eta = (phaseElapsed * time.Duration(int64(n)-count) / time.Duration(count)).Round(time.Second).String()
				}
				fmt.Printf("%d devices: %s %d/%d elapsed=%s eta=%s\n", n, phase.Load(), count, n, elapsed.Round(time.Second), eta)
			}
		}
	}()
	defer close(stop)
	ids := make([]identity, n)
	if err := parallel(n, func(i int) error {
		pub, priv, err := secure.Generate()
		if err != nil {
			return err
		}
		ids[i] = identity{pub, priv, directory.Record{Name: fmt.Sprintf("device-%06d", i), IP: directory.Address(prefix, pub), Key: pub, Segments: []uint32{1}}}
		done.Add(1)
		return nil
	}); err != nil {
		return 0, err
	}
	fmt.Printf("%d devices: identities generated in %s\n", n, time.Since(start).Round(time.Millisecond))
	phase.Store("building directory")
	done.Store(0)
	adminPub, adminPriv, err := directory.Generate()
	if err != nil {
		return 0, err
	}
	records := make([]directory.Record, n)
	for i := range ids {
		records[i] = ids[i].record
	}
	tree, err := directory.Build(adminPriv, 1, prefix, nil, records)
	if err != nil {
		return 0, err
	}
	serverPub, serverPriv, err := secure.Generate()
	if err != nil {
		return 0, err
	}
	dir, err := os.MkdirTemp("", "meshscale-load-")
	if err != nil {
		return 0, err
	}
	path := filepath.Join(dir, "control.sock")
	fmt.Printf("%d devices: scratch directory %s\n", n, dir)
	listener, err := net.Listen("unix", path)
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	server := overlay.NewServer(tree, serverPriv)
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- server.Serve(listener) }()
	address := "unix:" + path
	clients := make([]*overlay.Client, n)
	defer func() {
		for _, c := range clients {
			if c != nil {
				c.Close()
			}
		}
	}()
	phase.Store("connecting devices")
	done.Store(0)
	connectStart := time.Now()
	phaseStart.Store(connectStart.UnixNano())
	if err := parallel(n-1, func(j int) error {
		i := j + 1
		var peerListener net.Listener
		if i <= activePeers {
			var e error
			peerListener, e = net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				return e
			}
		}
		c, e := overlay.Connect(address, serverPub, adminPub, ids[i].private, ids[i].record.Name, peerListener)
		if e != nil {
			if peerListener != nil {
				peerListener.Close()
			}
			return fmt.Errorf("connect %s: %w", ids[i].record.Name, e)
		}
		clients[i] = c
		done.Add(1)
		return nil
	}); err != nil {
		return 0, err
	}
	fmt.Printf("%d devices: connected %d in %s\n", n, n-1, time.Since(connectStart).Round(time.Millisecond))
	phase.Store("measuring caller")
	done.Store(0)
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe, "-caller")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	defer func() {
		stdin.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	cfg := callerConfig{Address: address, ServerPublic: serverPub, AdminPublic: adminPub, Private: ids[0].private, Name: ids[0].record.Name, IP: ids[0].record.IP}
	for i := 1; i <= activePeers; i++ {
		cfg.PeerNames = append(cfg.PeerNames, ids[i].record.Name)
	}
	enc := json.NewEncoder(stdin)
	dec := json.NewDecoder(stdout)
	if err := enc.Encode(cfg); err != nil {
		return 0, err
	}
	var ev event
	if err := dec.Decode(&ev); err != nil {
		return 0, fmt.Errorf("caller start: %w", err)
	}
	if ev.Kind != "ready" {
		return 0, fmt.Errorf("caller start: %s", ev.Error)
	}
	if got := server.Count(); got != n {
		return 0, fmt.Errorf("connected count: got %d, want %d", got, n)
	}
	fmt.Printf("%d devices: server confirms %d connected\n", n, n)
	for i := 1; i <= activePeers; i++ {
		if err := dec.Decode(&ev); err != nil {
			return 0, fmt.Errorf("caller peer %d: %w", i, err)
		}
		if ev.Kind != "sent" || ev.Index != i {
			return 0, fmt.Errorf("caller peer %d: %s", i, ev.Error)
		}
		select {
		case packet, ok := <-clients[i].Packets():
			if !ok {
				return 0, fmt.Errorf("peer %d packet channel closed", i)
			}
			expected := makePacket(ids[0].record.IP, ids[i].record.IP, i)
			if !bytes.Equal(packet, expected) {
				return 0, fmt.Errorf("peer %d received incorrect packet", i)
			}
		case <-time.After(300 * time.Millisecond):
			return 0, fmt.Errorf("peer %d packet delivery timed out", i)
		case err := <-serveErrors:
			return 0, fmt.Errorf("server stopped: %w", err)
		}
		if err := enc.Encode(event{Kind: "received", Index: i}); err != nil {
			return 0, err
		}
		if err := dec.Decode(&ev); err != nil {
			return 0, err
		}
		if ev.Kind != "latency" || ev.Index != i {
			return 0, fmt.Errorf("caller latency %d: %s", i, ev.Error)
		}
		latency := time.Duration(ev.LatencyNS)
		fmt.Printf("%d devices: peer %d lookup-to-delivery %s\n", n, i, latency)
		if latency >= 300*time.Millisecond {
			return 0, fmt.Errorf("peer %d exceeded 300ms", i)
		}
	}
	if err := dec.Decode(&ev); err != nil {
		return 0, err
	}
	if ev.Kind != "heap" || ev.Peers != activePeers {
		return 0, fmt.Errorf("caller heap: kind=%s peers=%d error=%s", ev.Kind, ev.Peers, ev.Error)
	}
	if got := server.Count(); got != n {
		return 0, fmt.Errorf("final connected count: got %d, want %d", got, n)
	}
	fmt.Printf("%d devices: caller live heap=%d bytes with %d peers; connected=%d\n", n, ev.HeapBytes, ev.Peers, server.Count())
	if n >= 50000 {
		phase.Store("checking live sessions")
		phaseStart.Store(time.Now().UnixNano())
		// Exercise every control channel after registration. Spread requests across
		// one minute so an idle socket count alone cannot satisfy the check.
		begin := time.Now()
		for batch := 0; batch < 12; batch++ {
			first, last := 1+batch*(n-1)/12, 1+(batch+1)*(n-1)/12
			if e := parallel(last-first, func(j int) error {
				i := first + j
				target := (i + 1) % n
				got, e := clients[i].Lookup(ids[target].record.Name)
				if e != nil || got.IP != ids[target].record.IP {
					return fmt.Errorf("lookup from %d to %d: %v", i, target, e)
				}
				done.Add(1)
				return nil
			}); e != nil {
				return 0, e
			}
			if server.Count() != n {
				return 0, errors.New("device disconnected during load")
			}
			fmt.Printf("%d live, %d authenticated lookups complete, elapsed %s, remaining %s\n", server.Count(), done.Load(), time.Since(begin).Round(time.Millisecond), time.Until(begin.Add(time.Minute)).Round(time.Second))
			time.Sleep(time.Until(begin.Add(time.Duration(batch+1) * 5 * time.Second)))
		}
		if server.Count() != n {
			return 0, errors.New("device disconnected at end of load")
		}
		fmt.Printf("%d sessions remained connected for %s\n", n, time.Since(begin).Round(time.Millisecond))
	}
	if err := stdin.Close(); err != nil {
		return 0, err
	}
	if err := cmd.Wait(); err != nil {
		return 0, err
	}
	return ev.HeapBytes, nil
}

func parallel(n int, fn func(int) error) error {
	jobs := make(chan int)
	var wg sync.WaitGroup
	var once sync.Once
	var first error
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if err := fn(i); err != nil {
					once.Do(func() { first = err })
				}
			}
		}()
	}
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return first
}

func makePacket(src, dst [16]byte, seq int) []byte {
	p := make([]byte, 48)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], 8)
	p[6] = 59
	p[7] = 64
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	binary.BigEndian.PutUint64(p[40:], uint64(seq))
	return p
}

func runCaller() error {
	dec := json.NewDecoder(bufio.NewReader(os.Stdin))
	enc := json.NewEncoder(os.Stdout)
	fail := func(err error) error { enc.Encode(event{Kind: "error", Error: err.Error()}); return err }
	var cfg callerConfig
	if err := dec.Decode(&cfg); err != nil {
		return fail(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(err)
	}
	c, err := overlay.Connect(cfg.Address, cfg.ServerPublic, cfg.AdminPublic, cfg.Private, cfg.Name, listener)
	if err != nil {
		listener.Close()
		return fail(err)
	}
	defer c.Close()
	if err := enc.Encode(event{Kind: "ready"}); err != nil {
		return err
	}
	for i, name := range cfg.PeerNames {
		start := time.Now()
		deadline := time.AfterFunc(300*time.Millisecond, func() {
			fmt.Fprintln(os.Stderr, "lookup and first packet exceeded 300ms")
			os.Exit(1)
		})
		record, err := c.Lookup(name)
		if err != nil {
			return fail(err)
		}
		if err := c.Send(makePacket(cfg.IP, record.IP, i+1)); err != nil {
			return fail(err)
		}
		if err := enc.Encode(event{Kind: "sent", Index: i + 1}); err != nil {
			return err
		}
		var ack event
		if err := dec.Decode(&ack); err != nil {
			return err
		}
		if ack.Kind != "received" || ack.Index != i+1 {
			return fail(errors.New("unexpected delivery acknowledgment"))
		}
		deadline.Stop()
		if err := enc.Encode(event{Kind: "latency", Index: i + 1, LatencyNS: int64(time.Since(start))}); err != nil {
			return err
		}
	}
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	if err := enc.Encode(event{Kind: "heap", HeapBytes: m.HeapAlloc, Peers: c.Peers()}); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}
