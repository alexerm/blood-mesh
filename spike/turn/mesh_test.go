package turntest

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func provision(t *testing.T, core, root string) [2]uint32 {
	run := func(args ...string) string {
		c := exec.Command(core, args...)
		c.Stderr = os.Stderr
		out, err := c.Output()
		check(t, err)
		return strings.TrimSpace(string(out))
	}
	admin := filepath.Join(root, "admin")
	run("init", admin, "static", run("keygen", filepath.Join(root, "offline")))
	names := []string{"runner-0", "runner-1"}
	for _, name := range names {
		run("add", admin, name, run("keygen", filepath.Join(root, name)), "main")
	}
	var ips [2]uint32
	for i, name := range names {
		dir := filepath.Join(root, name)
		for _, file := range []string{"admin.pub", "network.map"} {
			b, err := os.ReadFile(filepath.Join(admin, file))
			check(t, err)
			check(t, os.WriteFile(filepath.Join(dir, file), b, 0600))
		}
		ips[i] = binary.BigEndian.Uint32(net.ParseIP(strings.Fields(run("identity", dir))[0]).To4())
	}
	return ips
}

const (
	direct = 0
	relay  = 1
)

var le = binary.LittleEndian

type adapter struct {
	front    net.PacketConn
	path     [2]net.PacketConn
	local    atomic.Pointer[net.UDPAddr]
	selected atomic.Int32
	received [2]atomic.Int64
	probes   chan string
}

func read(c net.PacketConn, handle func([]byte, net.Addr)) {
	buf := make([]byte, 2048)
	for {
		n, src, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		handle(buf[:n], src)
	}
}

// Each socket pair has a fixed peer. Only the encrypted inner message
// crosses the path. Restore the source envelope for the native receiver.
func (a *adapter) start(peer *adapter, peerIP uint32, blocked *atomic.Bool) {
	go read(a.front, func(b []byte, src net.Addr) {
		if len(b) < 12 || le.Uint32(b) != 16 || le.Uint32(b[4:]) != peerIP {
			return
		}
		a.local.CompareAndSwap(nil, src.(*net.UDPAddr))
		if a.local.Load().String() != src.String() {
			return
		}
		p := a.selected.Load()
		if _, err := a.path[p].WriteTo(b[8:], peer.path[p].LocalAddr()); err != nil {
			panic(err)
		}
	})
	for p, c := range a.path {
		expected := peer.path[p].LocalAddr().String()
		go read(c, func(b []byte, src net.Addr) {
			if src.String() != expected || (p == direct && blocked.Load()) {
				return
			}
			if p == direct && len(b) > 0 && b[0] == '?' {
				a.probes <- string(b)
				return
			}
			dst := a.local.Load()
			if dst == nil || len(b) < 4 {
				return
			}
			if len(b) >= 1228 && le.Uint32(b) == 4 {
				a.received[p].Add(1)
			}
			frame := make([]byte, 8+len(b))
			le.PutUint32(frame, 16)
			le.PutUint32(frame[4:], peerIP)
			copy(frame[8:], b)
			if _, err := a.front.WriteTo(frame, dst); err != nil {
				panic(err)
			}
		})
	}
}

// Test-only reachability check. Both directions must deliver fresh nonces.
func choose(t *testing.T, pair [2]*adapter) int {
	var want [2]string
	for i, a := range pair {
		want[1-i] = "?" + rand.Text()
		_, err := a.path[direct].WriteTo([]byte(want[1-i]), pair[1-i].path[direct].LocalAddr())
		check(t, err)
	}
	deadline := time.After(200 * time.Millisecond)
	for i, a := range pair {
		select {
		case got := <-a.probes:
			if got != want[i] {
				t.Fatal("unexpected probe")
			}
		case <-deadline:
			return relay
		}
	}
	return direct
}

func TestMesh(t *testing.T) {
	core := os.Getenv("MESH_CORE")
	if core == "" {
		t.Fatal("run bash check.sh to supply the loopback Mesh binary")
	}
	for _, protocol := range []string{"udp", "tls"} {
		t.Run(protocol, func(t *testing.T) {
			root := t.TempDir()
			ips := provision(t, core, root)
			allocations := allocations(t, protocol == "tls")
			var blocked atomic.Bool
			var pair [2]*adapter
			args := []string{"run", "--no-project", "python", "traffic.py", core, root}
			for i, alloc := range allocations {
				a := &adapter{front: socket(t), path: [2]net.PacketConn{socket(t), alloc}, probes: make(chan string, 4)}
				pair[i] = a
				args = append(args, fmt.Sprint(a.front.LocalAddr().(*net.UDPAddr).Port))
			}
			for i, a := range pair {
				a.start(pair[1-i], ips[1-i], &blocked)
			}
			cmd := exec.Command("uv", args...)
			cmd.Stderr = os.Stderr
			input, err := cmd.StdinPipe()
			check(t, err)
			output, err := cmd.StdoutPipe()
			check(t, err)
			check(t, cmd.Start())
			defer func() { input.Close(); check(t, cmd.Wait()) }()
			lines := bufio.NewScanner(output)
			for _, drop := range []bool{true, false, true, false} {
				blocked.Store(drop)
				p := choose(t, pair)
				if (p == relay) != drop {
					t.Fatal("incorrect path")
				}
				for _, a := range pair {
					a.selected.Store(int32(p))
					for j := range a.received {
						a.received[j].Store(0)
					}
				}
				_, err = fmt.Fprintln(input, "exchange")
				check(t, err)
				if !lines.Scan() || lines.Text() != "ok" {
					t.Fatal("exchange failed")
				}
				for i, a := range pair {
					if a.received[p].Load() == 0 || a.received[1-p].Load() != 0 {
						t.Fatalf("peer %d unexpected direct/relay counts %d/%d", i, a.received[0].Load(), a.received[1].Load())
					}
				}
				t.Logf("direct blocked=%t, verified fresh payloads both ways via %s", drop, []string{"direct UDP", "TURN/" + protocol}[p])
			}
		})
	}
}
