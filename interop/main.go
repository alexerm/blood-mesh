// Interop oracle: runs the Blood peer against the official wireguard-go, with fresh keys per case.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func key() *ecdh.PrivateKey { k, err := ecdh.X25519().GenerateKey(rand.Reader); must(err); return k }

// signer is one side's ML-DSA-87 device key and the ID the other side expects.
type signer struct {
	key *mldsa.PrivateKey
	id  string
}

func newSigner() signer {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	must(err)
	h := blake2s.Sum256(append([]byte("blood-mesh device v1"), k.PublicKey().Bytes()...))
	return signer{k, hex.EncodeToString(h[:])}
}

func (s signer) seed() string { return hex.EncodeToString(s.key.Bytes()) }

// The two sides of every test connection.
var dialer, acceptor = newSigner(), newSigner()

const partLen, parts = 1103, 8

type result struct{ sent, answered, sessions, quantum int }

// connect runs the Blood dialer to completion and reads its summary line.
func connect(bin, port string, private *ecdh.PrivateKey, peer *ecdh.PublicKey, psk []byte, mode string, rekeyMS, pings int) (r result, text string) {
	out, err := exec.Command(bin, "connect", port, hex.EncodeToString(private.Bytes()), hex.EncodeToString(peer.Bytes()),
		hex.EncodeToString(psk), mode, strconv.Itoa(rekeyMS), strconv.Itoa(pings), dialer.seed(), acceptor.id).CombinedOutput()
	text = strings.TrimSpace(string(out))
	if i := strings.Index(text, "sent "); i >= 0 {
		fmt.Sscanf(text[i:], "sent %d answered %d sessions %d quantum %d", &r.sent, &r.answered, &r.sessions, &r.quantum)
	}
	if err != nil {
		text += " (" + err.Error() + ")"
	}
	return r, text
}

// responder starts wireguard-go at 10.77.0.1. With quantum it also answers the post-quantum
// exchange, using Go's own ML-KEM and HKDF and installing each new key as a stock WireGuard peer.
func responder(psk []byte, quantum bool) (dev *device.Device, port string, srv, cli *ecdh.PrivateKey) {
	srv, cli = key(), key()
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.1")}, nil, 1420)
	must(err)
	dev = device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wireguard-go: "))
	must(dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\npreshared_key=%x\nallowed_ip=10.77.0.2/32\n",
		srv.Bytes(), cli.PublicKey().Bytes(), psk)))
	must(dev.Up())
	state, err := dev.IpcGet()
	must(err)
	for _, l := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(l, "listen_port="); ok {
			port = v
		}
	}
	if !quantum {
		return
	}
	pc, err := stack.ListenUDPAddrPort(netip.MustParseAddrPort("10.77.0.1:51821"))
	must(err)
	go func() {
		base := psk
		got := map[uint32]map[byte][]byte{}
		done := map[uint32]bool{}
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			id := binary.LittleEndian.Uint32(buf[4:])
			if n < 8+partLen || buf[0] != 1 || done[id] {
				continue
			}
			if got[id] == nil {
				got[id] = map[byte][]byte{}
			}
			got[id][buf[1]] = append([]byte{}, buf[8:8+partLen]...)
			if len(got[id]) < parts {
				continue
			}
			done[id] = true
			var request []byte
			for p := byte(0); p < parts; p++ {
				request = append(request, got[id][p]...)
			}
			offer, public, sig := request[:1600], request[1600:4192], request[4192:8819]
			who := append(append([]byte{}, cli.PublicKey().Bytes()...), srv.PublicKey().Bytes()...)
			if string(public) != string(dialer.key.PublicKey().Bytes()) {
				panic("wrong signing key")
			}
			must(mldsa.Verify(dialer.key.PublicKey(), slices.Concat([]byte("blood-mesh request v1"), who, offer), sig, nil))
			ek, err := mlkem.NewEncapsulationKey1024(offer[32:])
			must(err)
			secret, ct := ek.Encapsulate()
			ikm := slices.Concat([]byte("blood-mesh psk v1"), secret, offer[:32])
			base, err = hkdf.Key(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, ikm, base, "", 32)
			must(err)
			signature, err := acceptor.key.Sign(nil, slices.Concat([]byte("blood-mesh reply v1"), who, offer, ct), nil)
			must(err)
			body := slices.Concat(ct, acceptor.key.PublicKey().Bytes(), signature, make([]byte, 64))
			// The peer must know the key before the reply triggers a handshake with it.
			must(dev.IpcSet(fmt.Sprintf("public_key=%x\npreshared_key=%x\n", offer[:32], base)))
			for p := 0; p < parts; p++ {
				reply := append([]byte{2, byte(p), 0, 0}, buf[4:8]...)
				_, err := pc.WriteTo(append(reply, body[p*partLen:(p+1)*partLen]...), from)
				must(err)
			}
			time.Sleep(2 * time.Millisecond) // the next line moves 10.77.0.2 to the new peer
			must(dev.IpcSet(fmt.Sprintf("public_key=%x\nallowed_ip=10.77.0.2/32\n", offer[:32])))
		}
	}()
	return
}

// bloodToBlood joins two Blood peers through a proxy that drops, duplicates and reorders datagrams.
func bloodToBlood(bin string, lossPercent, pings int) (result, string) {
	srv, cli := key(), key()
	psk := make([]byte, 32)
	rand.Read(psk)
	cmd := exec.Command(bin, "serve", hex.EncodeToString(srv.Bytes()), hex.EncodeToString(cli.PublicKey().Bytes()), hex.EncodeToString(psk), "quantum", "600", acceptor.seed(), dialer.id)
	out, err := cmd.StdoutPipe()
	must(err)
	must(cmd.Start())
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	must(err)
	blood, err := net.Dial("udp", "127.0.0.1:"+strings.TrimSpace(line))
	must(err)
	defer blood.Close()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer front.Close()
	var client atomic.Pointer[net.UDPAddr]
	mangle := func(b []byte, send func([]byte)) {
		if mrand.IntN(100) < lossPercent {
			return
		}
		m := append([]byte{}, b...)
		if mrand.IntN(100) < lossPercent {
			time.AfterFunc(3*time.Millisecond, func() { send(m) }) // late, after newer packets
			return
		}
		send(m)
		if mrand.IntN(100) < lossPercent {
			send(m)
		}
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(from)
			mangle(buf[:n], func(m []byte) { blood.Write(m) })
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := blood.Read(buf)
			if err != nil {
				return
			}
			mangle(buf[:n], func(m []byte) { front.WriteToUDP(m, client.Load()) })
		}
	}()
	_, port, _ := net.SplitHostPort(front.LocalAddr().String())
	return connect(bin, port, cli, srv.PublicKey(), psk, "quantum", 600, pings)
}

// serve makes wireguard-go connect to the Blood peer through a proxy that attacks every packet:
// it first sends a forged copy with a far higher counter, then the packet, then the packet again.
// It returns the pings answered and the datagrams Blood sent back.
func serve(bin string, badPSK, stranger bool, pings int) (answered int, sent int64, log string) {
	srv, cli := key(), key()
	psk := make([]byte, 32)
	rand.Read(psk)
	bloodPSK := append([]byte{}, psk...)
	if badPSK {
		bloodPSK[0] ^= 1
	}
	known := cli.PublicKey()
	if stranger {
		known = key().PublicKey()
	}
	cmd := exec.Command(bin, "serve", hex.EncodeToString(srv.Bytes()), hex.EncodeToString(known.Bytes()), hex.EncodeToString(bloodPSK), "plain", "120000", acceptor.seed(), dialer.id)
	out, err := cmd.StdoutPipe()
	must(err)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	must(cmd.Start())
	line, err := bufio.NewReader(out).ReadString('\n')
	must(err)
	blood, err := net.Dial("udp", "127.0.0.1:"+strings.TrimSpace(line))
	must(err)
	defer blood.Close()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer front.Close()
	var client atomic.Pointer[net.UDPAddr]
	var count atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(from)
			if buf[0] == 4 {
				forged := append([]byte{}, buf[:n]...)
				binary.LittleEndian.PutUint64(forged[8:], binary.LittleEndian.Uint64(forged[8:])+1<<40)
				blood.Write(forged)
			}
			blood.Write(buf[:n])
			blood.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := blood.Read(buf)
			if err != nil {
				return
			}
			count.Add(1)
			front.WriteToUDP(buf[:n], client.Load())
		}
	}()
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.2")}, nil, 1420)
	must(err)
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	must(dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\npreshared_key=%x\nendpoint=%s\nallowed_ip=10.77.0.1/32\n",
		cli.Bytes(), srv.PublicKey().Bytes(), psk, front.LocalAddr())))
	must(dev.Up())
	ping, err := stack.DialPingAddr(netip.Addr{}, netip.MustParseAddr("10.77.0.1"))
	must(err)
	defer ping.Close()
	for i, missed := 0, 0; i < pings && missed < 3; i++ {
		msg := make([]byte, 8+i%1385) // every length up to a full 1420-byte packet
		msg[0] = 8
		binary.BigEndian.PutUint16(msg[6:], uint16(i))
		rand.Read(msg[8:])
		var sum uint32
		for j := 0; j < len(msg); j += 2 {
			sum += uint32(msg[j]) << 8
			if j+1 < len(msg) {
				sum += uint32(msg[j+1])
			}
		}
		sum = sum>>16 + sum&0xffff
		sum += sum >> 16
		binary.BigEndian.PutUint16(msg[2:], ^uint16(sum))
		_, err := ping.Write(msg)
		must(err)
		ping.SetReadDeadline(time.Now().Add(2 * time.Second))
		reply := make([]byte, 2048)
		n, err := ping.Read(reply)
		if err == nil && n == len(msg) && string(reply[6:n]) == string(msg[6:]) {
			answered++
		} else {
			missed++
		}
	}
	time.Sleep(100 * time.Millisecond) // let answers to the last duplicate arrive, if there are any
	sent = count.Load()
	cmd.Process.Kill()
	cmd.Wait()
	return answered, sent, stderr.String()
}

func main() {
	bin := os.Args[1]
	var failed atomic.Bool
	check := func(ok bool, format string, a ...any) {
		fmt.Printf(map[bool]string{true: "ok    ", false: "FAIL  "}[ok]+format+"\n", a...)
		if !ok {
			failed.Store(true)
		}
	}
	psk := make([]byte, 32)
	rand.Read(psk)
	wrong := append([]byte{}, psk...)
	wrong[0] ^= 1
	const pings, rotating = 1500, 3000
	cases := []func(){
		func() {
			dev, port, srv, cli := responder(psk, false)
			defer dev.Close()
			r, text := connect(bin, port, cli, srv.PublicKey(), psk, "plain", 600, rotating)
			check(r.answered == rotating && r.sessions >= 5, "Blood dials wireguard-go, rotating: %s", text)
		},
		func() {
			dev, port, srv, cli := responder(psk, false)
			defer dev.Close()
			r, text := connect(bin, port, cli, srv.PublicKey(), wrong, "plain", 600, 1)
			check(r.answered == 0 && r.sessions == 0 && strings.Contains(text, "no connection"), "Blood dials, wrong key: refused")
		},
		func() {
			dev, port, srv, cli := responder(psk, true)
			defer dev.Close()
			r, text := connect(bin, port, cli, srv.PublicKey(), psk, "quantum", 600, rotating)
			check(r.quantum >= 5 && r.sessions == r.quantum+1 && r.answered >= rotating*95/100, "Blood dials wireguard-go with Go's ML-KEM: %s", text)
		},
		func() {
			dev, port, srv, cli := responder(psk, false)
			defer dev.Close()
			r, _ := connect(bin, port, cli, srv.PublicKey(), psk, "quantum", 600, 1)
			check(r.sent == 0 && r.sessions >= 1 && r.quantum == 0, "peer without ML-KEM: connected, %d pings sent", r.sent)
		},
		func() {
			r, text := bloodToBlood(bin, 0, rotating)
			check(r.answered == rotating && r.quantum >= 5, "Blood to Blood: %s", text)
		},
		func() {
			r, text := bloodToBlood(bin, 20, rotating)
			summary := text[strings.LastIndex(text, "sent"):]
			// Both directions lose 20 percent, so 64 percent of round trips can arrive.
			check(r.quantum >= 4 && r.answered >= rotating*55/100, "Blood to Blood, 20%% loss, duplicates, reordering: %s", summary)
		},
		func() {
			got, sent, log := serve(bin, false, false, pings)
			replayed, forged := strings.Count(log, "Replayed"), strings.Count(log, "Auth")
			check(got == pings && sent == pings+1, "Blood accepts: %d of %d pings answered, %d datagrams sent (want %d)", got, pings, sent, pings+1)
			check(replayed >= pings+1 && forged >= pings, "Blood refused %d replays and %d forgeries", replayed, forged)
		},
		func() {
			got, _, _ := serve(bin, true, false, 1)
			check(got == 0, "Blood accepts, wrong key: %d pings answered", got)
		},
		func() {
			got, sent, log := serve(bin, false, true, 1)
			check(got == 0 && sent == 0 && strings.Contains(log, "UnknownPeer"), "unknown peer: %d datagrams sent", sent)
		},
	}
	var wg sync.WaitGroup
	for _, c := range cases {
		wg.Go(c)
	}
	wg.Wait()
	if failed.Load() {
		fmt.Println("INTEROP FAIL")
		os.Exit(1)
	}
	fmt.Println("INTEROP PASS")
}
