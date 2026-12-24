//go:build linux

package device

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Open creates an exclusive TUN interface with MTU 1280, own/48 and the
// local IPv4 alias 100.64.0.1/16. It requires /dev/net/tun, iproute2 and
// CAP_NET_ADMIN in the current network namespace. Closing it removes the TUN.
// For tests or rootless use, name "fd:N" duplicates a connected AF_UNIX
// SOCK_DGRAM descriptor and leaves the caller's descriptor owned by the caller.
func Open(name string, own [16]byte) (io.ReadWriteCloser, error) {
	if strings.HasPrefix(name, "fd:") {
		n, err := strconv.Atoi(strings.TrimPrefix(name, "fd:"))
		if err != nil || n < 0 {
			return nil, fmt.Errorf("device: invalid datagram fd %q", name)
		}
		typ, err := unix.GetsockoptInt(n, unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil {
			return nil, fmt.Errorf("device: socket type: %w", err)
		}
		if typ != unix.SOCK_DGRAM {
			return nil, fmt.Errorf("device: fd is not a datagram socket")
		}
		sa, err := unix.Getsockname(n)
		if err != nil {
			return nil, fmt.Errorf("device: socket address: %w", err)
		}
		if _, ok := sa.(*unix.SockaddrUnix); !ok {
			return nil, fmt.Errorf("device: fd is not a Unix socket")
		}
		if _, err = unix.Getpeername(n); err != nil {
			return nil, fmt.Errorf("device: socket must be connected: %w", err)
		}
		fd, err := unix.FcntlInt(uintptr(n), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("device: duplicate socket: %w", err)
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	if name == "" || strings.ContainsAny(name, "/\x00") {
		return nil, fmt.Errorf("device: invalid interface name")
	}
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, fmt.Errorf("device: interface name: %w", err)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("device: open tun: %w", err)
	}
	f := os.NewFile(uintptr(fd), "tun:"+name)
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		f.Close()
		return nil, fmt.Errorf("device: create tun: %w", err)
	}
	actual := req.Name()
	commands := [][]string{{"link", "set", "dev", actual, "mtu", "1280", "up"}, {"-6", "addr", "add", netip.AddrFrom16(own).String() + "/48", "dev", actual, "nodad"}, {"-4", "addr", "add", "100.64.0.1/16", "dev", actual}}
	for _, args := range commands {
		if output, e := exec.Command("ip", args...).CombinedOutput(); e != nil {
			f.Close()
			return nil, fmt.Errorf("device: ip %s: %w: %s", strings.Join(args, " "), e, strings.TrimSpace(string(output)))
		}
	}
	return f, nil
}
