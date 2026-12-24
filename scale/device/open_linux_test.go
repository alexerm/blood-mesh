//go:build linux

package device

import (
	"bytes"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDatagramFD(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	d, err := Open(fmt.Sprintf("fd:%d", pair[0]), [16]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Write([]byte("packet")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := unix.Read(pair[1], buf)
	if err != nil || !bytes.Equal(buf[:n], []byte("packet")) {
		t.Fatal(n, err)
	}
	if _, err = unix.Write(pair[1], []byte("reply")); err != nil {
		t.Fatal(err)
	}
	n, err = d.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], []byte("reply")) {
		t.Fatal(n, err)
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = unix.Write(pair[0], []byte("owned")); err != nil {
		t.Fatal(err)
	}
}
