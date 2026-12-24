//go:build !linux

package device

import (
	"errors"
	"io"
)

// Open is implemented on Linux only.
func Open(name string, own [16]byte) (io.ReadWriteCloser, error) {
	return nil, errors.New("device: TUN is supported on Linux only")
}
