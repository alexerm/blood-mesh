// Package secure authenticates peer identities over TLS 1.3.
package secure

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	privateSize = ed25519.SeedSize + mldsa87.SeedSize
	publicSize  = ed25519.PublicKeySize + mldsa87.PublicKeySize
	authSize    = publicSize + ed25519.SignatureSize + mldsa87.SignatureSize
	label       = "EXPORTER-meshscale-secure-v1"
)

// Generate creates a combined Ed25519 and ML-DSA-87 identity.
// Keep private secret. The returned encodings are specific to this package.
func Generate() (public, private []byte, err error) {
	private = make([]byte, privateSize)
	if _, err = io.ReadFull(rand.Reader, private); err != nil {
		return nil, nil, err
	}
	public, err = Public(private)
	return
}

func keys(private []byte) (ed25519.PrivateKey, *mldsa87.PrivateKey, []byte, error) {
	if len(private) != privateSize {
		return nil, nil, nil, errors.New("secure: invalid private key length")
	}
	ed := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
	var seed [mldsa87.SeedSize]byte
	copy(seed[:], private[ed25519.SeedSize:])
	pqPub, pq := mldsa87.NewKeyFromSeed(&seed)
	pub := make([]byte, 0, publicSize)
	pub = append(pub, ed.Public().(ed25519.PublicKey)...)
	pub = append(pub, pqPub.Bytes()...)
	return ed, pq, pub, nil
}

// Public derives the combined public identity from private.
func Public(private []byte) ([]byte, error) {
	_, _, pub, err := keys(private)
	return pub, err
}

var certificateOnce sync.Once
var certificate tls.Certificate
var certificateErr error

// TLS's ephemeral certificate authenticates the TLS transcript. Identity is
// verified separately using both signatures over the TLS exporter.
func serverCertificate() (tls.Certificate, error) {
	certificateOnce.Do(func() {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			certificateErr = err
			return
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(100, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			certificateErr = err
			return
		}
		certificate = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	})
	return certificate, certificateErr
}

func config(server bool) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}, SessionTicketsDisabled: true, NextProtos: []string{"meshscale-secure-v1"}}
	if server {
		cert, err := serverCertificate()
		if err != nil {
			return nil, err
		}
		c.Certificates = []tls.Certificate{cert}
	} else {
		// The identity signatures over the exporter replace PKI verification.
		c.InsecureSkipVerify = true
	}
	return c, nil
}

func binding(c *tls.Conn, role byte) ([]byte, error) {
	state := c.ConnectionState()
	if state.NegotiatedProtocol != "meshscale-secure-v1" {
		return nil, errors.New("secure: protocol mismatch")
	}
	b, err := state.ExportKeyingMaterial(label, []byte{role}, 64)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func sendAuth(c *tls.Conn, ed ed25519.PrivateKey, pq *mldsa87.PrivateKey, pub []byte, role byte) error {
	b, err := binding(c, role)
	if err != nil {
		return err
	}
	msg := make([]byte, 0, authSize)
	msg = append(msg, pub...)
	msg = append(msg, ed25519.Sign(ed, b)...)
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(pq, b, nil, true, sig); err != nil {
		return err
	}
	msg = append(msg, sig...)
	return writeFull(c, msg)
}

func receiveAuth(c *tls.Conn, role byte) ([]byte, error) {
	msg := make([]byte, authSize)
	if _, err := io.ReadFull(c, msg); err != nil {
		return nil, err
	}
	b, err := binding(c, role)
	if err != nil {
		return nil, err
	}
	pub := msg[:publicSize]
	var pq mldsa87.PublicKey
	if err := pq.UnmarshalBinary(pub[ed25519.PublicKeySize:]); err != nil {
		return nil, err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub[:ed25519.PublicKeySize]), b, msg[publicSize:publicSize+ed25519.SignatureSize]) || !mldsa87.Verify(&pq, b, nil, msg[publicSize+ed25519.SignatureSize:]) {
		return nil, errors.New("secure: invalid identity signature")
	}
	return pub, nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// Client authenticates the server against expectedPublic and proves its own identity.
// On failure it closes raw. Deadlines are managed by the caller.
func Client(raw net.Conn, private, expectedPublic []byte) (conn net.Conn, err error) {
	defer func() {
		if err != nil {
			raw.Close()
		}
	}()
	ed, pq, pub, err := keys(private)
	if err != nil {
		return nil, err
	}
	if len(expectedPublic) != publicSize {
		return nil, errors.New("secure: invalid expected public key length")
	}
	cfg, err := config(false)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, cfg)
	if err = c.Handshake(); err != nil {
		return nil, err
	}
	peer, err := receiveAuth(c, 'S')
	if err != nil {
		return nil, err
	}
	if !equalPublic(peer, expectedPublic) {
		return nil, errors.New("secure: unexpected server identity")
	}
	if err = sendAuth(c, ed, pq, pub, 'C'); err != nil {
		return nil, err
	}
	var ack [1]byte
	if _, err = io.ReadFull(c, ack[:]); err != nil {
		return nil, err
	}
	if ack[0] != 1 {
		return nil, errors.New("secure: invalid authentication acknowledgment")
	}
	return c, nil
}

func equalPublic(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Server verifies both client signatures and returns its authenticated identity.
// The caller must authorize peerPublic before reading or writing application data.
// On failure it closes raw. Deadlines are managed by the caller.
func Server(raw net.Conn, private []byte) (conn net.Conn, peerPublic []byte, err error) {
	defer func() {
		if err != nil {
			raw.Close()
		}
	}()
	ed, pq, pub, err := keys(private)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := config(true)
	if err != nil {
		return nil, nil, err
	}
	c := tls.Server(raw, cfg)
	if err = c.Handshake(); err != nil {
		return nil, nil, err
	}
	if err = sendAuth(c, ed, pq, pub, 'S'); err != nil {
		return nil, nil, err
	}
	peer, err := receiveAuth(c, 'C')
	if err != nil {
		return nil, nil, err
	}
	if err = writeFull(c, []byte{1}); err != nil {
		return nil, nil, err
	}
	return c, peer, nil
}
