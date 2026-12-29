package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// SSHConfig is gateway-local. IdentityFile stays outside signed service records.
type SSHConfig struct {
	Mode, Environment, Revision, Resolver string
	Address, User, HostKey, IdentityFile  string
	Region, Target, Profile               string
}

type sshConnector struct {
	cfg     SSHConfig
	client  *ssh.Client
	session uint64
	closed  atomic.Bool
}

var sshSessions atomic.Uint64
var errSSHBinding = errors.New("SSH connector binding mismatch")

func NewSSHConnector(ctx context.Context, cfg SSHConfig) (Connector, error) {
	host, port, err := net.SplitHostPort(cfg.Address)
	number, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || parseErr != nil || number == 0 || cfg.Environment == "" || cfg.Revision == "" || cfg.Resolver == "" || cfg.User == "" {
		return nil, errSSHBinding
	}
	switch cfg.Mode {
	case "ssh":
		if cfg.Region != "" || cfg.Target != "" || cfg.Profile != "" {
			return nil, errSSHBinding
		}
	case "ssh-ssm":
		for _, arg := range []string{cfg.Region, cfg.Target, cfg.Profile} {
			if arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, "\x00\r\n") {
				return nil, errSSHBinding
			}
		}
	default:
		return nil, errSSHBinding
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(cfg.HostKey))
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid SSH host key")
	}
	info, err := os.Stat(cfg.IdentityFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("expected private SSH identity file")
	}
	b, err := os.ReadFile(cfg.IdentityFile)
	if err != nil {
		return nil, errors.New("SSH identity unavailable")
	}
	signer, err := ssh.ParsePrivateKey(b)
	clear(b)
	if err != nil {
		return nil, errors.New("invalid SSH identity")
	}
	config := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519},
			Ciphers:      []string{ssh.CipherAES256GCM},
		},
		User:              cfg.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(key),
		HostKeyAlgorithms: ssh.SupportedAlgorithms().HostKeys,
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var conn net.Conn
	if cfg.Mode == "ssh-ssm" {
		conn, err = openSSM(cfg, port)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", cfg.Address)
	}
	if err != nil {
		return nil, errors.New("SSH transport unavailable")
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	client, channels, requests, err := ssh.NewClientConn(conn, cfg.Address, config)
	if !stop() || ctx.Err() != nil || err != nil {
		conn.Close()
		return nil, errors.New("SSH session setup failed")
	}
	c := &sshConnector{cfg: cfg, client: ssh.NewClient(client, channels, requests), session: sshSessions.Add(1)}
	go func() { c.client.Wait(); c.Close() }()
	return c, nil
}

func (c *sshConnector) Session() uint64 { return c.session }
func (c *sshConnector) Health(ctx context.Context) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return ctx.Err()
}
func (c *sshConnector) matches(s ApprovedService) bool {
	a := c.cfg
	return a.Environment == s.Environment && a.Revision == s.Revision &&
		a.Resolver == s.Resolver && a.Mode == s.Connector && a.Address == s.Address &&
		a.HostKey == s.HostKey && a.User == s.User && a.Region == s.Region &&
		a.Target == s.Target && a.Profile == s.Profile
}
func (c *sshConnector) Resolve(ctx context.Context, s ApprovedService) (DNSAnswers, error) {
	if !c.matches(s) {
		return DNSAnswers{}, errSSHBinding
	}
	if err := c.Health(ctx); err != nil {
		return DNSAnswers{}, err
	}
	return resolveTCP(ctx, s, c.client.DialContext)
}
func (c *sshConnector) Dial(ctx context.Context, t CheckedTarget) (net.Conn, error) {
	if !c.matches(t.Service) || t.Session != c.session || !t.Address.Is4() || t.Service.Port == 0 {
		return nil, errSSHBinding
	}
	if err := c.Health(ctx); err != nil {
		return nil, err
	}
	return c.client.DialContext(ctx, "tcp", net.JoinHostPort(t.Address.String(), strconv.Itoa(int(t.Service.Port))))
}
func (c *sshConnector) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.client.Close()
}

type ssmStream struct {
	net.Conn
	cmd  *exec.Cmd
	once sync.Once
}

func (s *ssmStream) Close() error {
	s.once.Do(func() {
		s.Conn.Close()
		// The session-manager-plugin process inherits the CLI's process group.
		unix.Kill(-s.cmd.Process.Pid, unix.SIGKILL)
		s.cmd.Wait()
	})
	return nil
}
func openSSM(cfg SSHConfig, port string) (net.Conn, error) {
	fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd[0])
	unix.CloseOnExec(fd[1])
	local := os.NewFile(uintptr(fd[0]), "ssh")
	remote := os.NewFile(uintptr(fd[1]), "ssm")
	defer local.Close()
	defer remote.Close()
	conn, err := net.FileConn(local)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("aws", "ssm", "start-session", "--target", cfg.Target, "--document-name", "AWS-StartSSHSession", "--parameters", "portNumber="+port, "--region", cfg.Region, "--profile", cfg.Profile)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin, cmd.Stdout = remote, remote
	if err := cmd.Start(); err != nil {
		conn.Close()
		return nil, err
	}
	return &ssmStream{Conn: conn, cmd: cmd}, nil
}
