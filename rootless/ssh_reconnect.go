package main

import (
	"context"
	"net"
	"sync/atomic"
	"time"
)

// renewingSSH publishes only authenticated sessions. During a reconnect,
// Session returns zero so the gateway rejects opens before resolving names.
type renewingSSH struct {
	current atomic.Pointer[sshConnector]
	cancel  context.CancelFunc
	done    chan struct{}
}

func NewRenewingSSH(ctx context.Context, cfg SSHConfig) (Connector, error) {
	first, err := NewSSHConnector(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	r := &renewingSSH{cancel: cancel, done: make(chan struct{})}
	r.current.Store(first.(*sshConnector))
	go r.renew(ctx, cfg)
	return r, nil
}

func (r *renewingSSH) renew(ctx context.Context, cfg SSHConfig) {
	defer close(r.done)
	const minimum = 250 * time.Millisecond
	delay := minimum
	for {
		c := r.current.Load()
		started := time.Now()
		stop := context.AfterFunc(ctx, func() { c.Close() })
		c.client.Wait()
		stop()
		r.current.Store(nil)
		c.Close()
		if time.Since(started) >= 30*time.Second {
			delay = minimum
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(10*time.Second, 2*delay)
			// Re-read the identity and obtain a fresh SSM stream using the same profile.
			next, err := NewSSHConnector(ctx, cfg)
			if err != nil {
				continue
			}
			if ctx.Err() != nil {
				next.Close()
				return
			}
			r.current.Store(next.(*sshConnector))
			break
		}
	}
}

func (r *renewingSSH) Session() uint64 {
	if c := r.current.Load(); c != nil && !c.closed.Load() {
		return c.Session()
	}
	return 0
}
func (r *renewingSSH) Health(ctx context.Context) error {
	if c := r.current.Load(); c != nil {
		return c.Health(ctx)
	}
	return net.ErrClosed
}
func (r *renewingSSH) Resolve(ctx context.Context, s ApprovedService) (DNSAnswers, error) {
	if c := r.current.Load(); c != nil {
		return c.Resolve(ctx, s)
	}
	return DNSAnswers{}, net.ErrClosed
}
func (r *renewingSSH) Dial(ctx context.Context, t CheckedTarget) (net.Conn, error) {
	if c := r.current.Load(); c != nil {
		return c.Dial(ctx, t)
	}
	return nil, net.ErrClosed
}
func (r *renewingSSH) Close() error {
	r.cancel()
	<-r.done
	return nil
}
