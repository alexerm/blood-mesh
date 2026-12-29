package main

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestRenewingSSH(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cfg, sessions := testBastion(t, "")
	service := ApprovedService{Environment: cfg.Environment, Revision: cfg.Revision, Resolver: cfg.Resolver, Host: "example.com", Port: 443, ID: "web",
		Connector: cfg.Mode, Address: cfg.Address, HostKey: cfg.HostKey, User: cfg.User}
	raw, err := NewRenewingSSH(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := raw.(*renewingSSH)
	original := c.Session()
	if original == 0 {
		t.Fatal("missing session")
	}
	if err := os.Rename(cfg.IdentityFile, cfg.IdentityFile+".offline"); err != nil {
		t.Fatal(err)
	}
	select {
	case conn := <-sessions:
		conn.Close()
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	wait := func(ready func() bool) {
		t.Helper()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for !ready() {
			select {
			case <-tick.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	wait(func() bool { return c.Session() == 0 })
	if c.Health(ctx) == nil {
		t.Fatal("disconnected session healthy")
	}
	if _, err := c.Resolve(ctx, service); err == nil {
		t.Fatal("DNS during reconnect")
	}
	select {
	case <-sessions:
		t.Fatal("reused cached credentials")
	case <-time.After(400 * time.Millisecond):
	}
	if err := os.Rename(cfg.IdentityFile+".offline", cfg.IdentityFile); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return c.Session() != 0 })
	if c.Session() == original {
		t.Fatal("reused old session")
	}
	if _, err := c.Resolve(ctx, service); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Dial(ctx, CheckedTarget{Session: original, Service: service, Address: netip.MustParseAddr("10.20.1.2")}); err != errSSHBinding {
		t.Fatal("old target accepted", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if c.Session() != 0 || c.Health(ctx) == nil {
		t.Fatal("closed connector healthy")
	}
}

func TestRenewingSSHCloseDuringReconnect(t *testing.T) {
	cfg, sessions := testBastion(t, "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	raw, err := NewRenewingSSH(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := raw.(*renewingSSH)
	if err := os.Rename(cfg.IdentityFile, cfg.IdentityFile+".offline"); err != nil {
		t.Fatal(err)
	}
	select {
	case conn := <-sessions:
		conn.Close()
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for c.Session() != 0 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.done:
	default:
		t.Fatal("reconnector still active")
	}
}
