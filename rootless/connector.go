package main

import (
	"context"
	"net"
	"net/netip"
	"time"
)

type Connector interface {
	Resolve(context.Context, ApprovedService) (DNSAnswers, error)
	Dial(context.Context, CheckedTarget) (net.Conn, error)
	Health(context.Context) error
	Close() error
}

type ApprovedService struct {
	ID, Environment, Revision, Host, Resolver                  string
	Port                                                       uint16
	Aliases                                                    []string
	Networks                                                   []netip.Prefix
	Connector, Address, HostKey, User, Region, Target, Profile string
}

type DNSAnswers struct {
	Addresses []netip.Addr
	Aliases   []string
	TTL       time.Duration
}

// CheckedTarget is internal to the gateway. Never decode it from a worker request.
type CheckedTarget struct {
	Service ApprovedService
	Address netip.Addr
	Session uint64
}
