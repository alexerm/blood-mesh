package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type appRoute struct {
	Host, Gateway, Service, Grant string
	Port, Listener                uint16
	Expiry                        int64
}

var errAppDenied = errors.New("private app access denied")

// Accept ASCII DNS labels only. The browser sends IDNs in their ASCII form.
func appHostname(host string) string {
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || net.ParseIP(host) != nil {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return strings.ToLower(host)
}

// The caller verifies the exact profile bytes and the local device identity.
func appDialer(data []byte, n *network) (dialFunc, error) {
	return newAppDialer(data, n.dialIP, dialAppPublic)
}

func newAppDialer(data []byte, mesh func(context.Context, netip.Addr, uint16) (net.Conn, error), direct dialFunc) (dialFunc, error) {
	var profile struct {
		Protected []string
		Apps      []appRoute
	}
	if err := json.Unmarshal(data, &profile); err != nil || len(profile.Protected) == 0 {
		return nil, errAppDenied
	}
	protected := make(map[string]bool)
	for _, suffix := range profile.Protected {
		name := appHostname(suffix)
		if name == "" {
			return nil, errAppDenied
		}
		protected[name] = true
	}
	type endpoint struct {
		host string
		port uint16
	}
	routes := make(map[endpoint]appRoute)
	for _, r := range profile.Apps {
		host := appHostname(r.Host)
		ip, err := netip.ParseAddr(r.Gateway)
		key := endpoint{host, r.Port}
		_, duplicate := routes[key]
		if duplicate || host == "" || err != nil || !ip.Is6() || ip.As16()[0] != 0xfd || ip.Zone() != "" || r.Port == 0 || r.Listener == 0 || r.Expiry <= 0 || !gatewayID(r.Grant) || !gatewayID(r.Service) || len(r.Grant)+len(r.Service)+6 > 256 {
			return nil, errAppDenied
		}
		routes[key] = r
		protected[host] = true
	}
	return func(ctx context.Context, host string, port uint16) (net.Conn, error) {
		host = appHostname(host)
		if host == "" || port == 0 {
			return nil, errAppDenied
		}
		if r, ok := routes[endpoint{host, port}]; ok {
			expires := time.Unix(r.Expiry, 0)
			if !time.Now().Before(expires) {
				return nil, errAppDenied
			}
			opening, cancel := context.WithDeadline(ctx, expires)
			defer cancel()
			conn, err := mesh(opening, netip.MustParseAddr(r.Gateway), r.Listener)
			if err != nil {
				return nil, err
			}
			deadline, _ := opening.Deadline()
			stop := context.AfterFunc(opening, func() { conn.Close() })
			defer stop()
			if conn.SetDeadline(deadline) == nil {
				if _, err = io.WriteString(conn, "BM1 "+r.Grant+" "+r.Service+"\n"); err == nil {
					var ack [3]byte
					if _, err = io.ReadFull(conn, ack[:]); err == nil && string(ack[:]) == "OK\n" && stop() && opening.Err() == nil && conn.SetDeadline(time.Time{}) == nil {
						return conn, nil
					}
				}
			}
			conn.Close()
			return nil, errAppDenied
		}
		if !strings.Contains(host, ".") {
			return nil, errAppDenied
		}
		for suffix := host; suffix != ""; {
			if protected[suffix] {
				return nil, errAppDenied
			}
			_, suffix, _ = strings.Cut(suffix, ".")
		}
		return direct(ctx, host, port)
	}, nil
}

func publicAppIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !netip.MustParsePrefix("0.0.0.0/8").Contains(ip)
}

// Use absolute queries to avoid search domains. Dial only the checked answer.
func dialAppPublic(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !publicAppIP(ip) {
			return nil, errAppDenied
		}
	}
	var d net.Dialer
	for _, ip := range ips {
		c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
		if e == nil {
			return c, nil
		}
		err = e
	}
	if err == nil {
		err = errAppDenied
	}
	return nil, err
}
