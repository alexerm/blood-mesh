package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type accessGrant struct {
	ID, Peer, Service, Environment, Revision string
	Port                                     uint16
	Start, Expiry                            int64
}

type appSnapshot struct {
	Generation uint64
	Issued     int64
	Gateway    string
	Services   []ApprovedService
	Grants     []accessGrant
}

type appAuthority struct {
	own, state          string
	mu                  sync.RWMutex
	snapshot            appSnapshot
	installed, deadline time.Time
}

// Persist the high-water mark before publishing a snapshot to any stream.
func advanceGeneration(path string, generation uint64) error {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err == nil {
		previous, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		if err != nil || previous >= generation {
			return errors.New("private app snapshot replay")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".app-generation-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(strconv.FormatUint(generation, 10) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}

func appIdentity(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 64 && err == nil
}

func (a *appAuthority) install(p appSnapshot, consent []ApprovedService, now time.Time) error {
	if p.Gateway != a.own || !appIdentity(a.own) || len(consent) == 0 || !reflect.DeepEqual(p.Services, consent) {
		return errors.New("private app gateway consent mismatch")
	}
	if p.Issued > now.Unix()+2 || p.Issued <= now.Unix()-30 {
		return errors.New("invalid private app lease time")
	}
	services := map[string]ApprovedService{}
	names := map[string]bool{}
	for _, s := range p.Services {
		_, duplicate := services[s.ID]
		name := appHostname(s.Host)
		if duplicate || name == "" || names[name] || !gatewayID(s.ID) || s.Environment == "" || s.Environment != p.Services[0].Environment || s.Revision == "" || s.Port == 0 || len(s.Networks) == 0 {
			return errAppDenied
		}
		names[name] = true
		services[s.ID] = s
	}
	seen := map[string]bool{}
	for _, g := range p.Grants {
		s, ok := services[g.Service]
		if !ok || seen[g.ID] || !gatewayID(g.ID) || !appIdentity(g.Peer) || g.Port != s.Port || g.Environment != s.Environment || g.Revision != s.Revision || g.Start >= g.Expiry {
			return errAppDenied
		}
		seen[g.ID] = true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.Generation <= a.snapshot.Generation || p.Issued < a.snapshot.Issued {
		return errors.New("private app snapshot rollback")
	}
	if err := advanceGeneration(a.state, p.Generation); err != nil {
		return err
	}
	a.snapshot = p
	a.installed = now
	// Cap future skew and retain time.Time's monotonic clock component.
	a.deadline = now.Add(min(30*time.Second, time.Unix(p.Issued+30, 0).Sub(now)))
	return nil
}

func (a *appAuthority) refresh(mesh, dir, path, local string) error {
	raw, err := os.ReadFile(local)
	var consent []ApprovedService
	if err != nil || json.Unmarshal(raw, &consent) != nil {
		return errors.New("invalid private app consent")
	}
	a.mu.RLock()
	current := a.snapshot
	a.mu.RUnlock()
	if current.Generation != 0 && !reflect.DeepEqual(consent, current.Services) {
		return errors.New("private app consent changed")
	}
	data, err := verifiedRecord(mesh, dir, path)
	if err != nil {
		return err
	}
	var next appSnapshot
	if err := json.Unmarshal(data, &next); err != nil {
		return err
	}
	if current.Generation != 0 && reflect.DeepEqual(current, next) {
		return nil
	}
	return a.install(next, consent, time.Now())
}

func (a *appAuthority) authorize(peer, grant, service string) (ApprovedService, time.Time, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	elapsed := now.Sub(a.installed)
	drift := now.Round(0).Sub(a.installed.Round(0)) - elapsed
	if drift.Abs() > 2*time.Second || !now.Before(a.deadline) || now.Unix() >= a.snapshot.Issued+30 {
		return ApprovedService{}, time.Time{}, errAppDenied
	}
	for _, g := range a.snapshot.Grants {
		if g.ID != grant || g.Peer != peer || g.Service != service || now.Unix() < g.Start || now.Unix() >= g.Expiry {
			continue
		}
		for _, s := range a.snapshot.Services {
			if s.ID == service {
				deadline := a.deadline
				expiry := a.installed.Add(time.Unix(g.Expiry, 0).Sub(a.installed))
				if expiry.Before(deadline) {
					deadline = expiry
				}
				if now.Before(deadline) {
					return s, deadline, nil
				}
			}
		}
	}
	return ApprovedService{}, time.Time{}, errAppDenied
}

func checkAnswers(mesh string) func(ApprovedService, DNSAnswers) (netip.Addr, error) {
	return func(s ApprovedService, d DNSAnswers) (netip.Addr, error) {
		if len(d.Addresses) == 0 || len(d.Aliases) > 8 || len(s.Networks) == 0 {
			return netip.Addr{}, errAppDenied
		}
		seen := map[string]bool{s.Host: true}
		for _, alias := range d.Aliases {
			if seen[alias] || !slices.Contains(s.Aliases, alias) {
				return netip.Addr{}, errAppDenied
			}
			seen[alias] = true
		}
		var ranges, ips []string
		for _, prefix := range s.Networks {
			ranges = append(ranges, prefix.String())
		}
		for _, ip := range d.Addresses {
			if !ip.Is4() {
				return netip.Addr{}, errAppDenied
			}
			ips = append(ips, ip.String())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, mesh, "app-check", strings.Join(ranges, ","), strings.Join(ips, ",")).Run(); err != nil {
			return netip.Addr{}, errAppDenied
		}
		return d.Addresses[0], nil
	}
}
