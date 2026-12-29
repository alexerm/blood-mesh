package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// Record only TCP opens and explicit wrong-peer decisions for a live grant.
// Transport failures and expired authority never establish a denial.
type appObservation struct {
	Gateway, Service, Grant, Peer, Result string
	Issued                                int64
	Generation                            uint64
	Environment, Revision                 string
}

func (a *appAuthority) observation(peer, id, service string, allowed bool) (appObservation, bool) {
	a.mu.RLock()
	p := a.snapshot
	a.mu.RUnlock()
	if !appIdentity(peer) || peer == p.Gateway {
		return appObservation{}, false
	}
	for _, g := range p.Grants {
		if g.ID != id || g.Service != service || allowed != (peer == g.Peer) {
			continue
		}
		if _, _, err := a.authorize(g.Peer, id, service); err != nil {
			return appObservation{}, false
		}
		a.mu.RLock()
		current := a.snapshot.Generation == p.Generation
		a.mu.RUnlock()
		result := "denied"
		if allowed {
			result = "allowed"
		}
		return appObservation{p.Gateway, service, id, peer, result, time.Now().Unix(), p.Generation, g.Environment, g.Revision}, current
	}
	return appObservation{}, false
}

func (a *appAuthority) observer(mesh, dir string) func(string, string, string, bool) {
	var mu sync.Mutex
	last := map[bool]appObservation{}
	return func(peer, id, service string, allowed bool) {
		r, ok := a.observation(peer, id, service, allowed)
		if !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		old := last[allowed]
		if old.Grant == r.Grant && old.Peer == peer && old.Generation == r.Generation {
			return
		}
		if err := r.save(mesh, dir); err != nil {
			log.Print("could not save gateway observation")
			return
		}
		last[allowed] = r
	}
}

func (r appObservation) save(mesh, dir string) error {
	tmp, err := os.MkdirTemp(dir, ".observation-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "record")
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err = exec.CommandContext(ctx, mesh, "app-prove", dir, path).Run(); err != nil {
		return err
	}
	dest := filepath.Join(dir, "app-"+r.Result+".json")
	if err = os.Rename(path+".proof", dest+".proof"); err != nil {
		return err
	}
	return os.Rename(path, dest)
}
