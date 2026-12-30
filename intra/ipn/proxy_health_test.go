// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	x "github.com/celzero/firestack/intra/backend"
)

// healthTestRouter implements x.Router with atomic stat fields for testing
// healthy() under concurrent reads and socket-bounce timestamp transitions.
type healthTestRouter struct {
	x.Router
	lastOpen   atomic.Int64
	lastOK     atomic.Int64
	lastGoodRx atomic.Int64
	lastGoodTx atomic.Int64
	returnNil  atomic.Bool
}

func (r *healthTestRouter) Stat() *x.RouterStats {
	if r.returnNil.Load() {
		return nil
	}
	return &x.RouterStats{
		LastOpen:   r.lastOpen.Load(),
		LastOK:     r.lastOK.Load(),
		LastGoodRx: r.lastGoodRx.Load(),
		LastGoodTx: r.lastGoodTx.Load(),
	}
}

// healthTestProxy simulates a WireGuard proxy for healthy() and pin tests.
type healthTestProxy struct {
	Proxy
	id       string
	typ      string
	status   atomic.Int32
	router   *healthTestRouter
	nilRtr   atomic.Bool
	notOKCnt atomic.Int32
	pingCnt  atomic.Int32
	notOKCh  chan struct{}
	pingCh   chan struct{}
}

func newHealthTestProxy(id string, status int32) *healthTestProxy {
	p := &healthTestProxy{
		id:      id,
		typ:     WG,
		router:  &healthTestRouter{},
		notOKCh: make(chan struct{}, 16),
		pingCh:  make(chan struct{}, 16),
	}
	p.status.Store(status)
	return p
}

func (p *healthTestProxy) ID() string     { return p.id }
func (p *healthTestProxy) Type() string   { return p.typ }
func (p *healthTestProxy) Status() int32  { return p.status.Load() }
func (p *healthTestProxy) Handle() uint64 { return 1 }

func (p *healthTestProxy) Router() x.Router {
	if p.nilRtr.Load() {
		return nil
	}
	return p.router
}

func (p *healthTestProxy) onNotOK() (bool, bool) {
	p.notOKCnt.Add(1)
	select {
	case p.notOKCh <- struct{}{}:
	default:
	}
	return false, false
}

func (p *healthTestProxy) Ping() bool {
	p.pingCnt.Add(1)
	select {
	case p.pingCh <- struct{}{}:
	default:
	}
	return true
}

func TestHealthyIdleWgBeyondThresholdRejected(t *testing.T) {
	p := newHealthTestProxy("wg1", TOK)
	cur := now()
	idle := (112 * time.Minute).Milliseconds() // 1h 52m idle from repro log
	p.router.lastOpen.Store(cur - idle)
	p.router.lastOK.Store(cur - idle)
	p.router.lastGoodRx.Store(cur - idle)
	p.router.lastGoodTx.Store(cur - idle)

	err := healthy(p)
	if err == nil {
		t.Fatalf("expected idle wg1 beyond lastOKThreshold to be rejected")
	}
	if !strings.Contains(err.Error(), "lastOKBeyondThres? true") {
		t.Fatalf("unexpected error: %v", err)
	}

	select {
	case <-p.notOKCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected onNotOK() to be triggered for stale idle proxy")
	}
}

func TestHealthyFreshlyBouncedWgWithStaleLastOKAccepted(t *testing.T) {
	p := newHealthTestProxy("wg1", TOK)
	cur := now()
	stale := (112 * time.Minute).Milliseconds()
	// Socket bounced 3s ago (age < ageThreshold), while WireGuard's LastOK
	// handshake timestamp is still from 1h 52m ago.
	p.router.lastOpen.Store(cur - (3 * time.Second).Milliseconds())
	p.router.lastOK.Store(cur - stale)
	p.router.lastGoodRx.Store(cur - stale)
	p.router.lastGoodTx.Store(cur - stale)

	if err := healthy(p); err != nil {
		t.Fatalf("expected freshly bounced wg1 (age 3s) with stale LastOK to be accepted, got: %v", err)
	}

	// Should still nudge a keepalive/ping because LastOK > tzzTimeout.
	select {
	case <-p.pingCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected Ping() to be triggered for freshly bounced proxy with stale LastOK")
	}
	if got := p.notOKCnt.Load(); got != 0 {
		t.Fatalf("expected onNotOK() not to be called during bounce grace, got %d", got)
	}
}

func TestHealthyBouncedWgStillFailingPastAgeThresholdRejected(t *testing.T) {
	p := newHealthTestProxy("wg1", TOK)
	cur := now()
	stale := (112 * time.Minute).Milliseconds()
	// Socket bounced > ageThreshold (10s) ago and still has no fresh handshake.
	p.router.lastOpen.Store(cur - ageThreshold.Milliseconds() - 1000)
	p.router.lastOK.Store(cur - stale)
	p.router.lastGoodRx.Store(cur - stale)
	p.router.lastGoodTx.Store(cur - stale)

	err := healthy(p)
	if err == nil {
		t.Fatalf("expected bounced wg1 still lacking handshake past ageThreshold to be rejected")
	}
	if !strings.Contains(err.Error(), "lastOKBeyondThres? true") {
		t.Fatalf("unexpected error: %v", err)
	}

	select {
	case <-p.notOKCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected onNotOK() to be triggered after grace period expired")
	}
}

func TestHealthyNeverOKRespectsAgeThreshold(t *testing.T) {
	p := newHealthTestProxy("wg-new", TUP)
	cur := now()
	p.router.lastOpen.Store(cur - (2 * time.Second).Milliseconds())
	p.router.lastOK.Store(0)

	if err := healthy(p); err != nil {
		t.Fatalf("expected new wg proxy within ageThreshold to be accepted, got: %v", err)
	}

	p.router.lastOpen.Store(cur - ageThreshold.Milliseconds() - 1000)
	err := healthy(p)
	if err == nil {
		t.Fatalf("expected never-OK wg proxy past ageThreshold to be rejected")
	}
	if !strings.Contains(err.Error(), "lastOKNeverOK? true") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestHealthyNilGuards(t *testing.T) {
	if err := healthy(nil); err != errProxyNotFound {
		t.Fatalf("healthy(nil) = %v, want %v", err, errProxyNotFound)
	}

	var typedNil *healthTestProxy
	if err := healthy(typedNil); err != errProxyNotFound {
		t.Fatalf("healthy(typedNil) = %v, want %v", err, errProxyNotFound)
	}

	p := newHealthTestProxy("wg-nilr", TOK)
	p.nilRtr.Store(true)
	if err := healthy(p); err != errProxyNotFound {
		t.Fatalf("healthy(nil router) = %v, want %v", err, errProxyNotFound)
	}

	p.nilRtr.Store(false)
	p.router.returnNil.Store(true)
	if err := healthy(p); err != errProxyNotFound {
		t.Fatalf("healthy(nil stat) = %v, want %v", err, errProxyNotFound)
	}
}

func TestHealthyConcurrentTimestampUpdates(t *testing.T) {
	p := newHealthTestProxy("wg-race", TOK)
	cur := now()
	stale := (112 * time.Minute).Milliseconds()
	p.router.lastOpen.Store(cur - (3 * time.Second).Milliseconds())
	p.router.lastOK.Store(cur - stale)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				tnow := now()
				if i%2 == 0 {
					p.router.lastOpen.Store(tnow - (2 * time.Second).Milliseconds())
					p.router.lastOK.Store(tnow - stale)
				} else {
					p.router.lastOpen.Store(tnow - stale)
					p.router.lastOK.Store(tnow)
				}
				_ = healthy(p)
			}
		}()
	}
	wg.Wait()
}
