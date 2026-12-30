// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dnsx

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/protect"
)

type stubProxy struct {
	ipn.Proxy
	id     string
	status atomic.Int32
}

func (p *stubProxy) ID() string    { return p.id }
func (p *stubProxy) Handle() uint64 { return 1 }
func (p *stubProxy) Status() int32 { return p.status.Load() }

type stubProxyProvider struct {
	ipn.ProxyProvider
	proxies map[string]*stubProxy
	// proxyToFn optionally simulates ProxyTo returning a stale/paused pin.
	proxyToFn func(pids []string) (ipn.Proxy, error)
	lastPids  []string
}

func (pp *stubProxyProvider) ProxyFor(id string) (ipn.Proxy, error) {
	if p, ok := pp.proxies[id]; ok {
		return p, nil
	}
	return nil, errors.New("not found")
}

func (pp *stubProxyProvider) ProxyTo(_ string, _ netip.AddrPort, _, _ string, pids []string) (ipn.Proxy, error) {
	pp.lastPids = append([]string(nil), pids...)
	if pp.proxyToFn != nil {
		return pp.proxyToFn(pids)
	}
	for _, id := range pids {
		if p, ok := pp.proxies[id]; ok {
			return p, nil
		}
	}
	return nil, errors.New("not found")
}

func TestChooseHealthyProxySkipsPausedAndEnded(t *testing.T) {
	wg1 := &stubProxy{id: "wg1"}
	wg1.status.Store(ipn.TPU)
	wg2 := &stubProxy{id: "wg2"}
	wg2.status.Store(ipn.END)
	base := &stubProxy{id: ipn.Base}
	base.status.Store(ipn.TOK)

	pp := &stubProxyProvider{
		proxies: map[string]*stubProxy{
			"wg1":    wg1,
			"wg2":    wg2,
			ipn.Base: base,
		},
	}
	ipps := []netip.AddrPort{netip.MustParseAddrPort("9.9.9.9:8443")}

	// Paused wg1 and ended wg2 must be excluded before calling ProxyTo.
	got := ChooseHealthyProxy("test", NetTypeTCP, ipps, []string{"wg1", "wg2", ipn.Base}, pp)
	if got != ipn.Base {
		t.Fatalf("got %q, want %q", got, ipn.Base)
	}
	if len(pp.lastPids) != 1 || pp.lastPids[0] != ipn.Base {
		t.Fatalf("ProxyTo received pids %v, want [%s]", pp.lastPids, ipn.Base)
	}

	// Only paused proxy -> must return NetNoProxy (never paused wg1).
	got = ChooseHealthyProxy("test", NetTypeTCP, ipps, []string{"wg1"}, pp)
	if got != NetNoProxy {
		t.Fatalf("all-paused got %q, want %q", got, NetNoProxy)
	}

	// Race where ProxyTo still returns a paused proxy -> must skip it and return active[0].
	pp.proxyToFn = func(_ []string) (ipn.Proxy, error) {
		return wg1, nil
	}
	got = ChooseHealthyProxy("test", NetTypeTCP, ipps, []string{ipn.Base}, pp)
	if got != ipn.Base {
		t.Fatalf("raced-paused got %q, want %q", got, ipn.Base)
	}

	// Empty ipps with paused pids[0] -> must fall back to active[0] (Base), not wg1.
	got = ChooseHealthyProxy("test", NetTypeTCP, nil, []string{"wg1", ipn.Base}, pp)
	if got != ipn.Base {
		t.Fatalf("empty-ipps got %q, want %q", got, ipn.Base)
	}

	// Nil ProxyProvider (including typed nil) must not panic.
	var typedNil *stubProxyProvider
	if got := ChooseHealthyProxy("test", NetTypeTCP, ipps, []string{ipn.Base}, typedNil); got != NetNoProxy {
		t.Fatalf("typed-nil provider got %q, want %q", got, NetNoProxy)
	}
}

func TestOverrideStatusFromTypedNil(t *testing.T) {
	var typedNil *stubProxy
	if y, st := OverrideStatusFrom(x.Proxy(typedNil)); y || st != Unknown {
		t.Fatalf("typed-nil OverrideStatusFrom = (%t, %d), want (false, %d)", y, st, Unknown)
	}
	_ = protect.MyUid
}
