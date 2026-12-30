// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dnscrypt

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/xdns"
	stamps "github.com/jedisct1/go-dnsstamps"
)

type mockConn struct {
	net.Conn
	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
	writes   atomic.Int32
	reads    atomic.Int32
	readWait bool
}

func newMockConn(readWait bool) *mockConn {
	return &mockConn{
		closedCh: make(chan struct{}),
		readWait: readWait,
	}
}

func (c *mockConn) SetDeadline(time.Time) error { return nil }

func (c *mockConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return len(b), nil
}

func (c *mockConn) Read(_ []byte) (int, error) {
	c.reads.Add(1)
	if c.readWait {
		<-c.closedCh
	}
	return 0, net.ErrClosed
}

func (c *mockConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *mockConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

type mockDialer struct {
	protect.RDialer
	dialFn func(network, addr string) (net.Conn, error)
	dials  atomic.Int32
}

func (d *mockDialer) ID() string { return "mock-dialer" }

func (d *mockDialer) Dial(network, addr string) (protect.Conn, error) {
	d.dials.Add(1)
	if d.dialFn != nil {
		return d.dialFn(network, addr)
	}
	return nil, errors.New("no dialFn")
}

type mockProxy struct {
	ipn.Proxy
	id     string
	hdl    uint64
	status atomic.Int32
	dialer *mockDialer
}

func (p *mockProxy) ID() string            { return p.id }
func (p *mockProxy) Handle() uint64        { return p.hdl }
func (p *mockProxy) Status() int32         { return p.status.Load() }
func (p *mockProxy) Dialer() protect.RDialer { return p.dialer }

type mockProxyProvider struct {
	ipn.ProxyProvider
	proxies map[string]*mockProxy
}

func (pp *mockProxyProvider) ProxyFor(id string) (ipn.Proxy, error) {
	if p, ok := pp.proxies[id]; ok {
		return p, nil
	}
	return nil, errors.New("proxy not found")
}

func (pp *mockProxyProvider) ProxyTo(_ string, _ netip.AddrPort, _, _ string, pids []string) (ipn.Proxy, error) {
	for _, id := range pids {
		if p, ok := pp.proxies[id]; ok {
			return p, nil
		}
	}
	return nil, errors.New("proxy not found")
}

func newTestServer(ctx context.Context, px ipn.ProxyProvider) (*server, context.CancelFunc) {
	sctx, cancel := context.WithCancel(ctx)
	ipp := netip.MustParseAddrPort("127.0.0.1:8443")
	si := &server{
		ctx:                sctx,
		done:               cancel,
		Proto:              stamps.StampProtoTypeDNSCrypt,
		CryptoConstruction: xdns.XChacha20Poly1305,
		Name:               "dc-test",
		HostName:           "2.dnscrypt-cert.test",
		UDPAddr:            *net.UDPAddrFromAddrPort(ipp),
		TCPAddr:            *net.TCPAddrFromAddrPort(ipp),
		proxies:            px,
		est:                core.NewP50Estimator(sctx),
	}
	si.status.Store(dnsx.Start)
	return si, cancel
}

func TestResolveSkipsPausedProxyAndFallsBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	wgDialer := &mockDialer{}
	wg1 := &mockProxy{id: "wg1", hdl: 101, dialer: wgDialer}
	wg1.status.Store(ipn.TPU)

	baseDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			return nil, errors.New("reached base")
		},
	}
	base := &mockProxy{id: ipn.Base, hdl: 102, dialer: baseDialer}
	base.status.Store(ipn.TOK)

	pp := &mockProxyProvider{
		proxies: map[string]*mockProxy{
			"wg1":    wg1,
			ipn.Base: base,
		},
	}
	si, sdone := newTestServer(ctx, pp)
	defer sdone()

	// Network specifies paused wg1 first, active Base second -> must pick Base and never dial wg1.
	smm := &x.DNSSummary{}
	_, _ = resolve(xdns.NetAndProxyID("udp", "wg1", ipn.Base), aquery("example.com"), si, smm)
	if wgDialer.dials.Load() != 0 {
		t.Fatalf("paused wg1 was dialed %d times, want 0", wgDialer.dials.Load())
	}
	if baseDialer.dials.Load() == 0 {
		t.Fatalf("expected active Base dialer to be used as fallback")
	}
	if smm.PID != ipn.Base {
		t.Fatalf("summary PID = %q, want %q", smm.PID, ipn.Base)
	}

	// Network specifies ONLY paused wg1 -> fail fast with Paused status, zero dials.
	baseDialer.dials.Store(0)
	smm2 := &x.DNSSummary{}
	_, err := resolve(xdns.NetAndProxyID("udp", "wg1"), aquery("example.com"), si, smm2)
	if err == nil {
		t.Fatalf("expected error for paused-only proxy")
	}
	if smm2.Status != dnsx.Paused {
		t.Fatalf("summary status = %d, want dnsx.Paused (%d)", smm2.Status, dnsx.Paused)
	}
	if wgDialer.dials.Load() != 0 || baseDialer.dials.Load() != 0 {
		t.Fatalf("expected zero dials when only proxy is paused, got wg=%d base=%d",
			wgDialer.dials.Load(), baseDialer.dials.Load())
	}
}

func TestDialPxRejectsPausedProxyAndClosesStaleConnOnDialerChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	staleConn := newMockConn(true)
	wgDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			return staleConn, nil
		},
	}
	wg1 := &mockProxy{id: "wg1", hdl: 101, dialer: wgDialer}
	wg1.status.Store(ipn.TOK)

	baseConn := newMockConn(false)
	baseDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			return baseConn, nil
		},
	}
	base := &mockProxy{id: ipn.Base, hdl: 102, dialer: baseDialer}
	base.status.Store(ipn.TOK)

	pp := &mockProxyProvider{
		proxies: map[string]*mockProxy{
			"wg1":    wg1,
			ipn.Base: base,
		},
	}
	si, sdone := newTestServer(ctx, pp)
	defer sdone()

	// Open & track a conn via wg1.
	c1, err := si.dialpx("wg1", "udp", "127.0.0.1:8443")
	if err != nil {
		t.Fatalf("dialpx wg1 err: %v", err)
	}
	if !si.trackConn(c1) {
		t.Fatalf("trackConn failed")
	}

	// Pausing wg1 makes dialpx fail fast without dialing.
	wg1.status.Store(ipn.TPU)
	if _, err := si.dialpx("wg1", "udp", "127.0.0.1:8443"); !errors.Is(err, errServerPaused) {
		t.Fatalf("dialpx paused err = %v, want %v", err, errServerPaused)
	}
	if wgDialer.dials.Load() != 1 {
		t.Fatalf("paused dialpx invoked dialer %d times, want 1", wgDialer.dials.Load())
	}

	// Switching dialer handle to Base must immediately close the stale conn from wg1.
	if _, err := si.dialpx(ipn.Base, "udp", "127.0.0.1:8443"); err != nil {
		t.Fatalf("dialpx base err: %v", err)
	}
	if !staleConn.isClosed() {
		t.Fatalf("expected stale conn from previous dialer to be closed on dialer switch")
	}
}

func TestRefreshClosesInFlightStaleUDPConnWithoutRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	inFlight := newMockConn(true)
	baseDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			return inFlight, nil
		},
	}
	base := &mockProxy{id: ipn.Base, hdl: 201, dialer: baseDialer}
	base.status.Store(ipn.TOK)

	pp := &mockProxyProvider{
		proxies: map[string]*mockProxy{
			ipn.Base: base,
		},
	}
	dc := newDcMult(ctx, pp)
	defer dc.Stop()

	si, sdone := newTestServer(ctx, pp)
	defer sdone()
	dc.serversInfo.Lock()
	dc.serversInfo.inner[si.Name] = si
	dc.serversInfo.Unlock()

	errCh := make(chan error, 1)
	go func() {
		var key [32]byte
		_, _, err := udpExchange(ipn.Base, si, nil, &key, []byte("ping"), make([]byte, 12))
		errCh <- err
	}()

	// Wait until udpExchange has written the query and is blocked in Read.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && inFlight.reads.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if inFlight.reads.Load() == 0 {
		t.Fatalf("udpExchange did not reach Read")
	}

	// Simulate network change teardown via DcMulti.Refresh().
	_, _ = dc.Refresh()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatalf("expected error after Refresh closed stale UDP conn")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("udpExchange hung after Refresh instead of aborting stale UDP conn")
	}

	if !inFlight.isClosed() {
		t.Fatalf("expected stale UDP conn to be closed by Refresh")
	}
	if got := inFlight.writes.Load(); got != 1 {
		t.Fatalf("udpExchange retried Write on closed socket: writes=%d, want 1", got)
	}
}
