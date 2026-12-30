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
	hdl    atomic.Uint64
	status atomic.Int32
	dialer *mockDialer
}

func (p *mockProxy) ID() string            { return p.id }
func (p *mockProxy) Handle() uint64        { return p.hdl.Load() }
func (p *mockProxy) Status() int32         { return p.status.Load() }
func (p *mockProxy) Dialer() protect.RDialer { return p.dialer }

func newMockProxy(id string, hdl uint64, status int32, d *mockDialer) *mockProxy {
	p := &mockProxy{id: id, dialer: d}
	p.hdl.Store(hdl)
	p.status.Store(status)
	return p
}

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
	var pub [PublicKeySize]byte
	pub[0] = 1
	si := &server{
		ctx:                sctx,
		done:               cancel,
		Proto:              stamps.StampProtoTypeDNSCrypt,
		CryptoConstruction: xdns.XChacha20Poly1305,
		ClientPubKey:       &pub,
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
	wg1 := newMockProxy("wg1", 101, ipn.TPU, wgDialer)

	baseDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			return nil, errors.New("reached base")
		},
	}
	base := newMockProxy(ipn.Base, 102, ipn.TOK, baseDialer)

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

	wgConn1 := newMockConn(true)
	wgConn2 := newMockConn(true)
	var wgDialCount atomic.Int32
	wgDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			if wgDialCount.Add(1) == 1 {
				return wgConn1, nil
			}
			return wgConn2, nil
		},
	}
	wg1 := newMockProxy("wg1", 101, ipn.TOK, wgDialer)

	baseConn := newMockConn(true)
	baseDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			return baseConn, nil
		},
	}
	base := newMockProxy(ipn.Base, 102, ipn.TOK, baseDialer)

	pp := &mockProxyProvider{
		proxies: map[string]*mockProxy{
			"wg1":    wg1,
			ipn.Base: base,
		},
	}
	si, sdone := newTestServer(ctx, pp)
	defer sdone()

	// Open & track a conn via wg1 (hdl=101).
	c1, hdl1, err := si.dialpx("wg1", "udp", "127.0.0.1:8443")
	if err != nil {
		t.Fatalf("dialpx wg1 err: %v", err)
	}
	if !si.trackConn(c1, "wg1", hdl1) {
		t.Fatalf("trackConn wg1 failed")
	}

	// Pausing wg1 makes dialpx fail fast without dialing.
	wg1.status.Store(ipn.TPU)
	if _, _, err := si.dialpx("wg1", "udp", "127.0.0.1:8443"); !errors.Is(err, errServerPaused) {
		t.Fatalf("dialpx paused err = %v, want %v", err, errServerPaused)
	}
	if wgDialer.dials.Load() != 1 {
		t.Fatalf("paused dialpx invoked dialer %d times, want 1", wgDialer.dials.Load())
	}

	// Alternating query on a different proxy (Base, hdl=102) MUST NOT close wg1's live conn.
	cBase, hdlBase, err := si.dialpx(ipn.Base, "udp", "127.0.0.1:8443")
	if err != nil {
		t.Fatalf("dialpx base err: %v", err)
	}
	if !si.trackConn(cBase, ipn.Base, hdlBase) {
		t.Fatalf("trackConn base failed")
	}
	if wgConn1.isClosed() {
		t.Fatalf("dialing Base thrashed/closed live conn belonging to wg1")
	}

	// Rotating wg1's handle (101 -> 103) closes ONLY wg1's stale conn and leaves Base open.
	wg1.status.Store(ipn.TOK)
	wg1.hdl.Store(103)
	if _, _, err := si.dialpx("wg1", "udp", "127.0.0.1:8443"); err != nil {
		t.Fatalf("dialpx wg1 rotated err: %v", err)
	}
	if !wgConn1.isClosed() {
		t.Fatalf("expected stale wg1 conn (hdl=101) to be closed when wg1 rotated to hdl=103")
	}
	if baseConn.isClosed() {
		t.Fatalf("rotating wg1 handle must not close live Base conn")
	}
}

func TestMidDialHandleChangeRejectsStaleConnWithoutRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	staleConn := newMockConn(false)
	freshConn := newMockConn(true)
	var dialSeq atomic.Int32
	wgDialer := &mockDialer{
		dialFn: func(_, _ string) (net.Conn, error) {
			if dialSeq.Add(1) == 1 {
				close(dialStarted)
				<-releaseDial
				return staleConn, nil
			}
			return freshConn, nil
		},
	}
	wg1 := newMockProxy("wg1", 301, ipn.TOK, wgDialer)

	pp := &mockProxyProvider{
		proxies: map[string]*mockProxy{
			"wg1": wg1,
		},
	}
	si, sdone := newTestServer(ctx, pp)
	defer sdone()

	errCh := make(chan error, 1)
	go func() {
		var key [32]byte
		_, _, err := udpExchange("wg1", si, nil, &key, []byte("ping"), make([]byte, 12))
		errCh <- err
	}()

	<-dialStarted
	// Rotate wg1's handle mid-dial and record it via a concurrent dialpx.
	wg1.hdl.Store(302)
	c2, hdl2, err := si.dialpx("wg1", "udp", "127.0.0.1:8443")
	if err != nil {
		t.Fatalf("concurrent dialpx err: %v", err)
	}
	if !si.trackConn(c2, "wg1", hdl2) {
		t.Fatalf("trackConn for fresh handle 302 failed")
	}
	close(releaseDial)

	select {
	case err := <-errCh:
		if !errors.Is(err, errConnClosed) {
			t.Fatalf("udpExchange stale mid-dial err = %v, want %v", err, errConnClosed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("udpExchange hung on mid-dial handle rotation")
	}

	if !staleConn.isClosed() {
		t.Fatalf("expected stale mid-dial conn to be closed immediately")
	}
	if staleConn.writes.Load() != 0 || staleConn.reads.Load() != 0 {
		t.Fatalf("stale mid-dial conn must not be written/read (writes=%d reads=%d)",
			staleConn.writes.Load(), staleConn.reads.Load())
	}
	if freshConn.isClosed() {
		t.Fatalf("fresh conn on handle 302 must remain open")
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
	base := newMockProxy(ipn.Base, 201, ipn.TOK, baseDialer)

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
