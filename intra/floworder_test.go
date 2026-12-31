// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
)

type fakeFlowRouter struct {
	backend.Router
	can4        bool
	can6        bool
	via         backend.Proxy
	viaErr      error
	containsRet bool
}

func (r *fakeFlowRouter) IP4() bool                  { return r.can4 }
func (r *fakeFlowRouter) IP6() bool                  { return r.can6 }
func (r *fakeFlowRouter) Via() (backend.Proxy, error) { return r.via, r.viaErr }
func (r *fakeFlowRouter) Contains(_, _ string) bool  { return r.containsRet }

type fakeFlowProxyProvider struct {
	ipn.ProxyProvider
	proxyToFn  func(who string, ipp netip.AddrPort, proto, uid string, pids []string) (ipn.Proxy, error)
	proxyForFn func(id string) (ipn.Proxy, error)
	seenDsts   []netip.AddrPort
}

func (p *fakeFlowProxyProvider) AutoActive() bool { return false }

func (p *fakeFlowProxyProvider) ProxyTo(who string, ipp netip.AddrPort, proto, uid string, pids []string) (ipn.Proxy, error) {
	p.seenDsts = append(p.seenDsts, ipp)
	if p.proxyToFn != nil {
		return p.proxyToFn(who, ipp, proto, uid, pids)
	}
	return nil, errors.New("unexpected ProxyTo")
}

func (p *fakeFlowProxyProvider) ProxyFor(id string) (ipn.Proxy, error) {
	if p.proxyForFn != nil {
		return p.proxyForFn(id)
	}
	return nil, errors.New("unexpected ProxyFor")
}

type fakeCloseConn struct {
	dummyProtectConn
	closed atomic.Bool
}

func (c *fakeCloseConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestIsUnderlayProxy(t *testing.T) {
	hop := &fakeRoutingProxy{id: ipn.GlobalH1}
	var typedNil *fakeRoutingProxy

	cases := []struct {
		name string
		px   ipn.Proxy
		want bool
	}{
		{"nil_interface", nil, false},
		{"typed_nil", typedNil, false},
		{"exit", &fakeRoutingProxy{id: ipn.Exit}, true},
		{"base_unhopped", &fakeRoutingProxy{id: ipn.Base, router: &fakeFlowRouter{can4: true, can6: true}}, true},
		{"base_nil_router", &fakeRoutingProxy{id: ipn.Base, router: nil}, true},
		{"base_hopped_global", &fakeRoutingProxy{id: ipn.Base, router: &fakeFlowRouter{can4: true, can6: true, via: hop}}, false},
		{"exit64_self_nat64", &fakeRoutingProxy{id: ipn.Rpn64}, false},
		{"wg1_overlay", &fakeRoutingProxy{id: "wg1"}, false},
		{"socks5_overlay", &fakeRoutingProxy{id: "s5-1"}, false},
		{"rpn_overlay", &fakeRoutingProxy{id: "mullvadrpn"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isUnderlayProxy(tc.px); got != tc.want {
				t.Fatalf("isUnderlayProxy(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestCanonicalizeCandidates(t *testing.T) {
	v4 := netip.MustParseAddrPort("1.2.3.4:443")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:443")
	local64 := netip.MustParseAddrPort("[64:ff9b:1:fffe::102:304]:443")

	cases := []struct {
		name               string
		realips            string
		target             netip.AddrPort
		undidAlg           bool
		targetIsLocalNat64 bool
		want               []netip.AddrPort
	}{
		{
			name:    "keeps_real_v4_and_v6_unmapped",
			realips: "::ffff:1.2.3.4,2001:db8::1,0.0.0.0",
			target:  v4,
			want:    []netip.AddrPort{v4, v6},
		},
		{
			name:               "local464_with_empty_realips_fails_closed",
			realips:            "",
			target:             local64,
			targetIsLocalNat64: true,
			want:               nil,
		},
		{
			name:               "local464_with_poisoned_unspec_fails_closed",
			realips:            "0.0.0.0,::,::ffff:0.0.0.0",
			target:             local64,
			targetIsLocalNat64: true,
			want:               nil,
		},
		{
			name:               "local464_with_real_v4_denats_without_orig",
			realips:            "1.2.3.4",
			target:             local64,
			targetIsLocalNat64: true,
			want:               []netip.AddrPort{v4},
		},
		{
			name:     "alg_target_excluded_when_realips_present",
			realips:  "2001:db8::1",
			target:   netip.MustParseAddrPort("100.64.0.9:443"),
			undidAlg: true,
			want:     []netip.AddrPort{v6},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := canonicalizeCandidates(tc.realips, tc.target, tc.undidAlg, tc.targetIsLocalNat64)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("idx %d: got %v, want %v (all: %v)", i, got[i], tc.want[i], got)
				}
			}
		})
	}
}

func TestFilterTargetsForProxy(t *testing.T) {
	saveRoutingGlobals(t)
	dialers.IPProtos(settings.IP6)
	settings.PtMode.Store(settings.PtModeAuto)

	orig4 := netip.MustParseAddrPort("1.2.3.4:443")
	nat64v4 := netip.MustParseAddrPort("[64:ff9b::1.2.3.4]:443")
	local64 := netip.MustParseAddrPort("[64:ff9b:1:fffe::102:304]:443")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:443")

	cases := []struct {
		name               string
		px                 ipn.Proxy
		realips            string
		target             netip.AddrPort
		undidAlg           bool
		targetIsLocalNat64 bool
		limit              int
		wantX46Calls       int32
		wantFirst          netip.AddrPort
		wantEmpty          bool
		forbidNat64        bool
	}{
		{
			name:         "wg1_v4only_overlay_on_ip6_underlay_no_x46",
			px:           &fakeRoutingProxy{id: "wg1", router: &fakeFlowRouter{can4: true, can6: false}},
			realips:      "1.2.3.4",
			target:       orig4,
			wantX46Calls: 0,
			wantFirst:    orig4,
			forbidNat64:  true,
		},
		{
			name:         "wg1_dualstack_overlay_keeps_native_v4_no_x46",
			px:           &fakeRoutingProxy{id: "wg1", router: &fakeFlowRouter{can4: true, can6: true}},
			realips:      "1.2.3.4,2001:db8::1",
			target:       orig4,
			wantX46Calls: 0,
			wantFirst:    orig4,
			forbidNat64:  true,
		},
		{
			name:         "wg1_v6only_overlay_picks_native_v6_no_x46",
			px:           &fakeRoutingProxy{id: "wg1", router: &fakeFlowRouter{can4: false, can6: true}},
			realips:      "1.2.3.4,2001:db8::1",
			target:       orig4,
			wantX46Calls: 0,
			wantFirst:    v6,
			forbidNat64:  true,
		},
		{
			name:         "exit_underlay_on_ip6_synthesizes_64ff9b",
			px:           &fakeRoutingProxy{id: ipn.Exit, router: &fakeFlowRouter{can4: true, can6: true}},
			realips:      "1.2.3.4",
			target:       orig4,
			wantX46Calls: 1,
			wantFirst:    nat64v4,
		},
		{
			name:         "base_unhopped_underlay_on_ip6_synthesizes_64ff9b",
			px:           &fakeRoutingProxy{id: ipn.Base, router: &fakeFlowRouter{can4: true, can6: true}},
			realips:      "1.2.3.4",
			target:       orig4,
			wantX46Calls: 1,
			wantFirst:    nat64v4,
		},
		{
			name:               "local464_empty_realips_fails_closed_overlay",
			px:                 &fakeRoutingProxy{id: "wg1", router: &fakeFlowRouter{can4: true, can6: true}},
			realips:            "",
			target:             local64,
			targetIsLocalNat64: true,
			wantX46Calls:       0,
			wantEmpty:          true,
		},
		{
			name:               "local464_empty_realips_fails_closed_exit",
			px:                 &fakeRoutingProxy{id: ipn.Exit, router: &fakeFlowRouter{can4: true, can6: true}},
			realips:            "",
			target:             local64,
			targetIsLocalNat64: true,
			wantX46Calls:       0,
			wantEmpty:          true,
		},
		{
			name:               "local464_poisoned_realips_fails_closed_exit",
			px:                 &fakeRoutingProxy{id: ipn.Exit, router: &fakeFlowRouter{can4: true, can6: true}},
			realips:            "0.0.0.0,::",
			target:             local64,
			targetIsLocalNat64: true,
			wantX46Calls:       0,
			wantEmpty:          true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeRoutingResolver{}
			bh := &baseHandler{resolver: r}

			targets, _, _ := bh.filterTargetsForProxy(tc.px, tc.realips, tc.target, tc.undidAlg, tc.targetIsLocalNat64, tc.limit)
			if got := r.x46Calls.Load(); (tc.wantX46Calls == 0 && got != 0) || (tc.wantX46Calls > 0 && got < tc.wantX46Calls) {
				t.Fatalf("X46 calls = %d, want %s%d (targets: %v)", got, func() string {
					if tc.wantX46Calls > 0 {
						return ">="
					}
					return ""
				}(), tc.wantX46Calls, targets)
			}
			if tc.wantEmpty {
				if len(targets) != 0 {
					t.Fatalf("expected empty targets, got %v", targets)
				}
				return
			}
			if len(targets) == 0 || targets[0] != tc.wantFirst {
				t.Fatalf("targets[0] = %v, want %v (all: %v)", targets, tc.wantFirst, targets)
			}
			if tc.forbidNat64 {
				for _, ap := range targets {
					if isWellKnownNat64(ap.Addr()) {
						t.Fatalf("overlay leaked carrier NAT64 target %v in %v", ap, targets)
					}
				}
			}
		})
	}
}

func TestFlowOrderTcpAndIcmpStageOrdering(t *testing.T) {
	saveRoutingGlobals(t)
	origBlock := settings.BlockMode.Load()
	origLoop := settings.Loopingback.Load()
	t.Cleanup(func() {
		settings.BlockMode.Store(origBlock)
		settings.Loopingback.Store(origLoop)
	})

	dialers.IPProtos(settings.IP6)
	settings.PtMode.Store(settings.PtModeAuto)
	settings.BlockMode.Store(settings.BlockModeFilter)
	settings.Loopingback.Store(false)

	src := netip.MustParseAddrPort("10.0.0.2:45000")
	realV4 := netip.MustParseAddrPort("1.2.3.4:443")
	nat64V4 := netip.MustParseAddrPort("[64:ff9b::1.2.3.4]:443")

	t.Run("tcp_proxyto_sees_real_v4_and_circular_fallback_synthesizes_for_exit", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		var dialed []string
		exitDialer := &fakeRoutingDialer{
			dialFn: func(_, addr string) (protect.Conn, error) {
				dialed = append(dialed, addr)
				return nil, errors.New("stop after recording target")
			},
		}
		exitPx := &fakeRoutingProxy{id: ipn.Exit, dialer: exitDialer, router: &fakeFlowRouter{can4: true, can6: true, containsRet: true}}
		pp := &fakeFlowProxyProvider{
			proxyToFn: func(_ string, ipp netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
				return nil, ipn.ErrCircularRoute
			},
			proxyForFn: func(id string) (ipn.Proxy, error) {
				if id == ipn.Exit {
					return exitPx, nil
				}
				return nil, errors.New("unexpected id")
			},
		}
		r := &fakeRoutingIcmpResolver{}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "tcp-flow", PIDCSV: "wg1"}}
		h := NewTCPHandler(ctx, r, pp, l).(*tcpHandler)

		_ = h.Proxy(nil, src, realV4)

		if len(pp.seenDsts) != 1 || pp.seenDsts[0] != realV4 {
			t.Fatalf("Stage 2 ProxyTo saw %v, want [%v]", pp.seenDsts, realV4)
		}
		if len(dialed) == 0 || dialed[0] != nat64V4.String() {
			t.Fatalf("Stage 3 Exit fallback dialed %v, want first=%s", dialed, nat64V4.String())
		}
		if r.x46Calls.Load() == 0 {
			t.Fatalf("expected on-demand X46 synthesis for Exit fallback")
		}
	})

	t.Run("tcp_wg1_overlay_never_synthesizes_64ff9b", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		var dialed []string
		wgDialer := &fakeRoutingDialer{
			dialFn: func(_, addr string) (protect.Conn, error) {
				dialed = append(dialed, addr)
				return nil, errors.New("stop after recording target")
			},
		}
		wgPx := &fakeRoutingProxy{id: "wg1", dialer: wgDialer, router: &fakeFlowRouter{can4: true, can6: false, containsRet: true}}
		pp := &fakeFlowProxyProvider{
			proxyToFn: func(_ string, _ netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
				return wgPx, nil
			},
		}
		r := &fakeRoutingIcmpResolver{}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "tcp-wg1", PIDCSV: "wg1"}}
		h := NewTCPHandler(ctx, r, pp, l).(*tcpHandler)

		_ = h.Proxy(nil, src, realV4)

		if len(pp.seenDsts) != 1 || pp.seenDsts[0] != realV4 {
			t.Fatalf("ProxyTo saw %v, want [%v]", pp.seenDsts, realV4)
		}
		if r.x46Calls.Load() != 0 {
			t.Fatalf("expected 0 X46 calls for wg1 overlay, got %d", r.x46Calls.Load())
		}
		if len(dialed) != 1 || dialed[0] != realV4.String() {
			t.Fatalf("wg1 dialed %v, want [%s]", dialed, realV4.String())
		}
	})

	t.Run("udp_local464_empty_fails_closed_before_proxyto", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		local64 := netip.MustParseAddrPort("[64:ff9b:1:fffe::102:304]:53")
		r := &fakeRoutingIcmpResolver{}
		r.isNat64Fn = func(id string, _ netip.Addr) bool {
			return id == dnsx.Local464Resolver
		}
		pp := &fakeFlowProxyProvider{}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "udp-local464", PIDCSV: ipn.Exit}}
		h := NewUDPHandler(ctx, r, pp, l).(*udpHandler)

		pc, _, err := h.Connect(nil, src, local64, nil)
		if pc != nil || !errors.Is(err, errUdpNoTarget) {
			t.Fatalf("expected nil conn and errUdpNoTarget, got pc=%v err=%v", pc, err)
		}
		if len(pp.seenDsts) != 0 {
			t.Fatalf("ProxyTo must not be called for empty Local464 target, saw %v", pp.seenDsts)
		}
	})

	t.Run("icmp_proxyto_before_x46_on_ip6_underlay", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		r := &fakeRoutingIcmpResolver{}
		wgPx := &fakeRoutingProxy{id: "wg1", dialer: nil, router: &fakeFlowRouter{can4: true, can6: false}}
		pp := &fakeFlowProxyProvider{
			proxyToFn: func(_ string, _ netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
				return wgPx, nil
			},
		}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "icmp-wg1", PIDCSV: "wg1"}}
		h := NewICMPHandler(ctx, r, pp, l).(*icmpHandler)

		orig := netip.MustParseAddrPort("1.2.3.4:0")
		_ = h.Ping([]byte{8, 0, 0, 0, 0, 0, 0, 0}, src, orig)
		if len(pp.seenDsts) != 1 || pp.seenDsts[0] != orig {
			t.Fatalf("ICMP ProxyTo saw %v, want [%v]", pp.seenDsts, orig)
		}
		if r.x46Calls.Load() != 0 {
			t.Fatalf("expected 0 X46 calls for wg1 ICMP overlay, got %d", r.x46Calls.Load())
		}
	})
}

type fakeProbeDialer struct {
	fakeRoutingDialer
	probeCalls atomic.Int32
	lastProto  string
	lastLocal  string
}

func (f *fakeProbeDialer) Probe(network, local string) (protect.PacketConn, error) {
	f.probeCalls.Add(1)
	f.lastProto = network
	f.lastLocal = local
	return nil, errors.New("stop after recording probe")
}

type fakeAlgGateway struct {
	dnsx.Gateway
	xFn func(maybeAlg netip.Addr, cid, uid string) ([]netip.Addr, bool)
}

func (g *fakeAlgGateway) X(maybeAlg netip.Addr, cid, uid string, _ ...string) ([]netip.Addr, bool) {
	if g.xFn != nil {
		return g.xFn(maybeAlg, cid, uid)
	}
	return nil, false
}

func (g *fakeAlgGateway) PTR(_ netip.Addr, _, _, _ string, _ bool) (string, bool) {
	return "", false
}

func (g *fakeAlgGateway) RDNSBL(_ netip.Addr) string { return "" }

func (g *fakeAlgGateway) Translating() bool { return false }

type fakeGwIcmpResolver struct {
	fakeRoutingResolver
	gw dnsx.Gateway
}

func (f *fakeGwIcmpResolver) Gateway() dnsx.Gateway { return f.gw }

func TestIcmpLocal464AndAlgNoLeak(t *testing.T) {
	saveRoutingGlobals(t)
	origBlock := settings.BlockMode.Load()
	origLoop := settings.Loopingback.Load()
	t.Cleanup(func() {
		settings.BlockMode.Store(origBlock)
		settings.Loopingback.Store(origLoop)
	})

	settings.PtMode.Store(settings.PtModeAuto)
	settings.BlockMode.Store(settings.BlockModeFilter)
	settings.Loopingback.Store(false)

	src := netip.MustParseAddrPort("[fd66::1]:0")
	local64 := netip.MustParseAddrPort("[64:ff9b:1:fffe::22a0:6f91]:0")
	realV4 := netip.MustParseAddr("34.160.111.145")
	realV4AP := netip.AddrPortFrom(realV4, 0)

	t.Run("local464_ipv4_only_realips_fails_closed_without_leaking_target", func(t *testing.T) {
		dialers.IPProtos(settings.IP4)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		d := &fakeProbeDialer{}
		exitPx := &fakeRoutingProxy{id: ipn.Exit, dialer: d, router: &fakeFlowRouter{can4: true, can6: false}}
		pp := &fakeFlowProxyProvider{
			proxyToFn: func(_ string, _ netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
				return exitPx, nil
			},
		}
		r := &fakeGwIcmpResolver{
			gw: &fakeAlgGateway{
				xFn: func(a netip.Addr, _, _ string) ([]netip.Addr, bool) {
					return []netip.Addr{realV4}, false
				},
			},
		}
		r.isNat64Fn = func(id string, _ netip.Addr) bool {
			return id == dnsx.Local464Resolver
		}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "icmp-l464-v4only", PIDCSV: ipn.Exit}}
		h := NewICMPHandler(ctx, r, pp, l).(*icmpHandler)

		echoed := h.Ping([]byte{128, 0, 0, 0, 0, 0, 0, 0}, src, local64)
		if echoed {
			t.Fatalf("expected echoed=false for Local464 ICMPv6 with IPv4-only realips")
		}
		if len(pp.seenDsts) != 1 || pp.seenDsts[0] != realV4AP {
			t.Fatalf("Stage 2 ProxyTo saw %v, want real candidate [%v]", pp.seenDsts, realV4AP)
		}
		if d.probeCalls.Load() != 0 {
			t.Fatalf("expected 0 Probe calls (fail closed), got %d (proto=%s)", d.probeCalls.Load(), d.lastProto)
		}
	})

	t.Run("alg_opposite_family_realips_fails_closed_without_leaking_target", func(t *testing.T) {
		dialers.IPProtos(settings.IP4)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		alg6 := netip.MustParseAddrPort("[fd00::1234]:0")
		d := &fakeProbeDialer{}
		exitPx := &fakeRoutingProxy{id: ipn.Exit, dialer: d, router: &fakeFlowRouter{can4: true, can6: false}}
		pp := &fakeFlowProxyProvider{
			proxyToFn: func(_ string, _ netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
				return exitPx, nil
			},
		}
		r := &fakeGwIcmpResolver{
			gw: &fakeAlgGateway{
				xFn: func(_ netip.Addr, _, _ string) ([]netip.Addr, bool) {
					return []netip.Addr{realV4}, true
				},
			},
		}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "icmp-alg-opp", PIDCSV: ipn.Exit}}
		h := NewICMPHandler(ctx, r, pp, l).(*icmpHandler)

		echoed := h.Ping([]byte{128, 0, 0, 0, 0, 0, 0, 0}, src, alg6)
		if echoed {
			t.Fatalf("expected echoed=false for ALG ICMPv6 with IPv4-only realips")
		}
		if len(pp.seenDsts) != 1 || pp.seenDsts[0] != realV4AP {
			t.Fatalf("Stage 2 ProxyTo saw %v, want real candidate [%v]", pp.seenDsts, realV4AP)
		}
		if d.probeCalls.Load() != 0 {
			t.Fatalf("expected 0 Probe calls (fail closed), got %d", d.probeCalls.Load())
		}
	})

	t.Run("local464_exit_on_ip6_underlay_uses_x46_target", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		d := &fakeProbeDialer{}
		exitPx := &fakeRoutingProxy{id: ipn.Exit, dialer: d, router: &fakeFlowRouter{can4: true, can6: true}}
		pp := &fakeFlowProxyProvider{
			proxyToFn: func(_ string, _ netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
				return exitPx, nil
			},
		}
		r := &fakeGwIcmpResolver{
			gw: &fakeAlgGateway{
				xFn: func(_ netip.Addr, _, _ string) ([]netip.Addr, bool) {
					return []netip.Addr{realV4}, false
				},
			},
		}
		r.isNat64Fn = func(id string, _ netip.Addr) bool {
			return id == dnsx.Local464Resolver
		}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "icmp-l464-x46", PIDCSV: ipn.Exit}}
		h := NewICMPHandler(ctx, r, pp, l).(*icmpHandler)

		_ = h.Ping([]byte{128, 0, 0, 0, 0, 0, 0, 0}, src, local64)
		if len(pp.seenDsts) != 1 || pp.seenDsts[0] != realV4AP {
			t.Fatalf("Stage 2 ProxyTo saw %v, want real candidate [%v]", pp.seenDsts, realV4AP)
		}
		if r.x46Calls.Load() == 0 {
			t.Fatalf("expected Stage 3 X46 synthesis for Local464 Exit on IPv6 underlay")
		}
		if d.probeCalls.Load() != 1 || d.lastProto != "udp6" {
			t.Fatalf("expected 1 udp6 Probe call on synthesized X46 target, got calls=%d proto=%s",
				d.probeCalls.Load(), d.lastProto)
		}
	})
}

func TestExitNat64StaleTeardownAndSkip(t *testing.T) {
	saveRoutingGlobals(t)
	settings.PtMode.Store(settings.PtModeAuto)
	settings.PortForward.Store(false)
	settings.EndpointIndependentMapping.Store(false)

	t.Run("closes_stale_exit_nat64_conns_on_l3_change", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		h := NewTCPHandler(ctx, &fakeRoutingResolver{}, &fakeFlowProxyProvider{}, nooplistener).(*tcpHandler)
		c1 := &fakeCloseConn{}
		c2 := &fakeCloseConn{}
		h.trackExitNat64("cid1", c1)
		h.trackExitNat64("cid2", c2)
		h.untrackExitNat64("cid2")

		// Trigger underlay L3 transition from IP6 -> IP46.
		dialers.IPProtos(settings.IP46)

		deadline := time.Now().Add(2 * time.Second)
		for !c1.closed.Load() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !c1.closed.Load() {
			t.Fatalf("expected tracked Exit 64:ff9b:: conn c1 to be closed on L3 transition")
		}
		if c2.closed.Load() {
			t.Fatalf("expected untracked conn c2 to remain open")
		}
	})

	t.Run("reset_closes_tracked_exit_nat64_conns", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		h := NewTCPHandler(ctx, &fakeRoutingResolver{}, &fakeFlowProxyProvider{}, nooplistener).(*tcpHandler)
		c := &fakeCloseConn{}
		h.trackExitNat64("cid-reset", c)
		h.Reset()
		if !c.closed.Load() {
			t.Fatalf("expected tracked Exit 64:ff9b:: conn to close on Reset()")
		}
	})

	t.Run("handle_skips_stale_exit_64ff9b_on_v4_underlay", func(t *testing.T) {
		dialers.IPProtos(settings.IP4)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		d := &fakeRoutingDialer{}
		px := &fakeRoutingProxy{id: ipn.Exit, dialer: d, router: &fakeFlowRouter{can4: true, can6: true, containsRet: true}}
		h := NewTCPHandler(ctx, &fakeRoutingResolver{}, &fakeFlowProxyProvider{}, nooplistener).(*tcpHandler)

		src := netip.MustParseAddrPort("[fd66::1]:50001")
		staleNat64 := netip.MustParseAddrPort("[64:ff9b::df9:8d74]:443")
		smm := tcpSummary("cid-stale", "1000", src.Addr(), staleNat64.Addr())

		cont, err := h.handle(px, nil, src, staleNat64, false, smm)
		if !cont || err == nil {
			t.Fatalf("expected cont=true and error skipping stale nat64 target, got cont=%v err=%v", cont, err)
		}
		if d.dialCalls.Load() != 0 || d.dialBindCalls.Load() != 0 {
			t.Fatalf("expected 0 dial calls for stale 64:ff9b:: target on IPv4 underlay, got dial=%d bind=%d",
				d.dialCalls.Load(), d.dialBindCalls.Load())
		}
	})

	t.Run("trackExitNat64Checked_aborts_conn_when_l3_flips_during_dial", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		h := NewTCPHandler(ctx, &fakeRoutingResolver{}, &fakeFlowProxyProvider{}, nooplistener).(*tcpHandler)
		protoSnap := dialers.IPChanges().Load()
		c := &fakeCloseConn{}

		// Simulate L3 transition IP6 -> IP4 occurring during Dial/handshake before trackExitNat64.
		dialers.IPProtos(settings.IP4)

		err := h.trackExitNat64Checked("cid-race", c, protoSnap)
		if err == nil {
			t.Fatalf("expected error aborting stale nat64 conn after IP6->IP4 transition")
		}
		if !c.closed.Load() {
			t.Fatalf("expected stale conn to be closed")
		}
		h.nat64mu.Lock()
		_, stillTracked := h.exitNat64["cid-race"]
		h.nat64mu.Unlock()
		if stillTracked {
			t.Fatalf("expected aborted conn to be untracked from exitNat64")
		}

		// Forced PtMode keeps the conn tracked.
		dialers.IPProtos(settings.IP6)
		protoSnap2 := dialers.IPChanges().Load()
		settings.PtMode.Store(settings.PtModeForce46)
		dialers.IPProtos(settings.IP4)
		cForce := &fakeCloseConn{}
		if err := h.trackExitNat64Checked("cid-force", cForce, protoSnap2); err != nil {
			t.Fatalf("expected nil err under PtModeForce46, got %v", err)
		}
		if cForce.closed.Load() {
			t.Fatalf("expected conn to stay open under PtModeForce46")
		}
		h.untrackExitNat64("cid-force")
		settings.PtMode.Store(settings.PtModeAuto)

		// Dual-stack transition IP6 -> IP46 (Use6() == true) keeps the conn open.
		dialers.IPProtos(settings.IP6)
		protoSnap3 := dialers.IPChanges().Load()
		dialers.IPProtos(settings.IP46)
		cDual := &fakeCloseConn{}
		if err := h.trackExitNat64Checked("cid-dual", cDual, protoSnap3); err != nil {
			t.Fatalf("expected nil err on IP6->IP46 (Use6()==true), got %v", err)
		}
		if cDual.closed.Load() {
			t.Fatalf("expected conn to stay open on IP6->IP46")
		}
		h.untrackExitNat64("cid-dual")
	})
}
