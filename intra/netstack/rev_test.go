// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"net"
	"net/netip"
	"testing"

	"github.com/celzero/firestack/intra/settings"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type stubTCPHandler struct {
	revbase[*GTCPConn]
	reverseOK     bool
	reverseCalled bool
}

func (s *stubTCPHandler) Proxy(*GTCPConn, netip.AddrPort, netip.AddrPort) bool { return false }

func (s *stubTCPHandler) ReverseProxy(*GTCPConn, net.Conn, netip.AddrPort, netip.AddrPort) bool {
	s.reverseCalled = true
	return s.reverseOK
}

type stubUDPHandler struct {
	revbase[*GUDPConn]
	reverseOK     bool
	reverseCalled bool
}

func (s *stubUDPHandler) Proxy(*GUDPConn, netip.AddrPort, netip.AddrPort) bool { return false }
func (s *stubUDPHandler) ProxyMux(*GUDPConn, netip.AddrPort, netip.AddrPort, DemuxerFn) bool {
	return false
}

func (s *stubUDPHandler) ReverseProxy(*GUDPConn, net.Conn, netip.AddrPort, netip.AddrPort) bool {
	s.reverseCalled = true
	return s.reverseOK
}

func TestInboundPropagatesReverseProxyResult(t *testing.T) {
	prev := settings.IPProto.Load()
	settings.IPProto.Store(settings.IP46)
	t.Cleanup(func() { settings.IPProto.Store(prev) })

	src := netip.MustParseAddrPort("10.0.0.1:12345")
	dst := netip.MustParseAddrPort("10.0.0.2:8080")

	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

	tcpFail := &stubTCPHandler{revbase: revbase[*GTCPConn]{o: "t"}, reverseOK: false}
	if err := InboundTCP("t", nil, c1, dst, src, tcpFail); err == nil {
		t.Fatal("InboundTCP returned nil when ReverseProxy returned false")
	}
	if !tcpFail.reverseCalled {
		t.Fatal("InboundTCP did not invoke ReverseProxy")
	}

	tcpOK := &stubTCPHandler{revbase: revbase[*GTCPConn]{o: "t"}, reverseOK: true}
	if err := InboundTCP("t", nil, c1, dst, src, tcpOK); err != nil {
		t.Fatalf("InboundTCP returned %v when ReverseProxy returned true", err)
	}

	udpFail := &stubUDPHandler{revbase: revbase[*GUDPConn]{o: "u"}, reverseOK: false}
	if err := InboundUDP("u", nil, c1, dst, src, udpFail); err == nil {
		t.Fatal("InboundUDP returned nil when ReverseProxy returned false")
	}
	if !udpFail.reverseCalled {
		t.Fatal("InboundUDP did not invoke ReverseProxy")
	}

	udpOK := &stubUDPHandler{revbase: revbase[*GUDPConn]{o: "u"}, reverseOK: true}
	if err := InboundUDP("u", nil, c1, dst, src, udpOK); err != nil {
		t.Fatalf("InboundUDP returned %v when ReverseProxy returned true", err)
	}
}

func TestReverseProxyFailsWhenSourceCannotEstablish(t *testing.T) {
	prev := settings.IPProto.Load()
	settings.IPProto.Store(settings.IP46)
	t.Cleanup(func() { settings.IPProto.Store(prev) })

	// Empty stack with no routes forces DialTCPWithBind/DialUDP to fail cleanly.
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	src := netip.MustParseAddrPort("10.0.0.1:12345")
	dst := netip.MustParseAddrPort("10.0.0.2:8080")
	addrs := revip{stackip4: netip.MustParseAddr("10.0.0.2")}

	th := &stubTCPHandler{revbase: revbase[*GTCPConn]{o: "t"}, reverseOK: true}
	rt := newReverseTCP("t", s, 1, addrs, th)
	gt := makeGTCPConn("t", s, nil, src, dst)
	if rt.Proxy(gt, src, dst) {
		t.Fatal("revtcp.Proxy returned true when source establishment failed")
	}
	if th.reverseCalled {
		t.Fatal("revtcp.Proxy forwarded unestablished source to ReverseProxy")
	}

	uh := &stubUDPHandler{revbase: revbase[*GUDPConn]{o: "u"}, reverseOK: true}
	ru := newReverseUDP("u", s, 1, addrs, uh)
	gu := makeGUDPConn("u", s, nil, src, dst)
	if ru.Proxy(gu, src, dst) {
		t.Fatal("revudp.Proxy returned true when source establishment failed")
	}
	if uh.reverseCalled {
		t.Fatal("revudp.Proxy forwarded unestablished source to ReverseProxy")
	}
	if ru.ProxyMux(gu, src, dst, nil) {
		t.Fatal("revudp.ProxyMux returned true when source establishment failed")
	}
	if uh.reverseCalled {
		t.Fatal("revudp.ProxyMux forwarded unestablished source to ReverseProxy")
	}
}
