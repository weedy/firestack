// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"net/netip"
	"testing"

	"github.com/celzero/firestack/intra/ipn/multihost"
	"github.com/celzero/firestack/intra/ipn/wg"
	"github.com/celzero/firestack/intra/settings"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// fakeWgConn satisfies wgconn for wgproxy.update() tests without opening sockets.
type fakeWgConn struct {
	conn.Bind
	closed bool
}

func (f *fakeWgConn) RemoteAddr() netip.AddrPort { return netip.AddrPort{} }
func (f *fakeWgConn) Pause() bool                { return true }
func (f *fakeWgConn) Resume() bool               { return true }
func (f *fakeWgConn) Closed() bool               { return f.closed }

// newTestWgTun constructs a minimal wgtun backed by a real gVisor stack and
// channel endpoint configured with the requested HandleLocal value.
func newTestWgTun(t *testing.T, handleLocal bool) *wgtun {
	t.Helper()
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        handleLocal,
	}
	s := stack.New(opts)
	ep := channel.New(64, 1420, "")
	if err := s.CreateNIC(wgnic, ep); err != nil {
		ep.Close()
		s.Destroy()
		t.Fatalf("CreateNIC(%d) failed: %v", wgnic, err)
	}
	t.Cleanup(func() {
		s.Destroy()
	})
	tun := &wgtun{
		id:    "wg-test",
		idhdl: "wg-test:0",
		stack: s,
		ep:    ep,
	}
	tun.status.Store(TUP)
	return tun
}

// buildIPv4UDPPacket constructs a valid IPv4/UDP packet buffer for inbound injection.
func buildIPv4UDPPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) *stack.PacketBuffer {
	totalLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	buf := make([]byte, totalLen)

	ip := header.IPv4(buf[:header.IPv4MinimumSize])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	u := header.UDP(buf[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(buf[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(header.UDPMinimumSize+len(payload)))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))

	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf),
	})
}

func isSpoofingEnabled(s *stack.Stack) bool {
	// CheckLocalAddress with nicID=0 returns the NIC ID when spoofing is enabled,
	// even for an address not assigned to any NIC.
	probe := tcpip.AddrFrom4([4]byte{198, 51, 100, 99})
	return s.CheckLocalAddress(0, ipv4.ProtocolNumber, probe) == wgnic
}

func TestMaybeSpoofHandleLocalRefusesPromiscuous(t *testing.T) {
	wt := newTestWgTun(t, true /* handleLocal */)

	localIP := netip.MustParseAddr("10.0.0.2")
	pa := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4(localIP.As4()),
			PrefixLen: 24,
		},
	}
	if err := wt.stack.AddProtocolAddress(wgnic, pa, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress failed: %v", err)
	}

	// Enabling spoofing/promiscuous on a HandleLocal stack must be refused.
	wt.maybeSpoof(true)

	info := wt.stack.NICInfo()[wgnic]
	if info.Flags.Promiscuous {
		t.Fatalf("expected Promiscuous=false on HandleLocal stack, got true")
	}
	if isSpoofingEnabled(wt.stack) {
		t.Fatalf("expected spoofing=false on HandleLocal stack, got true")
	}

	// Inject an inbound packet from an external source to verify it is not dropped
	// as InvalidSourceAddressesReceived.
	pkt := buildIPv4UDPPacket(netip.MustParseAddr("1.1.1.1"), localIP, 12345, 5353, []byte("ping"))
	defer pkt.DecRef()
	wt.ep.InjectInbound(ipv4.ProtocolNumber, pkt)

	if got := wt.stack.Stats().IP.ValidPacketsReceived.Value(); got != 1 {
		t.Fatalf("expected ValidPacketsReceived=1, got %d", got)
	}
	if got := wt.stack.Stats().IP.InvalidSourceAddressesReceived.Value(); got != 0 {
		t.Fatalf("expected InvalidSourceAddressesReceived=0, got %d", got)
	}

	// Disabling remains safe on a HandleLocal stack.
	wt.maybeSpoof(false)
	if wt.stack.NICInfo()[wgnic].Flags.Promiscuous {
		t.Fatalf("expected Promiscuous=false after maybeSpoof(false)")
	}
	if isSpoofingEnabled(wt.stack) {
		t.Fatalf("expected spoofing=false after maybeSpoof(false)")
	}
}

func TestMaybeSpoofNonHandleLocalToggles(t *testing.T) {
	wt := newTestWgTun(t, false /* handleLocal */)

	wt.maybeSpoof(true)
	if !wt.stack.NICInfo()[wgnic].Flags.Promiscuous {
		t.Fatalf("expected Promiscuous=true on non-HandleLocal stack after maybeSpoof(true)")
	}
	if !isSpoofingEnabled(wt.stack) {
		t.Fatalf("expected spoofing=true on non-HandleLocal stack after maybeSpoof(true)")
	}

	wt.maybeSpoof(false)
	if wt.stack.NICInfo()[wgnic].Flags.Promiscuous {
		t.Fatalf("expected Promiscuous=false on non-HandleLocal stack after maybeSpoof(false)")
	}
	if isSpoofingEnabled(wt.stack) {
		t.Fatalf("expected spoofing=false on non-HandleLocal stack after maybeSpoof(false)")
	}
}

func TestWgProxyUpdateHandleLocalMismatch(t *testing.T) {
	orig := settings.ExperimentalWireGuard.Load()
	t.Cleanup(func() {
		settings.ExperimentalWireGuard.Store(orig)
	})

	cases := []struct {
		name        string
		handleLocal bool
		expWG       bool
	}{
		{
			name:        "HandleLocalTrue_ExperimentalWGTrue",
			handleLocal: true,
			expWG:       true,
		},
		{
			name:        "HandleLocalFalse_ExperimentalWGFalse",
			handleLocal: false,
			expWG:       false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings.ExperimentalWireGuard.Store(tc.expWG)
			wt := newTestWgTun(t, tc.handleLocal)
			w := &wgproxy{
				wgtun: wt,
				wgep:  &fakeWgConn{closed: false},
			}
			// Returning false (anew) before parsing/Device access confirms recreation
			// is forced on HandleLocal mismatch (w.Device is intentionally nil).
			if reused := w.update(wt.id, ""); reused {
				t.Fatalf("expected update() to return anew (false) when HandleLocal=%t and ExperimentalWireGuard=%t", tc.handleLocal, tc.expWG)
			}
		})
	}
}

func TestMakeWgTunSyncInitMatchesHandleLocal(t *testing.T) {
	orig := settings.ExperimentalWireGuard.Load()
	t.Cleanup(func() {
		settings.ExperimentalWireGuard.Store(orig)
	})

	for _, expWG := range []bool{false, true} {
		name := "ExpWGFalse"
		if expWG {
			name = "ExpWGTrue"
		}
		t.Run(name, func(t *testing.T) {
			settings.ExperimentalWireGuard.Store(expWG)
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			ifopts := wgifopts{
				ifaddrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/24")},
				dns:     multihost.New("testdns"),
				eps:     multihost.NewMap("testep"),
				mtu:     1420,
				amnezia: wg.NewAmnezia("test"),
			}
			lp := LinkProps{l3: settings.IP4, mtu: 1420}

			wt, err := makeWgTun(ctx, "wg-sync", "", nil, nil, lp, ifopts)
			if err != nil {
				t.Fatalf("makeWgTun failed: %v", err)
			}
			t.Cleanup(func() {
				wt.done()
				wt.stack.Destroy()
			})

			// Must be set synchronously before makeWgTun returns (no async wait).
			if got := wt.stack.HandleLocal(); got != !expWG {
				t.Fatalf("expected HandleLocal=%t, got %t", !expWG, got)
			}
			if got := wt.stack.NICInfo()[wgnic].Flags.Promiscuous; got != expWG {
				t.Fatalf("expected Promiscuous=%t synchronously, got %t", expWG, got)
			}
			if got := isSpoofingEnabled(wt.stack); got != expWG {
				t.Fatalf("expected spoofing=%t synchronously, got %t", expWG, got)
			}
			select {
			case ev := <-wt.events:
				if ev != tun.EventUp {
					t.Fatalf("expected EventUp, got %v", ev)
				}
			default:
				t.Fatalf("expected EventUp to be queued")
			}
		})
	}
}
