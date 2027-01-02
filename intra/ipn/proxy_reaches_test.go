// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/protect"
	"github.com/miekg/dns"
)

type countingIPMapper struct {
	calls atomic.Int32
	addrs []netip.Addr
}

func (m *countingIPMapper) Lookup(_ *dns.Msg, _ string, _ ...string) (*dns.Msg, error) {
	m.calls.Add(1)
	return nil, errors.New("unexpected Lookup")
}

func (m *countingIPMapper) LookupNetIP(_ context.Context, _, _, _ string, _ ...string) ([]netip.Addr, error) {
	m.calls.Add(1)
	if len(m.addrs) == 0 {
		return nil, errors.New("unexpected LookupNetIP")
	}
	return m.addrs, nil
}

type reachesStubProxy struct {
	Proxy
	id     string
	typ    string
	status int32
	mu     sync.Mutex
	dialed []string
}

func (p *reachesStubProxy) ID() string     { return p.id }
func (p *reachesStubProxy) Type() string   { return p.typ }
func (p *reachesStubProxy) Status() int32  { return p.status }
func (p *reachesStubProxy) Handle() uint64 { return 1 }
func (p *reachesStubProxy) DNS() string    { return "" }

func (p *reachesStubProxy) Dial(_, addr string) (protect.Conn, error) {
	p.mu.Lock()
	p.dialed = append(p.dialed, addr)
	p.mu.Unlock()
	c, s := net.Pipe()
	_ = s.Close()
	return c, nil
}

func (p *reachesStubProxy) dialedAddrs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.dialed)
}

func TestReachesSkipsResolveForRawIPs(t *testing.T) {
	tests := []struct {
		name      string
		target    string
		wantDial  []string
		wantCalls int32
		seedAddrs []netip.Addr
	}{
		{
			name:      "raw ipv4 with port",
			target:    "1.2.3.4:443",
			wantDial:  []string{"1.2.3.4:443"},
			wantCalls: 0,
		},
		{
			name:      "raw ipv4 without port defaults to 80",
			target:    "1.2.3.4",
			wantDial:  []string{"1.2.3.4:80"},
			wantCalls: 0,
		},
		{
			name:      "raw ipv6 with port",
			target:    "[2001:db8::1]:443",
			wantDial:  []string{"[2001:db8::1]:443"},
			wantCalls: 0,
		},
		{
			name:      "raw ipv6 without port defaults to 80",
			target:    "2001:db8::1",
			wantDial:  []string{"[2001:db8::1]:80"},
			wantCalls: 0,
		},
		{
			name:      "ipv4-mapped ipv6 unmapped before dial",
			target:    "[::ffff:1.2.3.4]:8443",
			wantDial:  []string{"1.2.3.4:8443"},
			wantCalls: 0,
		},
		{
			name:      "hostname still invokes resolver",
			target:    "reaches-rawip-check.example.com:443",
			wantDial:  []string{"192.0.2.55:443"},
			wantCalls: 1,
			seedAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.55")},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mapper := &countingIPMapper{addrs: tc.seedAddrs}
			dialers.Clear()
			dialers.Mapper(mapper)
			defer func() {
				dialers.Mapper(nil)
				dialers.Clear()
			}()

			p := &reachesStubProxy{
				id:     "wgtest",
				typ:    WG,
				status: TOK,
			}

			ok := Reaches(p, tc.target, "tcp")
			if !ok {
				t.Fatalf("Reaches(%q) = false, want true", tc.target)
			}
			if got := p.dialedAddrs(); !slices.Equal(got, tc.wantDial) {
				t.Fatalf("dialed = %v, want %v", got, tc.wantDial)
			}
			if got := mapper.calls.Load(); got != tc.wantCalls {
				t.Fatalf("resolver calls = %d, want %d", got, tc.wantCalls)
			}
		})
	}
}
