// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"reflect"
	"testing"

	"github.com/celzero/firestack/intra/log"
	"gvisor.dev/gvisor/pkg/tcpip"
)

func TestIsRouteTeardownErr(t *testing.T) {
	if isRouteTeardownErr(nil) {
		t.Fatalf("isRouteTeardownErr(nil) = true, want false")
	}
	if !isRouteTeardownErr(&tcpip.ErrInvalidEndpointState{}) {
		t.Fatalf("isRouteTeardownErr(ErrInvalidEndpointState) = false, want true")
	}
	if isRouteTeardownErr(&tcpip.ErrNoBufferSpace{}) {
		t.Fatalf("isRouteTeardownErr(ErrNoBufferSpace) = true, want false")
	}
}

func TestLogeDowngradesTeardownErrors(t *testing.T) {
	tests := []struct {
		name string
		err  tcpip.Error
		want log.LogFn
	}{
		{name: "nil uses verbose", err: nil, want: log.V},
		{name: "invalid endpoint state uses debug", err: &tcpip.ErrInvalidEndpointState{}, want: log.D},
		{name: "other error uses error", err: &tcpip.ErrNoBufferSpace{}, want: log.E},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPtr := reflect.ValueOf(loge(tc.err)).Pointer()
			wantPtr := reflect.ValueOf(tc.want).Pointer()
			if gotPtr != wantPtr {
				t.Fatalf("loge(%v) returned unexpected log function", tc.err)
			}
		})
	}
}

func TestLogeFor(t *testing.T) {
	tests := []struct {
		name       string
		err        tcpip.Error
		invalidMTU bool
		want       log.LogFn
	}{
		{name: "nil valid mtu uses verbose", err: nil, invalidMTU: false, want: log.V},
		{name: "nil invalid mtu uses verbose", err: nil, invalidMTU: true, want: log.V},
		{name: "invalid endpoint state valid mtu uses debug", err: &tcpip.ErrInvalidEndpointState{}, invalidMTU: false, want: log.D},
		{name: "invalid endpoint state invalid mtu uses error", err: &tcpip.ErrInvalidEndpointState{}, invalidMTU: true, want: log.E},
		{name: "other error valid mtu uses error", err: &tcpip.ErrNoBufferSpace{}, invalidMTU: false, want: log.E},
		{name: "other error invalid mtu uses error", err: &tcpip.ErrNoBufferSpace{}, invalidMTU: true, want: log.E},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPtr := reflect.ValueOf(logeFor(tc.err, tc.invalidMTU)).Pointer()
			wantPtr := reflect.ValueOf(tc.want).Pointer()
			if gotPtr != wantPtr {
				t.Fatalf("logeFor(%v, invalidMTU=%t) returned unexpected log function", tc.err, tc.invalidMTU)
			}
		})
	}
}
