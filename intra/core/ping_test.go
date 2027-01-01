// Copyright (c) 2025 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package core

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

type fakeEchoPacketConn struct {
	reply    []byte
	readAddr net.Addr
	readErr  error
	written  []byte
}

func (f *fakeEchoPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n := copy(p, f.reply)
	return n, f.readAddr, f.readErr
}

func (f *fakeEchoPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.written = append([]byte(nil), p...)
	return len(p), nil
}

func (f *fakeEchoPacketConn) Close() error                       { return nil }
func (f *fakeEchoPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (f *fakeEchoPacketConn) SetDeadline(t time.Time) error      { return nil }
func (f *fakeEchoPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (f *fakeEchoPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestEchoDoesNotMutatePkt(t *testing.T) {
	orig := []byte{8, 0, 0x12, 0x34, 0, 1, 0, 1, 'p', 'i', 'n', 'g'}
	dst := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 0}
	wantReply := []byte{0, 0, 0x56, 0x78, 0, 1, 0, 1, 'p', 'o', 'n', 'g', '!', '!'}

	t.Run("success", func(t *testing.T) {
		pkt := append([]byte(nil), orig...)
		pc := &fakeEchoPacketConn{reply: wantReply, readAddr: dst}

		reply, from, err := Echo(pc, pkt, dst, true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if from != dst {
			t.Fatalf("from = %v, want %v", from, dst)
		}
		if !bytes.Equal(reply, wantReply) {
			t.Fatalf("reply = %x, want %x", reply, wantReply)
		}
		if !bytes.Equal(pkt, orig) {
			t.Fatalf("pkt mutated on success: got %x, want %x", pkt, orig)
		}
		if !bytes.Equal(pc.written, orig) {
			t.Fatalf("written = %x, want %x", pc.written, orig)
		}
	})

	t.Run("error_with_partial_read", func(t *testing.T) {
		pkt := append([]byte(nil), orig...)
		readErr := errors.New("read failed")
		partial := []byte{0xde, 0xad, 0xbe, 0xef}
		pc := &fakeEchoPacketConn{reply: partial, readAddr: dst, readErr: readErr}

		reply, _, err := Echo(pc, pkt, dst, true)
		if !errors.Is(err, readErr) {
			t.Fatalf("err = %v, want %v", err, readErr)
		}
		if !bytes.Equal(reply, partial) {
			t.Fatalf("reply = %x, want %x", reply, partial)
		}
		if !bytes.Equal(pkt, orig) {
			t.Fatalf("pkt mutated on error: got %x, want %x", pkt, orig)
		}
	})
}
