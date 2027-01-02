// Copyright (c) 2025 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package wire

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// rfc1071Checksum computes the standard RFC 1071 16-bit one's complement sum
// over data (big-endian), padding a trailing odd byte with zero on the right.
func rfc1071Checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

func TestChecksumBytesRFC1071(t *testing.T) {
	cases := []struct {
		name string
		buf  []byte
	}{
		{"empty", nil},
		{"single_byte", []byte{0xab}},
		{"two_bytes", []byte{0x01, 0x02}},
		{"three_bytes", []byte{0x01, 0x02, 0x03}},
		{"four_bytes", []byte{0x01, 0x02, 0x03, 0x04}},
		{"five_bytes", []byte{0xde, 0xad, 0xbe, 0xef, 0x42}},
		{"seven_bytes", []byte{0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0xfe}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := checksumBytes(tc.buf, 0)
			want := rfc1071Checksum(tc.buf)
			if got != want {
				t.Fatalf("checksumBytes(%x) = 0x%04x, want 0x%04x", tc.buf, got, want)
			}
		})
	}
}

func TestICMP6ChecksumEvenAndOddPayload(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1").As16()
	dst := netip.MustParseAddr("2001:db8::2").As16()

	payloads := [][]byte{
		{},
		{0x41},
		{0x01, 0x02, 0x03},
		{0x01, 0x02, 0x03, 0x04},
		[]byte("hello"),
		[]byte("hello!"),
	}

	for _, payload := range payloads {
		hdr := []byte{uint8(ICMP6EchoReply), uint8(ICMP6NoCode), 0xff, 0xee}
		got := icmp6Checksum(hdr, src, dst, payload)

		// Build contiguous pseudo-header || zeroed ICMP6 header || payload.
		msg := make([]byte, 0, 40+len(hdr)+len(payload))
		msg = append(msg, src[:]...)
		msg = append(msg, dst[:]...)
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], uint32(len(hdr)+len(payload)))
		msg = append(msg, tmp[:]...)
		msg = append(msg, 0, 0, 0, uint8(ICMPv6))
		msg = append(msg, hdr[0], hdr[1], 0, 0)
		msg = append(msg, payload...)
		want := ^rfc1071Checksum(msg)

		if got != want {
			t.Fatalf("icmp6Checksum(len=%d) = 0x%04x, want 0x%04x", len(payload), got, want)
		}
	}
}
