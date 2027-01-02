// Copyright (c) 2020 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//     Copyright 2019 The Outline Authors
//
//     Licensed under the Apache License, Version 2.0 (the "License");
//     you may not use this file except in compliance with the License.
//     You may obtain a copy of the License at
//
//          http://www.apache.org/licenses/LICENSE-2.0
//
//     Unless required by applicable law or agreed to in writing, software
//     distributed under the License is distributed on an "AS IS" BASIS,
//     WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//     See the License for the specific language governing permissions and
//     limitations under the License.

// Derived from go-tun2socks's "direct" handler under the Apache 2.0 license.

package intra

import (
	"container/list"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/netstack"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

const (
	preDropCacheTTL = 5 * time.Second
	preDropCacheMax = 256
)

type preDropKey struct {
	src, dst netip.AddrPort
}

type preDropEntry struct {
	pre     preflowCache
	expires int64
}

// preDropCache holds consume-once ingress attribution results between
// ShouldDrop and Proxy so TCP fallthrough never repeats Preflow or a fresh
// /proc/net lookup.
type preDropCache struct {
	sync.Mutex
	m map[preDropKey]preDropEntry
}

func newPreDropCache() *preDropCache {
	return &preDropCache{m: make(map[preDropKey]preDropEntry)}
}

func (c *preDropCache) put(src, dst netip.AddrPort, pre preflowCache) {
	if c == nil || (!pre.done && !pre.ingressChecked) {
		return
	}
	now := time.Now().UnixNano()
	c.Lock()
	defer c.Unlock()
	if c.m == nil {
		c.m = make(map[preDropKey]preDropEntry)
	}
	if len(c.m) >= preDropCacheMax {
		for k, v := range c.m {
			if now >= v.expires {
				delete(c.m, k)
			}
		}
		if len(c.m) >= preDropCacheMax {
			for k := range c.m {
				delete(c.m, k)
				break
			}
		}
	}
	c.m[preDropKey{src: src, dst: dst}] = preDropEntry{
		pre:     pre,
		expires: now + int64(preDropCacheTTL),
	}
}

func (c *preDropCache) pop(src, dst netip.AddrPort) (preflowCache, bool) {
	if c == nil {
		return preflowCache{}, false
	}
	k := preDropKey{src: src, dst: dst}
	c.Lock()
	defer c.Unlock()
	e, ok := c.m[k]
	if !ok {
		return preflowCache{}, false
	}
	delete(c.m, k)
	if time.Now().UnixNano() >= e.expires {
		return preflowCache{}, false
	}
	return e.pre, true
}

func (c *preDropCache) delete(src, dst netip.AddrPort) {
	if c == nil {
		return
	}
	k := preDropKey{src: src, dst: dst}
	c.Lock()
	defer c.Unlock()
	delete(c.m, k)
}

func (c *preDropCache) clear() {
	if c == nil {
		return
	}
	c.Lock()
	clear(c.m)
	c.Unlock()
}

type tcpHandler struct {
	*baseHandler
	nat     *tcpNat
	preDrop *preDropCache

	nat64mu   sync.Mutex
	exitNat64 map[string]net.Conn
	lastProto atomic.Pointer[string]
}

var _ netstack.GPreDropper = (*tcpHandler)(nil)

// ShouldDrop implements netstack.GPreDropper so cached flood-gate denies are
// dropped before eager endpoint setup when HappyEyeballs is false.
// Non-drop attribution results are stashed for consume-once reuse by Proxy.
func (h *tcpHandler) ShouldDrop(src, target netip.AddrPort) bool {
	drop, cached := h.shouldDropIngressWithPreflow(src, target)
	if !drop && (cached.done || cached.ingressChecked) {
		h.preDrop.put(src, target, cached)
	} else {
		h.preDrop.delete(src, target)
	}
	return drop
}

const (
	defaultTCPNatCap = 4096
	defaultTCPNatTTL = 5 * time.Minute
)

type tcpNatKey struct {
	pid string
	src netip.AddrPort
}

type tcpNatEntry struct {
	key    tcpNatKey
	ext    netip.AddrPort
	expiry time.Time
}

// tcpNat is a capacity-bounded, TTL-expiring LRU table mapping (proxyID, src) -> ext.
type tcpNat struct {
	sync.Mutex
	cap int
	ttl time.Duration
	now func() time.Time
	m   map[tcpNatKey]*list.Element
	lru *list.List // front = MRU, back = LRU (monotonically ordered by expiry)
}

func newTCPNat() *tcpNat {
	return newTCPNatWithConfig(defaultTCPNatCap, defaultTCPNatTTL, time.Now)
}

func newTCPNatWithConfig(cap int, ttl time.Duration, now func() time.Time) *tcpNat {
	if cap <= 0 {
		cap = defaultTCPNatCap
	}
	if now == nil {
		now = time.Now
	}
	return &tcpNat{
		cap: cap,
		ttl: ttl,
		now: now,
		m:   make(map[tcpNatKey]*list.Element),
		lru: list.New(),
	}
}

func (t *tcpNat) evictExpiredLocked(now time.Time) {
	if t.ttl <= 0 {
		return
	}
	for el := t.lru.Back(); el != nil; {
		prev := el.Prev()
		entry := el.Value.(*tcpNatEntry)
		if entry.expiry.IsZero() || !now.After(entry.expiry) {
			break
		}
		delete(t.m, entry.key)
		t.lru.Remove(el)
		el = prev
	}
}

func (t *tcpNat) assoc(pid string, src, ext netip.AddrPort) {
	// Allow cross-family mappings (e.g., IPv4 src dialing IPv6 target);
	// natLookup validates that ext matches the current target family.
	if t == nil || len(pid) == 0 || !src.IsValid() || !ext.IsValid() {
		return
	}
	t.Lock()
	defer t.Unlock()

	now := t.now()
	key := tcpNatKey{pid: pid, src: src}
	var expiry time.Time
	if t.ttl > 0 {
		expiry = now.Add(t.ttl)
	}
	if el, ok := t.m[key]; ok {
		entry := el.Value.(*tcpNatEntry)
		entry.ext = ext
		entry.expiry = expiry
		t.lru.MoveToFront(el)
		return
	}

	t.evictExpiredLocked(now)
	for t.lru.Len() >= t.cap {
		back := t.lru.Back()
		if back == nil {
			break
		}
		entry := back.Value.(*tcpNatEntry)
		delete(t.m, entry.key)
		t.lru.Remove(back)
	}
	el := t.lru.PushFront(&tcpNatEntry{
		key:    key,
		ext:    ext,
		expiry: expiry,
	})
	t.m[key] = el
}

func (t *tcpNat) lookup(pid string, src netip.AddrPort) (zz netip.AddrPort, ok bool) {
	if t == nil || len(pid) == 0 || !src.IsValid() {
		return
	}
	t.Lock()
	defer t.Unlock()

	el, found := t.m[tcpNatKey{pid: pid, src: src}]
	if !found {
		return
	}
	entry := el.Value.(*tcpNatEntry)
	now := t.now()
	if t.ttl > 0 && !entry.expiry.IsZero() && now.After(entry.expiry) {
		delete(t.m, entry.key)
		t.lru.Remove(el)
		return
	}
	if t.ttl > 0 {
		entry.expiry = now.Add(t.ttl)
	}
	t.lru.MoveToFront(el)
	return entry.ext, true
}

func (t *tcpNat) reset() {
	if t == nil {
		return
	}
	t.Lock()
	clear(t.m)
	t.lru.Init()
	t.Unlock()
}

func (t *tcpNat) len() int {
	if t == nil {
		return 0
	}
	t.Lock()
	n := len(t.m)
	t.Unlock()
	return n
}

type ioinfo struct {
	bytes int64
	err   error
}

var (
	errTcpFirewalled = errors.New("tcp: firewalled")
	errTcpSetupConn  = errors.New("tcp: could not create conn")
)

var _ netstack.GTCPConnHandler = (*tcpHandler)(nil)

type dropper interface {
	Drop()
}

// silentDrop discards an unestablished connection without sending a RST when
// supported by the underlying connection, falling back to clos otherwise.
func silentDrop(c core.MinConn) {
	if core.IsNil(c) {
		return
	}
	if d, ok := c.(dropper); ok {
		d.Drop()
		return
	}
	clos(c)
}

// NewTCPHandler returns a TCP forwarder with Intra-style behavior.
// Connections to `fakedns` are redirected to DOH.
// All other traffic is forwarded using `dialer`.
// `listener` is provided with a summary of each socket when it is closed.
func NewTCPHandler(pctx context.Context, resolver dnsx.Resolver, prox ipn.ProxyProvider, listener FlowListener) netstack.GTCPConnHandler {
	if listener == nil || core.IsNil(listener) {
		log.W("tcp: using noop listener")
		listener = nooplistener
	}

	h := &tcpHandler{
		baseHandler: newBaseHandler(pctx, dnsx.NetTypeTCP, resolver, prox, listener),
		nat:         newTCPNat(),
		preDrop:     newPreDropCache(),
		exitNat64:   make(map[string]net.Conn),
	}
	curProto := dialers.IPChanges().Load()
	h.lastProto.Store(&curProto)
	if pctx != nil {
		// Tear down stale Exit 64:ff9b::/96 TCP sockets on underlay L3 transitions
		// so wedged NAT64 flows do not hang until the multi-minute socket timeout.
		dialers.IPChanges().On(pctx, func(next string) {
			prevPtr := h.lastProto.Swap(&next)
			if prevPtr == nil || *prevPtr != next {
				h.closeStaleExitNat64(next)
			}
		})
	}

	core.Gx("tcp.ps", h.processSummaries)

	log.I("tcp: new handler created")
	return h
}

// Reset implements netstack.GBaseConnHandler. See baseHandler.Reset; also
// clears the NAT table so stale port mappings from the previous stack don't
// survive into a new stack after a restart.
func (h *tcpHandler) Reset() {
	h.baseHandler.Reset()
	h.nat.reset()
	h.preDrop.clear()
	h.closeStaleExitNat64("reset")
}

func (h *tcpHandler) End() {
	h.baseHandler.End()
	h.preDrop.clear()
}

func (h *tcpHandler) trackExitNat64(cid string, c net.Conn) {
	if h == nil || len(cid) == 0 || c == nil || core.IsNil(c) {
		return
	}
	h.nat64mu.Lock()
	if h.exitNat64 == nil {
		h.exitNat64 = make(map[string]net.Conn)
	}
	h.exitNat64[cid] = c
	h.nat64mu.Unlock()
}

// trackExitNat64Checked registers dst and immediately re-checks whether the underlay
// L3 transitioned away from IPv6 since protoSnap (covering the Dial/handshake race).
// On stale transition it untracks and closes dst and returns a non-nil error.
func (h *tcpHandler) trackExitNat64Checked(cid string, dst net.Conn, protoSnap string) error {
	h.trackExitNat64(cid, dst)
	nextProto := dialers.IPChanges().Load()
	if nextProto == protoSnap || dialers.Use6() {
		return nil
	}
	ptmode := settings.PtMode.Load()
	if ptmode == settings.PtModeForce || ptmode == settings.PtModeForce46 {
		return nil
	}
	h.untrackExitNat64(cid)
	clos(dst)
	return log.WE4(cid, "tcp: %s aborting stale nat64 conn after L3 change (%s => %s)", cid, protoSnap, nextProto)
}

func (h *tcpHandler) untrackExitNat64(cid string) {
	if h == nil || len(cid) == 0 {
		return
	}
	h.nat64mu.Lock()
	delete(h.exitNat64, cid)
	h.nat64mu.Unlock()
}

func (h *tcpHandler) closeStaleExitNat64(reason string) int {
	if h == nil {
		return 0
	}
	h.nat64mu.Lock()
	if len(h.exitNat64) == 0 {
		h.nat64mu.Unlock()
		return 0
	}
	stale := make([]core.MinConn, 0, len(h.exitNat64))
	for cid, c := range h.exitNat64 {
		stale = append(stale, c)
		delete(h.exitNat64, cid)
	}
	h.nat64mu.Unlock()

	clos(stale...)
	log.I("tcp: nat64: closed %d stale Exit 64:ff9b:: conns (reason: %s)", len(stale), reason)
	return len(stale)
}

// Error implements netstack.GTCPConnHandler.
// It must be called from a goroutine.
func (h *tcpHandler) Error(gconn *netstack.GTCPConn, src, dst netip.AddrPort, err error) {
	h.handleError(gconn, src, dst, err)
}

func (h *tcpHandler) handleError(gconn core.MinConn, src, dst netip.AddrPort, err error) {
	stalling := false
	defer func() {
		if !stalling {
			clos(gconn)
		}
	}()

	err = log.EE("tcp: error: %s => %s; err %v", src, dst, err)
	if !src.IsValid() || !dst.IsValid() {
		return
	}
	h.preDrop.delete(src, dst)
	res, undidAlg, realips, domains := h.onFlow(src, dst)

	// Capture original pre-rewrite destination so flood-gate keys match
	// pre-onFlow() shouldDropIngress(src, origDst).
	origDst := dst
	h.maybeReplaceDest(res, &dst)

	cid, uid, fid, pids := h.judge(res)
	smm := tcpSummary(cid, uid, src.Addr(), dst.Addr())

	if isAnyBlockPid(pids) {
		smm.PID = ipn.Block

		if undidAlg && len(realips) <= 0 && len(domains) > 0 {
			err = core.JoinErr(err, errNoIPsForDomain)
		} else {
			err = core.JoinErr(errTcpFirewalled, err)
		}
		// Record block synchronously: fast-fail RST while below threshold,
		// stateless silent drop once the flood gate trips (zero goroutines).
		stalling = true
		action, flushed := h.fg.recordBlock(uid, h.proto, src, origDst, cid, err)
		if action == floodDrop {
			silentDrop(gconn)
			h.queueCoalescedSummary(flushed)
			if log.Debug {
				log.D4(fid, "tcp: error: %s dropped from %s => %s (dom: %s / real: %s) for %s; err %v",
					cid, src, dst, domains, realips, uid, err)
			}
		} else {
			clos(gconn)
			h.queueSummary(smm.done(err))
			h.queueCoalescedSummary(flushed)
			log.I4(fid, "tcp: error: %s firewalled from %s => %s (dom: %s / real: %s) for %s; err %v",
				cid, src, dst, domains, realips, uid, err)
		}
		return
	}
	if flushed := h.fg.clearAllowed(uid, h.proto, src, origDst); flushed != nil {
		h.queueCoalescedSummary(flushed)
	}

	h.queueSummary(smm.done(err))
}

type establishConn interface {
	net.Conn
	Establish() (bool, error)
}

func (h *tcpHandler) ReverseProxy(gconn *netstack.GTCPConn, in net.Conn, to, from netip.AddrPort) (open bool) {
	return h.reverseProxy(gconn, in, to, from)
}

func (h *tcpHandler) reverseProxy(gconn establishConn, in net.Conn, to, from netip.AddrPort) (open bool) {
	if core.IsNil(gconn) {
		clos(in)
		return false
	}

	fm := h.onInflow(to, from)
	cid, uid, _, pids := h.judge(fm)
	smm := tcpSummary(cid, uid, to.Addr(), from.Addr())

	if log.Verbose {
		log.V4(cid, "tcp: %s [%s]: reverse: %s => %s; pids: %v", cid, uid, from, to, pids)
	}

	if isAnyBlockPid(pids) {
		log.I4(cid, "tcp: %s [%s]: reverse: block %s => %s", cid, uid, from, to)
		clos(gconn, in)
		h.queueSummary(smm.done(errTcpInFirewalled))
		return true
	} // else: pid is ipn.Ingress

	// handshake; since we assume a duplex-stream from here on
	if open, err := gconn.Establish(); !open {
		err = log.EE4(cid, "tcp: %s [%s]: reverse: gconn.Est, err %v; %s => %s for %s",
			cid, uid, err, to, from, uid)
		clos(gconn, in)
		h.queueSummary(smm.done(err))
		return false
	}

	core.Go("tcp.reverse:"+cid, func() {
		h.forward(gconn, rwext{in, tcptimeout}, smm)
	})
	return true
}

func (h *tcpHandler) handshakeIfNeededOrClose(gconn *netstack.GTCPConn, smm *FlowSummary) (bool, error) {
	const allow bool = true  // allowed
	const deny bool = !allow // blocked

	if _, err := gconn.Establish(); err != nil {
		err = log.EE4(smm.ID, "tcp: %s handshake err %v; %s => %s for %s",
			smm.ID, err, smm.Source, smm.Target, smm.UID)
		// clos(gconn)
		// h.queueSummary(smm.done(err))
		return deny, err // == !open
	}
	return allow, nil
}

func (h *tcpHandler) natAssoc(pid string, src netip.AddrPort, addr net.Addr) {
	if ext := netAddrPort(addr); ext.IsValid() {
		h.nat.assoc(pid, src, ext)
	}
}

func (h *tcpHandler) natLookup(pid string, src, target netip.AddrPort) (zz netip.AddrPort) {
	if ext, ok := h.nat.lookup(pid, src); ok && sameFamily(ext.Addr(), target.Addr()) {
		return ext
	}
	return
}

func netAddrPort(addr net.Addr) (zz netip.AddrPort) {
	if addr == nil {
		return
	}
	if v, ok := addr.(*net.TCPAddr); ok {
		return v.AddrPort()
	} else if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap
	}
	return
}

func sameFamily(a, b netip.Addr) bool {
	if !a.IsValid() || !b.IsValid() {
		return false
	}
	return a.Is4() == b.Is4()
}

// Proxy implements netstack.GTCPConnHandler
// It must be called from a goroutine.
func (h *tcpHandler) Proxy(gconn *netstack.GTCPConn, src, target netip.AddrPort) (open bool) {
	const allow bool = true  // allowed
	const deny bool = !allow // blocked
	var smm *FlowSummary
	var err error

	defer core.Recover(core.Exit11, "tcp.Proxy")

	if !src.IsValid() || !target.IsValid() {
		log.E("tcp: nil addr %s => %s; close err? %v", src, target, err)
		clos(gconn) // gconn may be nil
		return deny
	}

	var cachedPre preflowCache
	if pre, ok := h.preDrop.pop(src, target); ok {
		cachedPre = pre
	} else {
		var drop bool
		drop, cachedPre = h.shouldDropIngressWithPreflow(src, target)
		if drop {
			silentDrop(gconn)
			return deny
		}
	}

	// flow/dns-override are nat-aware, as in, they can deal with
	// nat-ed ips just fine, and so, use target as-is instead of ipx4
	res, undidAlg, realips, domains := h.onFlowWithPreflow(src, target, cachedPre)

	// Capture original pre-rewrite destination so flood-gate keys match
	// pre-onFlow() shouldDropIngress(src, origTarget).
	origTarget := target
	if h.maybeReplaceDest(res, &target) {
		realips = target.Addr().String()
		undidAlg = false
	}
	// Stage 1 (Canonicalize): keep real IPv4/IPv6 candidates as-is with NO carrier X46 synthesis yet.
	// ref udp.go:Connect fn
	targetIsLocalNat64 := isLocalNat64(h.resolver, target.Addr())
	seedTargets := canonicalizeCandidates(realips, target, undidAlg, targetIsLocalNat64)
	cid, uid, _, pids := h.judge(res, domains, target.String())

	firstAddr := target.Addr()
	if len(seedTargets) > 0 {
		firstAddr = seedTargets[0].Addr()
	}
	smm = tcpSummary(cid, uid, src.Addr(), firstAddr)

	if h.status.Load() == HDLEND {
		err = log.EE4(cid, "tcp: proxy: %s end %s => %s [%v]", cid, src, target, seedTargets)
		clos(gconn)
		h.queueSummary(smm.done(err))
		return deny
	}

	if isAnyBlockPid(pids) {
		smm.PID = ipn.Block
		if undidAlg && len(realips) <= 0 && len(domains) > 0 {
			err = errNoIPsForDomain
		} else {
			err = errTcpFirewalled
		}
		// Record block synchronously: fast-fail RST while below threshold,
		// stateless silent drop once the flood gate trips (zero goroutines).
		action, flushed := h.fg.recordBlock(uid, h.proto, src, origTarget, cid, err)
		if action == floodDrop {
			silentDrop(gconn)
			h.queueCoalescedSummary(flushed)
			if log.Debug {
				log.D4(cid, "tcp: %s dropped from %s => %s (dom: %s / real: %s) for %s",
					cid, src, target, domains, realips, uid)
			}
		} else {
			clos(gconn)
			h.queueSummary(smm.done(err))
			h.queueCoalescedSummary(flushed)
			log.I4(cid, "tcp: %s firewalled from %s => %s (dom: %s / real: %s) for %s",
				cid, src, target, domains, realips, uid)
		}
		return deny
	}
	if flushed := h.fg.clearAllowed(uid, h.proto, src, origTarget); flushed != nil {
		h.queueCoalescedSummary(flushed)
	}

	if len(seedTargets) <= 0 {
		// Fail closed on poisoned/empty Local464 targets (never dial 64:ff9b:1:fffe::/96).
		err = errTcpNoTarget
		log.W4(cid, "tcp: proxy: %s no real targets for %s (localnat64? %t)", cid, target, targetIsLocalNat64)
		clos(gconn)
		h.queueSummary(smm.done(err))
		return deny
	}

	happyeyeballs := settings.HappyEyeballs()

	if isAnyBasePid(pids) && h.isDNS(target) { // see udp.go:Connect
		synack, synackerr := h.handshakeIfNeededOrClose(gconn, smm)
		if !synack {
			// With HappyEyeballs enabled, clos(gconn) immediately sends RST on the
			// unestablished SYN so apps (RFC 8305) fall back to IPv4 without stalling.
			clos(gconn)
			h.queueSummary(smm.done(synackerr))
			return deny
		}
		if h.dnsOverride(gconn, uid, smm) { // uid may UNKNOWN_UID_STR
			// SocketSummary not sent here; x.DNSSummary supercedes it.
			// conn closed by the overriding dns resolver code
			return allow
		} // else not a dns request
	} // if ipn.Exit then let it connect as-is (aka exit)

	// Stage 2 (Policy & ProxyTo): select proxy using canonicalized real destination BEFORE X46 synthesis.
	var px ipn.Proxy
	var selectedSeed netip.AddrPort
	for i, seedDst := range seedTargets {
		px, err = h.prox.ProxyTo(cid, seedDst, "tcp", uid, pids)
		selectedSeed = seedDst

		// TODO: wait to break circular route after going through all seedTargets?
		if errors.Is(err, ipn.ErrCircularRoute) {
			log.E4(cid, "tcp: loop: dial: break1: #%d: %s circular route; dst(%s) for %s; exiting...", i, cid, seedDst, uid)
			// do not invoke ProxyTo (as it also pins dst to ipn.Exit)
			// we only want to break "circular loop" just this one time.
			px, err = h.prox.ProxyFor(ipn.Exit)
		}

		smm.Target = seedDst.Addr().String()
		smm.PID = pidstr(px)
		smm.RPID = ipn.ViaID(px)

		if err != nil || core.IsNil(px) {
			err = log.WE4(cid, "tcp: dial: #%d: %s proxy(%s) to dst(%s) for %s; err %v",
				i, cid, smm.PID, seedDst, uid, err)
			continue
		}
		break
	}

	if err != nil || core.IsNil(px) {
		h.queueSummary(smm.done(core.OneErr(err, errTcpNoTarget)))
		clos(gconn)
		return deny
	}

	// Stage 3 (Proxy-scoped family filter & on-demand X46):
	// Underlay proxies (Exit/unhopped Base) synthesize 64:ff9b::/96 on demand;
	// overlay proxies (wg*, SOCKS5, HTTP, RPN) never receive carrier 64:ff9b::/96 targets.
	actualTargets, excluded, fallingback := h.filterTargetsForProxy(px, realips, target, undidAlg, targetIsLocalNat64, 0)
	if len(actualTargets) <= 0 {
		err = errTcpNoTarget
		log.W4(cid, "tcp: proxy: %s no targets after proxy(%s) filter for %s (localnat64? %t)",
			cid, smm.PID, target, targetIsLocalNat64)
		h.queueSummary(smm.done(err))
		clos(gconn)
		return deny
	}

	if log.Verbose {
		log.V4(cid, "tcp: %s proxying %s => %s [%v] via %s (seed: %s, excluded: %v) for %s; pids: %s; localnat64? %t / happyeye? %t",
			cid, src, target, actualTargets, smm.PID, selectedSeed, excluded, uid, pids, targetIsLocalNat64, happyeyeballs)
	}

	cont := true
	loopBroken := false
	// pick all realips to connect to
	for i := 0; i < len(actualTargets); i++ {
		dstipp := actualTargets[i]
		// dstipp may be v4 or v6 regardless of target addr
		smm.Target = dstipp.Addr().String()
		smm.PID = pidstr(px)
		smm.RPID = ipn.ViaID(px)

		if !loopBroken && h.loopDetected(smm) {
			loopBroken = true
			log.I4(cid, "tcp: dial: loop: break2: #%d %s %s => %s via %s for %s; exiting...", i, cid, src, dstipp, smm.PID, uid)
			px, err = h.prox.ProxyTo(cid+"/loop", dstipp, "tcp", uid, onlyExitPid)
			if core.IsNil(px) || err != nil {
				continue
			}
			smm.PID = ipn.Exit
			smm.RPID = ""
			// Recompute targets cleanly for Exit so underlay X46 synthesis runs on demand.
			exitTargets, exc, fb := h.filterTargetsForProxy(px, realips, target, undidAlg, targetIsLocalNat64, 0)
			if len(exitTargets) <= 0 {
				err = errTcpNoTarget
				break
			}
			actualTargets = exitTargets
			excluded = exc
			fallingback = fb
			i = 0
			dstipp = actualTargets[0]
			smm.Target = dstipp.Addr().String()
		}

		if core.IsNil(px) || err != nil { // unlikely
			continue
		}

		errOnNoRoute := happyeyeballs && dstipp.Addr().Unmap().Is6()
		if cont, err = h.handle(px, gconn, src, dstipp, errOnNoRoute, smm); err == nil {
			return allow // smm instead queued by handle() => forward()
		} else {
			end := time.Since(smm.start)
			err = log.WE4(cid, "tcp: dial: #%d: %s failed; addr(%s) / fallback? %t / cont? %t / he? %t; for uid %s (%s); w err(%v)",
				i, cid, dstipp, fallingback, cont, happyeyeballs, uid, core.FmtPeriod(end), err)
			if !cont || end > retryTimeout {
				break // return err
			} // else: continue; try the next realip
		}
	}

	// With HappyEyeballs enabled, clos(gconn) immediately sends RST on the
	// unestablished SYN so apps (RFC 8305) fall back to IPv4 without stalling.
	h.queueSummary(smm.done(err))
	clos(gconn) // denied
	return deny
}

// handle connects to the target via the proxy, and pipes data between the src, target; thread-safe.
func (h *tcpHandler) handle(px ipn.Proxy, gconn *netstack.GTCPConn, src, target netip.AddrPort, errOnNoRoute bool, smm *FlowSummary) (cont bool, err error) {
	cont = true
	stop := !cont
	targetstr := target.String()

	if errOnNoRoute {
		rt := px.Router()
		if !core.IsNil(rt) {
			if canroute := rt.Contains(smm.ID, targetstr); !canroute {
				// make sure to not delay in HappyEyeballs scenario?
				return cont, log.WE4(smm.ID, "proxy(%s) has no route to %s (<= %s)", pidstr(px), targetstr, src)
			}
		}
	}

	var bindAddr netip.AddrPort
	pid := pidstr(px)
	// Skip stale carrier 64:ff9b::/96 Exit targets if the underlay switched away from IPv6.
	if pid == ipn.Exit && isWellKnownNat64(target.Addr()) && !dialers.Use6() {
		ptmode := settings.PtMode.Load()
		if ptmode != settings.PtModeForce && ptmode != settings.PtModeForce46 {
			return cont, log.WE4(smm.ID, "tcp: %s skipping stale nat64 target %s on non-v6 underlay", smm.ID, targetstr)
		}
	}
	eim := settings.EndpointIndependentMapping.Load()
	portfwd := settings.PortForward.Load()
	canportfwd := portfwd && ipn.Remote(pid)

	if eim { // bindAddr may be invalid
		bindAddr = h.natLookup(pid, src, target)
	}
	if !bindAddr.IsValid() && canportfwd { // port forwarding overriden by eim
		bindAddr = makeAnyAddrPort(src, target)
	}

	var pc protect.Conn
	var dst net.Conn

	start := time.Now()

	if log.Verbose {
		log.V4(smm.ID, "tcp: %s dial %s: attempt(eim? %t / fwd? %t / canfwd? %t):  %s [%s [%s]] => %s for %s",
			smm.ID, pid, eim, portfwd, canportfwd, src, gconn.LocalAddr(), bindAddr, targetstr, smm.UID)
	}

	dialbindOK := false
	// github.com/google/gvisor/blob/5ba35f516b5c2/test/benchmarks/tcp/tcp_proxy.go#L359
	// ref: stackoverflow.com/questions/63656117
	// ref: stackoverflow.com/questions/40328025
	d := px.Dialer()
	if core.IsNil(d) {
		return cont, errTcpSetupConn
	}
	protoSnap := dialers.IPChanges().Load()
	if bindAddr.IsValid() {
		pc, err = d.DialBind("tcp", bindAddr.String(), targetstr)
		dialbindOK = err == nil
		logwif4(smm.ID, !dialbindOK)("tcp: %s dialbind ok? %t (%s [%s] => %s via %s); err? %v",
			smm.ID, dialbindOK, src, bindAddr, targetstr, pid, err)
	}
	if !dialbindOK {
		pc, err = d.Dial("tcp", targetstr)
	}
	if err == nil {
		smm.Rtt = time.Since(start).Milliseconds()
		switch uc := pc.(type) {
		case *net.TCPConn: // usual
			dst = uc
		case *gonet.TCPConn: // from wgproxy
			dst = uc
		case core.DuplexConn: // using retrier (local proxies like: exit & base)
			dst = uc
		case core.TCPConn: // from confirming proxy dialers
			dst = uc
		case net.Conn: // from non-confirming proxy dialers
			// TODO: log warn?
			dst = uc
		default:
			err = errTcpSetupConn
		}
	}

	// pc.RemoteAddr may be that of the proxy, not the actual dst
	// ex: pc.RemoteAddr is 127.0.0.1 for Orbot
	smm.Target = target.Addr().String()
	smm.PID = pidstr(px)
	smm.RPID = ipn.ViaID(px)

	if err != nil || dst == nil {
		clos(pc)
		log.W4(smm.ID, "tcp: err dialing %s proxy(%s) %v [%v] => %v (bind? %t) for %s: %v",
			smm.ID, smm.PID, src, bindAddr, smm.Target, dialbindOK, smm.UID, err)
		return cont, core.OneErr(err, errTcpNoTarget)
	}

	if _, synackerr := h.handshakeIfNeededOrClose(gconn, smm); synackerr != nil {
		clos(pc)
		return stop, synackerr
	}

	trackNat64 := smm.PID == ipn.Exit && isWellKnownNat64(target.Addr())
	if trackNat64 {
		if staleErr := h.trackExitNat64Checked(smm.ID, dst, protoSnap); staleErr != nil {
			return stop, staleErr
		}
	}

	h.loopAssoc(smm)

	dstlocal := dst.LocalAddr()
	if eim {
		h.natAssoc(smm.PID, src, dstlocal)
	}
	core.Go("tcp.forward."+smm.ID, func() {
		if trackNat64 {
			defer h.untrackExitNat64(smm.ID)
		}
		defer h.loopUnassoc(smm)
		h.flowing(smm)
		h.forward(gconn, rwext{dst, tcptimeout}, smm) // src always *gonet.TCPConn
	})

	log.I4(smm.ID, "tcp: %s dialed %s proxy(%s) %s => %v (bind? %t / bindaddr? %s) for %s; rtt? %s",
		smm.ID, smm.PID, src, targetstr, dstlocal, dialbindOK, bindAddr, smm.UID, core.FmtMillis(smm.Rtt))

	return cont, nil // handled; takes ownership of src
}
