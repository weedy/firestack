// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWgProxyRefreshAbortsPromptlyWhenPaused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	wt := &wgtun{
		ctx:   ctx,
		done:  cancel,
		id:    "wg1",
		idhdl: "wg1:test",
	}
	// Set latestRefresh far enough in the past to pass minRefreshInterval.
	wt.latestRefresh.Store(now() - (minRefreshInterval * 2).Milliseconds())
	wt.status.Store(TPU)

	w := &wgproxy{wgtun: wt}

	// Already paused -> returns errProxyPaused immediately.
	start := time.Now()
	err := w.Refresh()
	if !errors.Is(err, errProxyPaused) {
		t.Fatalf("Refresh() when TPU = %v, want %v", err, errProxyPaused)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Refresh() when TPU took %v, want <200ms", elapsed)
	}

	// Paused mid-refresh during waitForRefresh -> aborts promptly without waiting full 3s.
	wt.status.Store(TOK)
	oldLatest := now() - (minRefreshInterval * 2).Milliseconds()
	wt.latestRefresh.Store(oldLatest)

	errCh := make(chan error, 1)
	go func() {
		errCh <- w.Refresh()
	}()

	time.Sleep(60 * time.Millisecond)
	wt.status.Store(TPU)

	select {
	case err := <-errCh:
		if !errors.Is(err, errProxyPaused) {
			t.Fatalf("mid-refresh pause err = %v, want %v", err, errProxyPaused)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("Refresh() stalled instead of aborting promptly on pause")
	}

	// Aborted refresh must restore latestRefresh so Resume()->Refresh() is not suppressed.
	if got := wt.latestRefresh.Load(); got != oldLatest {
		t.Fatalf("latestRefresh after abort = %d, want restored %d", got, oldLatest)
	}

	// Context cancellation during waitForRefresh -> aborts promptly with errProxyStopped.
	wt.status.Store(TOK)
	wt.latestRefresh.Store(now() - (minRefreshInterval * 2).Milliseconds())
	cancel()
	start = time.Now()
	err = w.waitForRefresh(arbitraryWaitForViaHandshake)
	if !errors.Is(err, errProxyStopped) {
		t.Fatalf("waitForRefresh after cancel = %v, want %v", err, errProxyStopped)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("waitForRefresh after cancel took %v, want <200ms", elapsed)
	}
}
