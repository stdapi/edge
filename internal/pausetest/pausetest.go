// Copyright 2025 Sylvain Müller. All rights reserved.
// Mount of this source code is governed by a Apache-2.0 license that can be found
// at https://github.com/stdapi/edge/blob/main/LICENSE.txt.

// Package pausetest measures how long a test process did not run, so a test bounding a
// duration does not fail on a pause of its machine.
package pausetest

import (
	"sync"
	"testing"
	"time"
)

const (
	tick = 5 * time.Millisecond
	// late is the delay of a tick past which the process counts as paused.
	late = 20 * time.Millisecond
)

type pause struct {
	end time.Time
	d   time.Duration
}

var (
	mu     sync.Mutex
	users  int
	stop   chan struct{}
	last   time.Time
	pauses []pause
)

// Now returns the current time, from which [Since] counts until the end of t. Nothing runs
// outside of the tests that call it, as those counting allocations require.
func Now(t testing.TB) time.Time {
	mu.Lock()
	defer mu.Unlock()
	now := time.Now()
	if users == 0 {
		last, pauses, stop = now, nil, make(chan struct{})
		go watch(stop)
	}
	users++
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		if users--; users == 0 {
			close(stop)
		}
	})
	return now
}

func watch(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(tick):
		}
		mu.Lock()
		now := time.Now()
		if d := now.Sub(last) - tick; d > late {
			pauses = append(pauses, pause{end: now, d: d})
		}
		last = now
		mu.Unlock()
	}
}

// Since returns how long the process was paused since start, a pause in progress at start or
// now included.
func Since(start time.Time) time.Duration {
	mu.Lock()
	defer mu.Unlock()
	if users == 0 {
		return 0
	}
	var total time.Duration
	for i := len(pauses) - 1; i >= 0 && pauses[i].end.After(start); i-- {
		total += min(pauses[i].d, pauses[i].end.Sub(start))
	}
	if d := time.Since(last) - tick; d > late {
		total += min(d, time.Since(start))
	}
	return total
}
