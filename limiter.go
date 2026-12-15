// Copyright 2021 Matthew Holt

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

// 	http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// This file defines the rateLimiter algorithm interface, shared ban/lockout
// state transitions, and the atomic clock hook used across the package.
package caddyrl

import (
	"sync"
	"sync/atomic"
	"time"
)

// nowFn holds the current time function atomically so tests can substitute
// the clock without racing against background sweeper goroutines.
var nowFn atomic.Pointer[func() time.Time]

func init() {
	fn := time.Now
	nowFn.Store(&fn)
}

func now() time.Time {
	return (*nowFn.Load())()
}

func setNowFunc(fn func() time.Time) {
	nowFn.Store(&fn)
}

// rateLimiter is the interface that all rate limiting algorithm
// implementations must satisfy.
type rateLimiter interface {
	// When returns 0 if the event is allowed (and makes a reservation),
	// or the duration to wait before the next allowable event.
	When() time.Duration

	// whenUnsynced checks and reserves an event at time t without acquiring the lock.
	whenUnsynced(t time.Time) time.Duration

	// checkUnsynced checks whether an event at time t would be allowed without
	// making a reservation and without acquiring the lock.
	checkUnsynced(t time.Time) time.Duration

	// recordUnsynced records an event at time t unconditionally without acquiring
	// the lock, and returns true if the limiter has reached or exceeded its limit.
	recordUnsynced(t time.Time) bool

	// resetUnsynced clears all recorded events without acquiring the lock.
	resetUnsynced()

	// remainingBanUnsynced returns remaining ban duration if active at time t,
	// or clears an expired ban and reports expired=true. Caller must hold getLock().
	remainingBanUnsynced(t time.Time) (wait time.Duration, expired bool)

	// armBanUnsynced sets a ban for banDuration starting at t if no ban is
	// currently active at t, returning true only when a new ban is armed.
	// Caller must hold getLock().
	armBanUnsynced(t time.Time, banDuration time.Duration) bool

	// MaxEvents returns the configured maximum number of events.
	MaxEvents() int

	// SetMaxEvents changes the maximum number of events allowed in the window.
	SetMaxEvents(n int)

	// Window returns the sliding window duration.
	Window() time.Duration

	// SetWindow changes the sliding window duration.
	SetWindow(d time.Duration)

	// Count returns the number of events in the window from the reference
	// time, and the oldest event timestamp (zero value if no events).
	Count(ref time.Time) (int, time.Time)

	// countUnsynced is the lock-free version of Count, called when the
	// caller already holds the mutex (used by distributed rate limiting).
	countUnsynced(ref time.Time) (int, time.Time)

	// reserveUnsynced makes a reservation without acquiring the lock.
	// The caller must already hold the lock via getLock().
	reserveUnsynced()

	// getLock returns the mutex for external locking (used by distributed.go).
	getLock() *sync.Mutex
}

// banState stores an optional ban expiration timestamp on a rateLimiter.
// All methods require the caller to hold the owning limiter's mutex.
type banState struct {
	banUntil time.Time
}

func (b *banState) remainingBanUnsynced(t time.Time) (wait time.Duration, expired bool) {
	if b.banUntil.IsZero() {
		return 0, false
	}
	if t.Before(b.banUntil) {
		return b.banUntil.Sub(t), false
	}
	b.banUntil = time.Time{}
	return 0, true
}

func (b *banState) armBanUnsynced(t time.Time, banDuration time.Duration) bool {
	if banDuration <= 0 {
		return false
	}
	if !b.banUntil.IsZero() && t.Before(b.banUntil) {
		return false
	}
	b.banUntil = t.Add(banDuration)
	return true
}

// armAndResetUnsynced arms a ban if not already active and resets the
// underlying detection window so the client starts fresh once the ban expires.
func armAndResetUnsynced(rl rateLimiter, t time.Time, banDuration time.Duration) bool {
	if !rl.armBanUnsynced(t, banDuration) {
		return false
	}
	rl.resetUnsynced()
	return true
}

// allowOrBan enforces a pre-handler rate limit and optional ban duration.
// wait == 0 means the request is allowed; wait > 0 means rejected.
// newlyBanned reports that this call armed a fresh ban; expiredBan reports
// that a previously active ban expired during this check.
func allowOrBan(rl rateLimiter, banDuration time.Duration) (wait time.Duration, newlyBanned, expiredBan bool) {
	mu := rl.getLock()
	mu.Lock()
	defer mu.Unlock()

	t := now()
	if wait, expiredBan = rl.remainingBanUnsynced(t); wait > 0 {
		return wait, false, false
	}

	if wait = rl.whenUnsynced(t); wait == 0 {
		return 0, false, expiredBan
	}

	if armAndResetUnsynced(rl, t, banDuration) {
		return banDuration, true, expiredBan
	}
	return wait, false, expiredBan
}

// checkLimiter performs a non-mutating up-front check for post-handler zones.
// Returns wait > 0 if the key is currently banned or at/over its threshold.
func checkLimiter(rl rateLimiter) (wait time.Duration, expiredBan bool) {
	mu := rl.getLock()
	mu.Lock()
	defer mu.Unlock()

	t := now()
	if wait, expiredBan = rl.remainingBanUnsynced(t); wait > 0 {
		return wait, false
	}
	return rl.checkUnsynced(t), expiredBan
}

// recordLimiterEvent records a matching post-handler response event and arms a
// ban if the threshold is reached and banDuration > 0. Active bans are never
// extended.
func recordLimiterEvent(rl rateLimiter, banDuration time.Duration) (newlyBanned, expiredBan bool) {
	mu := rl.getLock()
	mu.Lock()
	defer mu.Unlock()

	t := now()
	var wait time.Duration
	if wait, expiredBan = rl.remainingBanUnsynced(t); wait > 0 {
		return false, false
	}

	if rl.recordUnsynced(t) && armAndResetUnsynced(rl, t, banDuration) {
		return true, expiredBan
	}
	return false, expiredBan
}
