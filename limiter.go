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

	// banUntilUnsynced returns the ban expiration timestamp (zero if not banned).
	// Caller must hold getLock().
	banUntilUnsynced() time.Time

	// setBanUntilUnsynced sets or clears the ban expiration timestamp.
	// Caller must hold getLock().
	setBanUntilUnsynced(until time.Time)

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
// All accesses must be guarded by the owning limiter's mutex.
type banState struct {
	banUntil time.Time
}

func (b *banState) banUntilUnsynced() time.Time {
	return b.banUntil
}

func (b *banState) setBanUntilUnsynced(until time.Time) {
	b.banUntil = until
}

// allowOrBan enforces a pre-handler rate limit and optional ban duration.
// If allowed, wait is 0. If rejected, wait is the remaining wait or ban
// duration; activeBan indicates the client was already banned, and newlyBanned
// indicates this request tripped a fresh ban.
func allowOrBan(rl rateLimiter, banDuration time.Duration) (wait time.Duration, newlyBanned bool, activeBan bool) {
	mu := rl.getLock()
	mu.Lock()
	defer mu.Unlock()

	t := now()
	if until := rl.banUntilUnsynced(); !until.IsZero() {
		if t.Before(until) {
			return until.Sub(t), false, true
		}
		rl.setBanUntilUnsynced(time.Time{})
	}

	wait = rl.whenUnsynced(t)
	if wait == 0 {
		return 0, false, false
	}

	if banDuration > 0 {
		rl.setBanUntilUnsynced(t.Add(banDuration))
		rl.resetUnsynced()
		return banDuration, true, false
	}
	return wait, false, false
}

// checkLimiter performs a non-mutating up-front check for post-handler zones.
// Returns wait > 0 if the key is currently banned or at/over its threshold.
func checkLimiter(rl rateLimiter) (wait time.Duration, activeBan bool) {
	mu := rl.getLock()
	mu.Lock()
	defer mu.Unlock()

	t := now()
	if until := rl.banUntilUnsynced(); !until.IsZero() {
		if t.Before(until) {
			return until.Sub(t), true
		}
		rl.setBanUntilUnsynced(time.Time{})
	}

	return rl.checkUnsynced(t), false
}

// recordLimiterEvent records a matching post-handler response event and arms a
// ban if the threshold is reached and banDuration > 0. Returns true if a fresh
// ban was armed by this call. Active bans are not extended.
func recordLimiterEvent(rl rateLimiter, banDuration time.Duration) (newlyBanned bool) {
	mu := rl.getLock()
	mu.Lock()
	defer mu.Unlock()

	t := now()
	if until := rl.banUntilUnsynced(); !until.IsZero() {
		if t.Before(until) {
			return false
		}
		rl.setBanUntilUnsynced(time.Time{})
	}

	tripped := rl.recordUnsynced(t)
	if tripped && banDuration > 0 {
		rl.setBanUntilUnsynced(t.Add(banDuration))
		rl.resetUnsynced()
		return true
	}
	return false
}
