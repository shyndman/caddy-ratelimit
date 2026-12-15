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

// This file defines per-zone RateLimit configuration and the bounded
// rateLimitersMap container (max_keys eviction, sweeps, and distributed snapshots).
package caddyrl

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// RateLimit describes an HTTP rate limit zone.
type RateLimit struct {
	// The name of the zone. This name is **required**.
	ZoneName string `json:"zone_name,omitempty"`

	// Request matchers, which defines the class of requests that are in the RL zone.
	MatcherSetsRaw caddyhttp.RawMatcherSets `json:"match,omitempty" caddy:"namespace=http.matchers"`

	// The key which uniquely differentiates rate limits within this zone. It could
	// be a static string (no placeholders), resulting in one and only one rate limiter
	// for the whole zone. Or, placeholders could be used to dynamically allocate
	// rate limiters. For example, a key of "foo" will create exactly one rate limiter
	// for all clients. But a key of "{http.request.remote.host}" will create one rate
	// limiter for each different client IP address.
	Key string `json:"key,omitempty"`

	// Number of events allowed within the window.
	MaxEvents int `json:"max_events,omitempty"`

	// Duration of the sliding window.
	Window caddy.Duration `json:"window,omitempty"`

	// IPv4Prefix is the number of bits in the subnet mask to apply to IPv4
	// addresses when grouping rate limit keys. For example, a value of 24
	// will group all addresses in the same /24 subnet into one rate limit
	// bucket. Default (0) means no grouping — each IPv4 address is treated
	// individually.
	IPv4Prefix int `json:"ipv4_prefix,omitempty"`

	// IPv6Prefix is the number of bits in the subnet mask to apply to IPv6
	// addresses when grouping rate limit keys. For example, a value of 64
	// will group all addresses in the same /64 network into one rate limit
	// bucket, preventing abuse from clients cycling through addresses within
	// a prefix. Default (0) means no grouping — each IPv6 address is treated
	// individually.
	IPv6Prefix int `json:"ipv6_prefix,omitempty"`

	// Algorithm selects the rate limiting algorithm for this zone.
	// Valid values: "ring_buffer" (default), "sliding_window", "gcra".
	//
	// "ring_buffer" uses a ring of timestamps (exact, O(max_events) memory per key).
	// "sliding_window" uses two fixed-window counters with interpolation (~56 bytes per key, ~1-2% approximation).
	// "gcra" uses the Generic Cell Rate Algorithm (~32 bytes per key, exact).
	Algorithm string `json:"algorithm,omitempty"`

	// MaxKeys bounds the number of distinct keys (i.e. individual rate
	// limiters) held in memory for this zone. When the zone is full,
	// expired entries are reclaimed first; if none are expired, a small
	// random batch is evicted so the new key is always admitted.
	// Defaults to 100000. This deliberately diverges from upstream's
	// unbounded maps: per-IP or per-host keys are otherwise a memory
	// exhaustion vector (rotating-IP floods, wildcard subdomains).
	MaxKeys int `json:"max_keys,omitempty"`

	// Status configures response status codes or inclusive ranges (for example,
	// "401", "403", or "400-499") that trigger counting in post-handler mode.
	// When empty, the zone runs in pre-handler mode and counts every matching
	// incoming request. When non-empty, the zone checks up-front before
	// invoking the next handler and only records an event if the downstream
	// response matches one of these status codes.
	Status []string `json:"status,omitempty"`

	// BanDuration is an optional lockout duration applied when a key trips this
	// zone's threshold. While banned, requests are rejected immediately before
	// reaching downstream handlers, and the ban survives background sweeps
	// until it expires. Retries during an active ban do not extend it.
	BanDuration caddy.Duration `json:"ban_duration,omitempty"`

	matcherSets   caddyhttp.MatcherSets
	statusMatcher statusMatcher

	limitersMap *rateLimitersMap
}

func (rl *RateLimit) isPostHandler() bool {
	return rl.statusMatcher.enabled()
}

func (rl *RateLimit) provision(ctx caddy.Context, name string) error {
	if rl.Window <= 0 {
		return fmt.Errorf("window must be greater than zero")
	}
	if rl.MaxEvents < 0 {
		return fmt.Errorf("max_events must be at least zero")
	}
	if rl.BanDuration < 0 {
		return fmt.Errorf("ban_duration must be at least zero")
	}
	if rl.IPv4Prefix < 0 || rl.IPv4Prefix > 32 {
		return fmt.Errorf("ipv4_prefix must be between 0 and 32")
	}
	if rl.IPv6Prefix < 0 || rl.IPv6Prefix > 128 {
		return fmt.Errorf("ipv6_prefix must be between 0 and 128")
	}
	if rl.MaxKeys <= 0 {
		rl.MaxKeys = defaultMaxKeys
	}

	sm, err := parseStatusMatcher(rl.Status)
	if err != nil {
		return err
	}
	rl.statusMatcher = sm

	switch rl.Algorithm {
	case "", "ring_buffer", "sliding_window", "gcra":
		// valid
	default:
		return fmt.Errorf("unknown algorithm %q; valid values are: ring_buffer, sliding_window, gcra", rl.Algorithm)
	}

	if len(rl.MatcherSetsRaw) > 0 {
		matcherSets, err := ctx.LoadModule(rl, "MatcherSetsRaw")
		if err != nil {
			return err
		}
		err = rl.matcherSets.FromInterface(matcherSets)
		if err != nil {
			return err
		}
	}

	// ensure rate limiter state endures across config changes
	rl.limitersMap = newRateLimiterMap(rl.Algorithm)
	if val, loaded := rateLimits.LoadOrStore(name, rl.limitersMap); loaded {
		rl.limitersMap = val.(*rateLimitersMap)
	}
	rl.limitersMap.updateAll(rl.MaxEvents, time.Duration(rl.Window))
	rl.limitersMap.configure(rl.MaxKeys, name, ctx.Logger())

	return nil
}

// newRateLimiter creates a new rate limiter using the specified algorithm.
func newRateLimiter(algorithm string, maxEvents int, window time.Duration) rateLimiter {
	switch algorithm {
	case "sliding_window":
		return newSlidingWindowRateLimiter(maxEvents, window)
	case "gcra":
		return newGCRARateLimiter(maxEvents, window)
	default: // "ring_buffer" or ""
		return newRingBufferRateLimiter(maxEvents, window)
	}
}

type rateLimitersMap struct {
	limiters   map[string]rateLimiter
	limitersMu sync.Mutex
	algorithm  string

	// cap on distinct keys (0 = unbounded; provision always sets it),
	// plus zone identity/logging for the at-cap warning — all guarded
	// by limitersMu
	maxKeys        int
	zoneName       string
	logger         *zap.Logger
	lastCapWarn    time.Time
	lastCapSweep   time.Time
	metricsEnabled atomic.Bool
}

func newRateLimiterMap(algorithm string) *rateLimitersMap {
	return &rateLimitersMap{
		limiters:  make(map[string]rateLimiter),
		algorithm: algorithm,
	}
}

// configure sets the zone-level map settings. It runs at provision time,
// including on reloads when the map is reused from the usage pool.
func (rlm *rateLimitersMap) configure(maxKeys int, zoneName string, logger *zap.Logger) {
	rlm.limitersMu.Lock()
	defer rlm.limitersMu.Unlock()

	rlm.maxKeys = maxKeys
	rlm.zoneName = zoneName
	rlm.logger = logger
}

// get returns an existing rate limiter for key without inserting or evicting.
func (rlm *rateLimitersMap) get(key string) (rateLimiter, bool) {
	rlm.limitersMu.Lock()
	defer rlm.limitersMu.Unlock()

	limiter, ok := rlm.limiters[key]
	return limiter, ok
}

// len returns the current number of tracked keys in the zone.
func (rlm *rateLimitersMap) len() int {
	rlm.limitersMu.Lock()
	defer rlm.limitersMu.Unlock()

	return len(rlm.limiters)
}

// getOrInsert returns an existing rate limiter from the map, or inserts a new
// one with the desired settings and returns it. If the zone is at maxKeys,
// room is made for the new key first.
func (rlm *rateLimitersMap) getOrInsert(key string, maxEvents int, window time.Duration) rateLimiter {
	rlm.limitersMu.Lock()
	defer rlm.limitersMu.Unlock()

	limiter, ok := rlm.limiters[key]
	if ok {
		return limiter
	}

	if rlm.maxKeys > 0 && len(rlm.limiters) >= rlm.maxKeys {
		rlm.makeRoom()
	}

	limiter = newRateLimiter(rlm.algorithm, maxEvents, window)
	rlm.limiters[key] = limiter
	return limiter
}

// defaultMaxKeys bounds distinct keys per zone when max_keys is not configured.
const defaultMaxKeys = 100_000

// capEvictBatch is how many entries makeRoom evicts when the sweep reclaims
// nothing, keeping collateral damage to live limiters small.
const capEvictBatch = 10

// capSweepInterval gates the full-zone expired-entry sweep in makeRoom: at
// most one O(n) sweep per interval per zone. Without the gate, a rotating-key
// flood at the cap triggers back-to-back full sweeps under limitersMu and
// every request in the zone serializes behind them.
const capSweepInterval = time.Second

// capWarnInterval rate-limits at-cap warning logs to avoid log floods.
const capWarnInterval = time.Minute

// makeRoom frees space for a new key when the zone is at maxKeys: it sweeps
// this zone's expired entries (at most once per capSweepInterval), and if the
// map is still full it evicts a small random batch (map iteration order is
// effectively random). We never fail closed here — rejecting new keys would
// turn a memory-exhaustion attack into "deny all new visitors", and random
// eviction is about as good as LRU against rotating-key attackers, who get
// fresh buckets either way. The caller must hold limitersMu.
func (rlm *rateLimitersMap) makeRoom() {
	t := now()
	if t.Sub(rlm.lastCapSweep) >= capSweepInterval {
		rlm.lastCapSweep = t
		rlm.sweepUnsynced()
	}

	if len(rlm.limiters) >= rlm.maxKeys {
		// Prefer evicting non-banned entries so active lockouts survive
		// rotating-key floods; bound the scan to keep eviction O(1).
		evicted := 0
		scanned := 0
		const maxNonBanScan = capEvictBatch * 4
		for key, rl := range rlm.limiters {
			scanned++
			mu := rl.getLock()
			mu.Lock()
			wait, _ := rl.remainingBanUnsynced(t)
			mu.Unlock()
			if wait > 0 && scanned <= maxNonBanScan {
				continue
			}
			delete(rlm.limiters, key)
			evicted++
			if evicted >= capEvictBatch {
				break
			}
		}
	}

	if rlm.logger != nil && t.Sub(rlm.lastCapWarn) >= capWarnInterval {
		rlm.lastCapWarn = t
		rlm.logger.Warn("rate limit zone hit max_keys; making room for new keys",
			zap.String("zone", rlm.zoneName),
			zap.Int("max_keys", rlm.maxKeys))
	}
}

// updateAll updates existing rate limiters with new settings.
func (rlm *rateLimitersMap) updateAll(maxEvents int, window time.Duration) {
	rlm.limitersMu.Lock()
	defer rlm.limitersMu.Unlock()

	for _, limiter := range rlm.limiters {
		limiter.SetMaxEvents(maxEvents)
		limiter.SetWindow(time.Duration(window))
	}
}

// sweep cleans up expired rate limit states and returns the remaining key and
// active ban counts.
func (rlm *rateLimitersMap) sweep() (keysCount, activeBans int) {
	rlm.limitersMu.Lock()
	defer rlm.limitersMu.Unlock()
	return rlm.sweepUnsynced()
}

// sweepUnsynced removes expired rate limit states from this zone while keeping
// actively banned keys intact until their ban expires. The caller must hold
// limitersMu (makeRoom runs at the cap with the mutex already held, so calling
// the locking sweep() there would self-deadlock).
func (rlm *rateLimitersMap) sweepUnsynced() (keysCount, activeBans int) {
	t := now()
	for key, rl := range rlm.limiters {
		mu := rl.getLock()
		mu.Lock()

		if wait, _ := rl.remainingBanUnsynced(t); wait > 0 {
			activeBans++
			mu.Unlock()
			continue
		}

		// Use countUnsynced to check if any events are still in the window.
		// If count is 0, the limiter has expired and can be removed.
		// NOTE: we must NOT call MaxEvents()/Window() here as they
		// acquire the same mutex we already hold via getLock().
		count, _ := rl.countUnsynced(t)

		if count == 0 {
			delete(rlm.limiters, key)
		}

		mu.Unlock()
	}
	return len(rlm.limiters), activeBans
}

// rlStateForZone returns the state of all rate limiters in the map.
func (rlm *rateLimitersMap) rlStateForZone(timestamp time.Time) map[string]rlStateValue {
	state := make(map[string]rlStateValue)

	rlm.limitersMu.Lock()
	defer rlm.limitersMu.Unlock()
	for key, rl := range rlm.limiters {
		count, oldestEvent := rl.Count(timestamp)
		state[key] = rlStateValue{
			Count:       count,
			OldestEvent: oldestEvent,
		}
	}

	return state
}
