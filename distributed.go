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
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

// DistributedRateLimiting enables and customizes distributed rate limiting.
// It works by writing out the state of all internal rate limiters to storage,
// and reading in the state of all other rate limiters in the cluster, every
// so often.
//
// Distributed rate limiting is not exact like the standard internal rate
// limiting, but it is eventually consistent. Lower (more frequent) sync
// intervals will result in higher consistency and precision, but more I/O
// and CPU overhead.
type DistributedRateLimiting struct {
	// How often to sync internal state to storage. Default: 5s
	WriteInterval caddy.Duration `json:"write_interval,omitempty"`

	// How often to sync other instances' states from storage.
	// Default: 5s
	ReadInterval caddy.Duration `json:"read_interval,omitempty"`

	// How long to wait before deleting stale states from other instances.
	// Default: never
	PurgeAge caddy.Duration `json:"purge_age,omitempty"`

	instanceID string

	otherStates   []rlState
	otherStatesMu sync.RWMutex
}

func (h *Handler) provisionDistributed(ctx caddy.Context) error {
	// Only initialize storage when distributed rate limiting is configured.
	if h.Distributed == nil {
		return nil
	}

	if len(h.StorageRaw) > 0 {
		val, err := ctx.LoadModule(h, "StorageRaw")
		if err != nil {
			return fmt.Errorf("loading storage module: %v", err)
		}
		stor, err := val.(caddy.StorageConverter).CertMagicStorage()
		if err != nil {
			return fmt.Errorf("creating storage value: %v", err)
		}
		h.storage = stor
	} else {
		h.storage = ctx.Storage()
	}

	if h.Distributed.ReadInterval == 0 {
		h.Distributed.ReadInterval = caddy.Duration(5 * time.Second)
	}
	if h.Distributed.WriteInterval == 0 {
		h.Distributed.WriteInterval = caddy.Duration(5 * time.Second)
	}

	iid, err := caddy.InstanceID()
	if err != nil {
		return err
	}
	h.Distributed.instanceID = iid.String()

	if err := h.syncDistributedRead(ctx); err != nil {
		h.logger.Error("gathering initial rate limiter states", zap.Error(err))
	}
	go h.syncDistributed(ctx)
	return nil
}

func (h Handler) syncDistributed(ctx context.Context) {
	readTicker := time.NewTicker(time.Duration(h.Distributed.ReadInterval))
	writeTicker := time.NewTicker(time.Duration(h.Distributed.WriteInterval))
	defer readTicker.Stop()
	defer writeTicker.Stop()

	for {
		select {
		case <-readTicker.C:
			// get all the latest stored rate limiter states
			err := h.syncDistributedRead(ctx)
			if err != nil {
				h.logger.Error("syncing distributed limiter states", zap.Error(err))
			}

		case <-writeTicker.C:
			// store all current rate limiter states
			err := h.syncDistributedWrite(ctx)
			if err != nil {
				h.logger.Error("distributing internal state", zap.Error(err))
			}

		case <-ctx.Done():
			return
		}
	}
}

// syncDistributedWrite stores all rate limiter states.
func (h Handler) syncDistributedWrite(ctx context.Context) error {
	state := rlState{
		Timestamp: now(),
		Zones:     make(map[string]map[string]rlStateValue),
	}

	// iterate all rate limit zones
	rateLimits.Range(func(zoneName, value interface{}) bool {
		zoneNameStr := zoneName.(string)
		zoneLimiters := value.(*rateLimitersMap)

		state.Zones[zoneNameStr] = zoneLimiters.rlStateForZone(state.Timestamp)

		return true
	})

	return writeRateLimitState(ctx, state, h.Distributed.instanceID, h.storage)
}

func writeRateLimitState(ctx context.Context, state rlState, instanceID string, storage certmagic.Storage) error {
	buf := gobBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer gobBufPool.Put(buf)

	err := gob.NewEncoder(buf).Encode(state)
	if err != nil {
		return err
	}

	err = storage.Store(ctx, path.Join(storagePrefix, instanceID+".rlstate"), buf.Bytes())
	if err != nil {
		return err
	}

	return nil
}

// syncDistributedRead loads all rate limiter states from other instances.
func (h Handler) syncDistributedRead(ctx context.Context) error {
	instanceFiles, err := h.storage.List(ctx, storagePrefix, false)
	if err != nil {
		return err
	}
	if len(instanceFiles) == 0 {
		return nil
	}

	otherStates := make([]rlState, 0, len(instanceFiles)-1)

	for _, instanceFile := range instanceFiles {
		// skip our own file
		if strings.HasSuffix(instanceFile, h.Distributed.instanceID+".rlstate") {
			continue
		}

		encoded, err := h.storage.Load(ctx, instanceFile)
		if err != nil {
			// A key that List returned but Load can't find is an orphaned
			// directory entry: the value is gone while the index still
			// references it. Storage backends that keep a separate index
			// (e.g. the Redis module's sorted set) can end up this way if the
			// value is evicted or removed without going through Delete.
			//
			// The purge below can never reclaim it — that path needs a state
			// that loaded AND decoded — so without this the same key is
			// re-listed, re-failed, and re-logged at ERROR on every read
			// interval, forever. Drop the index entry instead.
			if errors.Is(err, fs.ErrNotExist) {
				if delErr := h.storage.Delete(ctx, instanceFile); delErr != nil {
					h.logger.Warn("cannot delete orphaned rate limiter state entry",
						zap.String("key", instanceFile),
						zap.Error(delErr))
				} else {
					h.logger.Info("deleted orphaned rate limiter state entry",
						zap.String("key", instanceFile))
				}
				continue
			}

			h.logger.Error("unable to load distributed rate limiter state",
				zap.String("key", instanceFile),
				zap.Error(err))
			continue
		}

		var state rlState
		err = gob.NewDecoder(bytes.NewReader(encoded)).Decode(&state)
		if err != nil {
			h.logger.Error("corrupted rate limiter state file",
				zap.String("key", instanceFile),
				zap.Error(err))
			continue
		}

		if h.Distributed.PurgeAge != 0 && state.Timestamp.Before(now().Add(-time.Duration(h.Distributed.PurgeAge))) {
			err = h.storage.Delete(ctx, instanceFile)
			if err != nil {
				h.logger.Error("cannot delete stale rate limiter state file",
					zap.String("key", instanceFile),
					zap.Error(err))
			}
			continue
		}

		otherStates = append(otherStates, state)
	}

	h.Distributed.otherStatesMu.Lock()
	h.Distributed.otherStates = otherStates
	h.Distributed.otherStatesMu.Unlock()

	return nil
}

// distributedClusterCount sums peer counts and finds the oldest in-window event
// across all other cluster instances for (zoneName, rlKey).
func (h Handler) distributedClusterCount(zoneName, rlKey string, window time.Duration, ref time.Time) (int, time.Time) {
	var totalCount int
	oldestEvent := ref
	cutoff := ref.Add(-window)

	h.Distributed.otherStatesMu.RLock()
	defer h.Distributed.otherStatesMu.RUnlock()

	for _, otherInstanceState := range h.Distributed.otherStates {
		if otherInstanceState.Timestamp.Before(cutoff) {
			continue
		}
		if zone, ok := otherInstanceState.Zones[zoneName]; ok {
			val := zone[rlKey]
			totalCount += val.Count
			if val.OldestEvent.Before(oldestEvent) && val.OldestEvent.After(cutoff) {
				oldestEvent = val.OldestEvent
			}
		}
	}
	return totalCount, oldestEvent
}

// distributedCheckOnly performs a non-mutating up-front check for post-handler
// zones when distributed rate limiting is enabled.
func (h Handler) distributedCheckOnly(rl *RateLimit, rlKey string) time.Duration {
	t := now()
	window := time.Duration(rl.Window)
	totalCount, oldestEvent := h.distributedClusterCount(rl.ZoneName, rlKey, window, t)

	if limiter, ok := rl.limitersMap.get(rlKey); ok {
		mu := limiter.getLock()
		mu.Lock()
		wait, expired := limiter.remainingBanUnsynced(t)
		if wait > 0 {
			mu.Unlock()
			return wait
		}
		localCount, oldestLocal := limiter.countUnsynced(t)
		mu.Unlock()
		if expired && h.metrics != nil {
			h.metrics.recordBanExpired(rl.ZoneName)
		}
		totalCount += localCount
		if oldestLocal.Before(oldestEvent) && oldestLocal.After(t.Add(-window)) {
			oldestEvent = oldestLocal
		}
	}

	if totalCount >= rl.MaxEvents {
		return oldestEvent.Add(window).Sub(t)
	}
	return 0
}

// distributedRateLimiting enforces limiter (keyed by rlKey) in consideration of all other instances in the cluster.
// If the limit is exceeded, the response is prepared and the relevant error is returned. Otherwise, a reservation
// is made in the local limiter and no error is returned.
func (h Handler) distributedRateLimiting(w http.ResponseWriter, r *http.Request, repl *caddy.Replacer, limiter rateLimiter, rlKey, zoneName string, banDuration time.Duration) error {
	t := now()
	maxAllowed := limiter.MaxEvents()
	window := limiter.Window()
	peerCount, oldestEvent := h.distributedClusterCount(zoneName, rlKey, window, t)

	mu := limiter.getLock()
	mu.Lock()
	if wait, expired := limiter.remainingBanUnsynced(t); wait > 0 {
		mu.Unlock()
		return h.rateLimitExceeded(w, r, repl, zoneName, rlKey, wait)
	} else if expired && h.metrics != nil {
		h.metrics.recordBanExpired(zoneName)
	}

	localCount, oldestLocal := limiter.countUnsynced(t)
	totalCount := peerCount + localCount
	if oldestLocal.Before(oldestEvent) && oldestLocal.After(t.Add(-window)) {
		oldestEvent = oldestLocal
	}
	if totalCount < maxAllowed {
		limiter.reserveUnsynced()
		mu.Unlock()
		return nil
	}

	wait := oldestEvent.Add(window).Sub(t)
	newlyBanned := armAndResetUnsynced(limiter, t, banDuration)
	if newlyBanned {
		wait = banDuration
	}
	mu.Unlock()

	if newlyBanned {
		h.onBanActivated(r, zoneName, rlKey, banDuration)
	}
	return h.rateLimitExceeded(w, r, repl, zoneName, rlKey, wait)
}

type rlStateValue struct {
	// Count of events within window
	Count int
	// Time at which the oldest event in the limiter occurred
	OldestEvent time.Time
}

type rlState struct {
	// When these values were recorded.
	Timestamp time.Time

	// Map of zone name to map of all rate limiters in that zone by key to the
	// number of events within window and time at which the oldest event
	// occurred.
	Zones map[string]map[string]rlStateValue
}

var gobBufPool = sync.Pool{
	New: func() interface{} {
		return new(bytes.Buffer)
	},
}

const storagePrefix = "rate_limit/instances"
