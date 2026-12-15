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

// This file manages the shared UsagePool-refcounted background sweeper that
// reclaims expired rate limiters across config reloads and refreshes zone
// gauge metrics.
package caddyrl

import (
	"time"

	"github.com/caddyserver/caddy/v2"
)

const sweeperPoolKey = "sweeper"

// sweepers holds the single global sweeper, refcounted by live handlers via
// caddy.UsagePool: reloads overlap (new config provisions before the old one
// cleans up), so refs never hit 0 across a reload and the goroutine survives.
// NOTE: do not put the sweeper in the rateLimits pool — its Range type-asserts
// *rateLimitersMap.
var sweepers = caddy.NewUsagePool()

type globalSweeper struct {
	interval time.Duration
	stop     chan struct{}
}

func (s *globalSweeper) run() {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			rateLimits.Range(func(key, value any) bool {
				zoneName := key.(string)
				rlm := value.(*rateLimitersMap)
				keysCount, activeBans := rlm.sweep()
				if rlm.metricsEnabled.Load() {
					if gm := getGlobalMetrics(); gm != nil {
						gm.keysTotal.WithLabelValues(zoneName).Set(float64(keysCount))
						gm.activeBans.WithLabelValues(zoneName).Set(float64(activeBans))
					}
				}
				return true
			})
		case <-s.stop:
			return
		}
	}
}

// Destruct runs when the last handler is cleaned up (config no longer has
// any rate_limit handler, or shutdown).
func (s *globalSweeper) Destruct() error {
	close(s.stop)
	return nil
}
