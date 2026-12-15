// Copyright 2023 Matthew Holt

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//  http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package caddyrl

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestCaddyfileRateLimits(t *testing.T) {
	window := 60
	maxEvents := 10
	// Admin API must be exposed on port 2999 to match what caddytest.Tester does
	config := fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 8080
	}

	localhost:8080

	rate_limit {
		zone caddyfile_zone1 {
			match {
				method GET
			}
			key static
			window %ds
			events %d
		}
	}

	respond 200
	`, window, maxEvents)

	initTime()

	tester := caddytest.NewTester(t)
	tester.InitServer(config, "caddyfile")

	for i := 0; i < maxEvents; i++ {
		tester.AssertGetResponse("http://localhost:8080", 200, "")
	}

	assert429Response(t, tester, int64(window))
	tester.AssertPostResponseBody("http://localhost:8080", nil, &bytes.Buffer{}, 200, "")

	// After advancing time by half the window, the retry-after value should
	// change accordingly
	advanceTime(window / 2)

	assert429Response(t, tester, int64(window/2))

	// Advance time beyond the window where the events occurred. We should now
	// be able to make requests again.
	advanceTime(window)

	tester.AssertGetResponse("http://localhost:8080", 200, "")
}

// TestCaddyfileMaxKeysParsing verifies the max_keys zone subdirective parses
// and that it stays 0 (unset) at parse time when absent; the 100k default is
// applied later, at provision.
func TestCaddyfileMaxKeysParsing(t *testing.T) {
	d := caddyfile.NewTestDispenser(`rate_limit {
		zone capped {
			key static
			window 10s
			events 5
			max_keys 5000
		}
		zone uncapped {
			key static
			window 10s
			events 5
		}
	}`)

	var h Handler
	if err := h.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unmarshaling caddyfile: %v", err)
	}
	if len(h.RateLimits) != 2 {
		t.Fatalf("expected 2 zones, got %d", len(h.RateLimits))
	}
	if got := h.RateLimits[0].MaxKeys; got != 5000 {
		t.Fatalf("expected max_keys 5000, got %d", got)
	}
	if got := h.RateLimits[1].MaxKeys; got != 0 {
		t.Fatalf("expected max_keys 0 (unset) at parse time, got %d", got)
	}
}

// TestCaddyfileMaxKeysRejectsInvalid verifies non-integer and duplicate
// max_keys values are rejected.
func TestCaddyfileMaxKeysRejectsInvalid(t *testing.T) {
	for name, config := range map[string]string{
		"non_integer": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				max_keys lots
			}
		}`,
		"missing_arg": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				max_keys
			}
		}`,
		"duplicate": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				max_keys 5000
				max_keys 6000
			}
		}`,
	} {
		t.Run(name, func(t *testing.T) {
			var h Handler
			if err := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser(config)); err == nil {
				t.Fatal("expected an error, got none")
			}
		})
	}
}

func TestCaddyfileStatusAndBanDurationParsing(t *testing.T) {
	d := caddyfile.NewTestDispenser(`rate_limit {
		zone auth_fail {
			key {http.request.remote.host}
			window 1m
			events 10
			status 401 403
			status 500-504
			ban_duration 15m
		}
	}`)

	var h Handler
	if err := h.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unmarshaling caddyfile: %v", err)
	}
	if len(h.RateLimits) != 1 {
		t.Fatalf("expected 1 zone, got %d", len(h.RateLimits))
	}
	zone := h.RateLimits[0]
	wantStatus := []string{"401", "403", "500-504"}
	if len(zone.Status) != len(wantStatus) {
		t.Fatalf("expected status %v, got %v", wantStatus, zone.Status)
	}
	for i, w := range wantStatus {
		if zone.Status[i] != w {
			t.Fatalf("status[%d] = %q, want %q", i, zone.Status[i], w)
		}
	}
	if got := time.Duration(zone.BanDuration); got != 15*time.Minute {
		t.Fatalf("expected ban_duration 15m, got %v", got)
	}
}

func TestCaddyfileStatusAndBanDurationRejectsInvalid(t *testing.T) {
	for name, config := range map[string]string{
		"status_missing_arg": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				status
			}
		}`,
		"status_invalid_code": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				status 4xx
			}
		}`,
		"status_reversed_range": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				status 500-400
			}
		}`,
		"ban_duration_missing_arg": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				ban_duration
			}
		}`,
		"ban_duration_invalid": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				ban_duration forever
			}
		}`,
		"ban_duration_duplicate": `rate_limit {
			zone bad {
				key static
				window 10s
				events 5
				ban_duration 5m
				ban_duration 10m
			}
		}`,
	} {
		t.Run(name, func(t *testing.T) {
			var h Handler
			if err := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser(config)); err == nil {
				t.Fatal("expected an error, got none")
			}
		})
	}
}
