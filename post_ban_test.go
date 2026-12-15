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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddytest"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/zap"
)

func newTestRequest(method, target, remoteAddr string) (*http.Request, *caddy.Replacer) {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remoteAddr
	repl := caddy.NewReplacer()
	repl.Set("http.request.remote.host", "203.0.113.10")
	req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl))
	return req, repl
}

func makeZone(t *testing.T, rl *RateLimit) *RateLimit {
	t.Helper()
	if rl.ZoneName == "" {
		rl.ZoneName = "test_" + uuid.NewString()
	}
	sm, err := parseStatusMatcher(rl.Status)
	if err != nil {
		t.Fatalf("parseStatusMatcher: %v", err)
	}
	rl.statusMatcher = sm
	if rl.MaxKeys <= 0 {
		rl.MaxKeys = 100_000
	}
	rl.limitersMap = newRateLimiterMap(rl.Algorithm)
	rl.limitersMap.configure(rl.MaxKeys, rl.ZoneName, zap.NewNop())
	return rl
}

func TestPostHandlerResponseWriterStatus(t *testing.T) {
	initTime()

	zone := makeZone(t, &RateLimit{
		Key:       "{http.request.remote.host}",
		MaxEvents: 3,
		Window:    caddy.Duration(60 * time.Second),
		Status:    []string{"401", "403"},
	})
	h := Handler{
		rateLimits: []*RateLimit{zone},
		logger:     zap.NewNop(),
	}

	var downstreamCalls int
	serveStatus := func(code int) caddyhttp.Handler {
		return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			downstreamCalls++
			w.WriteHeader(code)
			return nil
		})
	}

	// Benign 200 responses must never count or allocate map entries.
	for i := 0; i < 5; i++ {
		req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, req, serveStatus(http.StatusOK)); err != nil {
			t.Fatalf("unexpected error on 200: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
	}
	if zone.limitersMap.len() != 0 {
		t.Fatalf("benign traffic must not allocate limiter entries, got %d", zone.limitersMap.len())
	}

	// 3 matching failures (401, 403, 401) reach the threshold.
	for _, code := range []int{401, 403, 401} {
		req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, req, serveStatus(code)); err != nil {
			t.Fatalf("unexpected error on %d: %v", code, err)
		}
		if rec.Code != code {
			t.Fatalf("expected %d, got %d", code, rec.Code)
		}
	}

	// 4th request must be rejected up-front BEFORE calling downstream.
	callsBefore := downstreamCalls
	req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	rec := httptest.NewRecorder()
	err := h.ServeHTTP(rec, req, serveStatus(http.StatusOK))
	var handlerErr caddyhttp.HandlerError
	if !errors.As(err, &handlerErr) || handlerErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 HandlerError, got %v", err)
	}
	if downstreamCalls != callsBefore {
		t.Fatal("downstream handler must not be called once post-handler limit is tripped")
	}
	if got := rec.Header().Get("Retry-After"); got != "60" {
		t.Fatalf("expected Retry-After 60, got %q", got)
	}

	// Advance past the window; requests are allowed again.
	advanceTime(61)
	req, _ = newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	rec = httptest.NewRecorder()
	if err := h.ServeHTTP(rec, req, serveStatus(http.StatusOK)); err != nil {
		t.Fatalf("expected request to succeed after window expiry, got %v", err)
	}
}

func TestPostHandlerReturnedHandlerError(t *testing.T) {
	initTime()

	zone := makeZone(t, &RateLimit{
		Key:       "{http.request.remote.host}",
		MaxEvents: 2,
		Window:    caddy.Duration(60 * time.Second),
		Status:    []string{"401", "403"},
	})
	h := Handler{
		rateLimits: []*RateLimit{zone},
		logger:     zap.NewNop(),
	}

	var downstreamCalls int
	oidcErr := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		downstreamCalls++
		// caddy-oidc returns a HandlerError without calling WriteHeader.
		return caddyhttp.Error(http.StatusUnauthorized, errors.New("invalid token"))
	})

	for i := 0; i < 2; i++ {
		req, _ := newTestRequest(http.MethodGet, "http://example.com/app", "203.0.113.10:1234")
		rec := httptest.NewRecorder()
		err := h.ServeHTTP(rec, req, oidcErr)
		var herr caddyhttp.HandlerError
		if !errors.As(err, &herr) || herr.StatusCode != http.StatusUnauthorized {
			t.Fatalf("request %d: expected original 401 HandlerError to pass through, got %v", i+1, err)
		}
	}
	if downstreamCalls != 2 {
		t.Fatalf("expected 2 downstream calls, got %d", downstreamCalls)
	}

	// 3rd request must be rejected up-front with 429 before reaching caddy-oidc.
	req, _ := newTestRequest(http.MethodGet, "http://example.com/app", "203.0.113.10:1234")
	rec := httptest.NewRecorder()
	err := h.ServeHTTP(rec, req, oidcErr)
	var herr caddyhttp.HandlerError
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 up-front rejection, got %v", err)
	}
	if downstreamCalls != 2 {
		t.Fatalf("expected downstream not to be called when rejected up-front, got %d calls", downstreamCalls)
	}
}

func TestPostHandlerStatusRange(t *testing.T) {
	initTime()

	zone := makeZone(t, &RateLimit{
		Key:       "static",
		MaxEvents: 2,
		Window:    caddy.Duration(60 * time.Second),
		Status:    []string{"400-499"},
	})
	h := Handler{
		rateLimits: []*RateLimit{zone},
		logger:     zap.NewNop(),
	}

	// 500 does not match 400-499
	req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusInternalServerError)
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error on 500: %v", err)
	}
	if zone.limitersMap.len() != 0 {
		t.Fatalf("expected 0 entries after non-matching 500, got %d", zone.limitersMap.len())
	}

	// 404 + 422 trip the 400-499 range limit
	for _, code := range []int{404, 422} {
		req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
		if err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.WriteHeader(code)
			return nil
		})); err != nil {
			t.Fatalf("unexpected error on %d: %v", code, err)
		}
	}

	req, _ = newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	err = h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		t.Fatal("downstream should not be invoked")
		return nil
	}))
	var herr caddyhttp.HandlerError
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %v", err)
	}
}

func TestPostHandlerZeroWrappingOverhead(t *testing.T) {
	initTime()

	preZone := makeZone(t, &RateLimit{
		Key:       "static",
		MaxEvents: 10,
		Window:    caddy.Duration(60 * time.Second),
	})
	h := Handler{
		rateLimits: []*RateLimit{preZone},
		logger:     zap.NewNop(),
	}

	orig := httptest.NewRecorder()
	var seen http.ResponseWriter
	req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	if err := h.ServeHTTP(orig, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		seen = w
		w.WriteHeader(http.StatusOK)
		return nil
	})); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if seen != orig {
		t.Fatalf("expected original ResponseWriter without wrapping when no post-handler zone applies; got %T", seen)
	}
}

func TestBanDurationPostHandlerAndSweeper(t *testing.T) {
	initTime()
	resetGlobalMetrics()
	reg := prometheus.NewPedanticRegistry()
	if err := registerMetrics(reg); err != nil {
		t.Fatalf("registerMetrics: %v", err)
	}

	zone := makeZone(t, &RateLimit{
		ZoneName:    "auth_fail_ban",
		Key:         "{http.request.remote.host}",
		MaxEvents:   3,
		Window:      caddy.Duration(60 * time.Second),
		BanDuration: caddy.Duration(15 * time.Minute),
		Status:      []string{"401", "403"},
	})
	h := Handler{
		rateLimits: []*RateLimit{zone},
		logger:     zap.NewNop(),
		metrics:    newMetricsCollector(true, nil),
	}

	var downstreamCalls int
	failHandler := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		downstreamCalls++
		return caddyhttp.Error(http.StatusUnauthorized, nil)
	})

	// 3rd 401 arms the 15-minute ban immediately.
	for i := 0; i < 3; i++ {
		req, _ := newTestRequest(http.MethodGet, "http://example.com/login", "203.0.113.10:1234")
		_ = h.ServeHTTP(httptest.NewRecorder(), req, failHandler)
	}
	if downstreamCalls != 3 {
		t.Fatalf("expected 3 downstream calls, got %d", downstreamCalls)
	}
	if v := testutil.ToFloat64(getGlobalMetrics().bansTotal.WithLabelValues("auth_fail_ban", "")); v != 1 {
		t.Fatalf("expected bans_total=1, got %v", v)
	}
	if v := testutil.ToFloat64(getGlobalMetrics().activeBans.WithLabelValues("auth_fail_ban")); v != 1 {
		t.Fatalf("expected active_bans=1 immediately on ban activation, got %v", v)
	}

	// 4th request is immediately rejected up-front with Retry-After ~900s.
	req, _ := newTestRequest(http.MethodGet, "http://example.com/login", "203.0.113.10:1234")
	rec := httptest.NewRecorder()
	err := h.ServeHTTP(rec, req, failHandler)
	var herr caddyhttp.HandlerError
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 during ban, got %v", err)
	}
	if downstreamCalls != 3 {
		t.Fatal("downstream must not be called while banned")
	}
	if got := rec.Header().Get("Retry-After"); got != "900" {
		t.Fatalf("expected Retry-After 900, got %q", got)
	}

	// Advance 5 minutes (well past the 1m detection window).
	// Sweeper must keep the actively banned key intact.
	advanceTime(5 * 60)
	keysCount, activeBans := zone.limitersMap.sweep()
	if keysCount != 1 || activeBans != 1 {
		t.Fatalf("sweeper must retain active ban: got keysCount=%d activeBans=%d", keysCount, activeBans)
	}

	// Retries during active ban must still be rejected with remaining duration
	// (600s) and must NOT extend the ban.
	for i := 0; i < 3; i++ {
		req, _ := newTestRequest(http.MethodGet, "http://example.com/login", "203.0.113.10:1234")
		rec := httptest.NewRecorder()
		err := h.ServeHTTP(rec, req, failHandler)
		if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("retry %d: expected 429, got %v", i, err)
		}
		if got := rec.Header().Get("Retry-After"); got != "600" {
			t.Fatalf("retry %d: expected Retry-After 600 (no extension), got %q", i, got)
		}
	}

	// Advance to 15m + 1s: ban has expired. Sweeper must now evict the key.
	advanceTime(15*60 + 1)
	keysCount, activeBans = zone.limitersMap.sweep()
	if keysCount != 0 || activeBans != 0 {
		t.Fatalf("sweeper must evict expired ban: got keysCount=%d activeBans=%d", keysCount, activeBans)
	}

	// Next request succeeds and reaches downstream with a clean slate.
	req, _ = newTestRequest(http.MethodGet, "http://example.com/login", "203.0.113.10:1234")
	rec = httptest.NewRecorder()
	if err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		downstreamCalls++
		w.WriteHeader(http.StatusOK)
		return nil
	})); err != nil {
		t.Fatalf("expected request to succeed after ban expiry, got %v", err)
	}
	if downstreamCalls != 4 {
		t.Fatalf("expected downstream call after ban expiry, got %d", downstreamCalls)
	}
}

func TestBanDurationPreHandlerAllAlgorithms(t *testing.T) {
	for _, algo := range []string{"ring_buffer", "sliding_window", "gcra"} {
		t.Run(algo, func(t *testing.T) {
			initTime()

			// Deliberately make ban_duration (30s) shorter than window (120s)
			// to verify the event window resets cleanly on ban expiry.
			zone := makeZone(t, &RateLimit{
				Algorithm:   algo,
				Key:         "static",
				MaxEvents:   2,
				Window:      caddy.Duration(120 * time.Second),
				BanDuration: caddy.Duration(30 * time.Second),
			})
			h := Handler{
				rateLimits: []*RateLimit{zone},
				logger:     zap.NewNop(),
			}

			okHandler := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusOK)
				return nil
			})

			// 2 requests allowed.
			for i := 0; i < 2; i++ {
				req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
				if err := h.ServeHTTP(httptest.NewRecorder(), req, okHandler); err != nil {
					t.Fatalf("request %d should be allowed: %v", i+1, err)
				}
			}

			// 3rd request exceeds limit and arms 30s ban.
			req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
			rec := httptest.NewRecorder()
			err := h.ServeHTTP(rec, req, okHandler)
			var herr caddyhttp.HandlerError
			if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("expected 429 on 3rd request, got %v", err)
			}
			if got := rec.Header().Get("Retry-After"); got != "30" {
				t.Fatalf("expected Retry-After 30, got %q", got)
			}

			// Retry at +10s: remaining ban is 20s (not extended).
			advanceTime(10)
			req, _ = newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
			rec = httptest.NewRecorder()
			err = h.ServeHTTP(rec, req, okHandler)
			if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("expected 429 at +10s, got %v", err)
			}
			if got := rec.Header().Get("Retry-After"); got != "20" {
				t.Fatalf("expected Retry-After 20, got %q", got)
			}

			// At +31s: ban expired and window was reset, so client gets a fresh slate.
			advanceTime(31)
			for i := 0; i < 2; i++ {
				req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
				if err := h.ServeHTTP(httptest.NewRecorder(), req, okHandler); err != nil {
					t.Fatalf("post-ban request %d should be allowed: %v", i+1, err)
				}
			}
		})
	}
}

func TestBanSurvivesCapEviction(t *testing.T) {
	initTime()

	const maxKeys = 20
	rlm := newRateLimiterMap("ring_buffer")
	rlm.configure(maxKeys, "ban_cap_zone", zap.NewNop())

	// Insert one actively banned key.
	bannedLimiter := rlm.getOrInsert("attacker", 1, time.Minute)
	recordLimiterEvent(bannedLimiter, 15*time.Minute)

	// Fill the remaining slots with live non-banned keys, then trigger eviction.
	for i := 0; i < maxKeys-1; i++ {
		rlm.getOrInsert(fmt.Sprintf("user-%d", i), 10, time.Hour).When()
	}
	rlm.getOrInsert("new-user", 10, time.Hour).When()

	if _, ok := rlm.get("attacker"); !ok {
		t.Fatal("actively banned key should not be evicted ahead of non-banned keys")
	}
	if rlm.len() > maxKeys {
		t.Fatalf("expected map size <= %d, got %d", maxKeys, rlm.len())
	}
}

func TestPostHandlerConcurrentInFlightBan(t *testing.T) {
	initTime()

	zone := makeZone(t, &RateLimit{
		Key:         "same-client",
		MaxEvents:   2,
		Window:      caddy.Duration(60 * time.Second),
		BanDuration: caddy.Duration(10 * time.Minute),
		Status:      []string{"401"},
	})
	h := Handler{
		rateLimits: []*RateLimit{zone},
		logger:     zap.NewNop(),
	}

	// First failure brings count to N-1.
	req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	_ = h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusUnauthorized)
		return nil
	}))

	// Fire 4 concurrent requests that all pass up-front and return 401.
	var wg sync.WaitGroup
	var start atomic.Int32
	gate := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
			_ = h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				start.Add(1)
				<-gate
				w.WriteHeader(http.StatusUnauthorized)
				return nil
			}))
		}()
	}

	deadline := time.Now().Add(2 * time.Second)
	for start.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()

	// Next request must be rejected with 600s ban duration.
	req, _ = newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	rec := httptest.NewRecorder()
	err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		t.Fatal("downstream should not be called while banned")
		return nil
	}))
	var herr caddyhttp.HandlerError
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %v", err)
	}
	retryAfter, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || retryAfter != 600 {
		t.Fatalf("expected Retry-After 600, got %q (err=%v)", rec.Header().Get("Retry-After"), err)
	}
}

func TestCombinedPreAndPostZonesCaddyfile(t *testing.T) {
	initTime()

	zonePrefix := "combined_" + uuid.NewString()[:8]
	config := fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 8080
	}

	localhost:8080

	rate_limit {
		zone %s_auth_fail {
			key static
			events 2
			window 1m
			ban_duration 5m
			status 401 403
		}
		zone %s_general {
			key static
			events 10
			window 1m
		}
	}

	respond /fail 401
	respond /ok 200
	`, zonePrefix, zonePrefix)

	tester := caddytest.NewTester(t)
	tester.InitServer(config, "caddyfile")

	// Normal /ok traffic passes and does not trip auth_fail.
	tester.AssertGetResponse("http://localhost:8080/ok", 200, "")
	tester.AssertGetResponse("http://localhost:8080/ok", 200, "")

	// Two 401s on /fail arm the 5-minute ban.
	tester.AssertGetResponse("http://localhost:8080/fail", 401, "")
	tester.AssertGetResponse("http://localhost:8080/fail", 401, "")

	// Now even /ok is blocked up-front with 429 and Retry-After 300.
	resp, _ := tester.AssertGetResponse("http://localhost:8080/ok", 429, "")
	if got := resp.Header.Get("Retry-After"); got != "300" {
		t.Fatalf("expected Retry-After 300, got %q", got)
	}

	// Advance past 5m ban; /ok works again.
	advanceTime(5*60 + 1)
	tester.AssertGetResponse("http://localhost:8080/ok", 200, "")
}

func TestCleanupRemovesProvisionedZones(t *testing.T) {
	zoneName := "cleanup_zone_" + uuid.NewString()
	h := &Handler{
		RateLimits: []*RateLimit{
			{
				ZoneName:  zoneName,
				Key:       "static",
				MaxEvents: 5,
				Window:    caddy.Duration(time.Minute),
			},
		},
	}

	rlm := newRateLimiterMap("")
	rateLimits.LoadOrStore(zoneName, rlm)
	h.RateLimits[0].limitersMap = rlm
	h.rateLimits = []*RateLimit{h.RateLimits[0]}

	if refs, _ := rateLimits.References(zoneName); refs != 1 {
		t.Fatalf("expected 1 reference before Cleanup, got %d", refs)
	}
	if err := h.Cleanup(); err != nil {
		t.Fatalf("Cleanup failed: %v", err)
	}
	if refs, _ := rateLimits.References(zoneName); refs != 0 {
		t.Fatalf("expected 0 references after Cleanup, got %d", refs)
	}
	// Second Cleanup must be a no-op (must not panic with negative refcount).
	if err := h.Cleanup(); err != nil {
		t.Fatalf("second Cleanup failed: %v", err)
	}
}

func TestPostHandlerAllAlgorithmsAndZeroMaxEvents(t *testing.T) {
	for _, algo := range []string{"ring_buffer", "sliding_window", "gcra"} {
		t.Run(algo, func(t *testing.T) {
			initTime()

			zone := makeZone(t, &RateLimit{
				Algorithm:   algo,
				Key:         "client-1",
				MaxEvents:   2,
				Window:      caddy.Duration(60 * time.Second),
				BanDuration: caddy.Duration(5 * time.Minute),
				Status:      []string{"401"},
			})
			h := Handler{rateLimits: []*RateLimit{zone}, logger: zap.NewNop()}

			for i := 0; i < 2; i++ {
				req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
				_ = h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
					w.WriteHeader(http.StatusUnauthorized)
					return nil
				}))
			}

			req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
			rec := httptest.NewRecorder()
			err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				t.Fatal("downstream must not be called while banned")
				return nil
			}))
			var herr caddyhttp.HandlerError
			if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("expected 429 for %s, got %v", algo, err)
			}
			if got := rec.Header().Get("Retry-After"); got != "300" {
				t.Fatalf("expected Retry-After 300 for %s, got %q", algo, got)
			}
		})
	}

	t.Run("zero_max_events_fails_closed", func(t *testing.T) {
		initTime()
		zone := makeZone(t, &RateLimit{
			Key:       "client-1",
			MaxEvents: 0,
			Window:    caddy.Duration(60 * time.Second),
			Status:    []string{"401"},
		})
		h := Handler{rateLimits: []*RateLimit{zone}, logger: zap.NewNop()}

		req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
		rec := httptest.NewRecorder()
		err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			t.Fatal("downstream must not be called when max_events == 0")
			return nil
		}))
		var herr caddyhttp.HandlerError
		if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 fail-closed, got %v", err)
		}
	})
}

func TestDistributedBanAndPostHandlerCheck(t *testing.T) {
	initTime()
	resetGlobalMetrics()
	reg := prometheus.NewPedanticRegistry()
	if err := registerMetrics(reg); err != nil {
		t.Fatalf("registerMetrics: %v", err)
	}

	preZone := makeZone(t, &RateLimit{
		ZoneName:    "dist_pre",
		Key:         "k1",
		MaxEvents:   2,
		Window:      caddy.Duration(60 * time.Second),
		BanDuration: caddy.Duration(5 * time.Minute),
	})
	postZone := makeZone(t, &RateLimit{
		ZoneName:  "dist_post",
		Key:       "k1",
		MaxEvents: 2,
		Window:    caddy.Duration(60 * time.Second),
		Status:    []string{"401"},
	})

	h := Handler{
		rateLimits: []*RateLimit{preZone},
		Distributed: &DistributedRateLimiting{
			otherStates: []rlState{
				{
					Timestamp: now(),
					Zones: map[string]map[string]rlStateValue{
						"dist_pre":  {"k1": {Count: 2, OldestEvent: now()}},
						"dist_post": {"k1": {Count: 2, OldestEvent: now()}},
					},
				},
			},
		},
		logger:  zap.NewNop(),
		metrics: newMetricsCollector(true, nil),
	}

	// Pre-handler distributed overflow arms ban once and does not extend on retry.
	req, _ := newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	rec := httptest.NewRecorder()
	err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		t.Fatal("should be rejected")
		return nil
	}))
	var herr caddyhttp.HandlerError
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %v", err)
	}
	if got := rec.Header().Get("Retry-After"); got != "300" {
		t.Fatalf("expected Retry-After 300, got %q", got)
	}

	advanceTime(60)
	req, _ = newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	rec = httptest.NewRecorder()
	_ = h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		t.Fatal("should still be banned")
		return nil
	}))
	if got := rec.Header().Get("Retry-After"); got != "240" {
		t.Fatalf("expected Retry-After 240 (no extension), got %q", got)
	}
	if v := testutil.ToFloat64(getGlobalMetrics().bansTotal.WithLabelValues("dist_pre", "")); v != 1 {
		t.Fatalf("expected bans_total=1, got %v", v)
	}

	// Post-handler distributed up-front check rejects based on peer counts.
	initTime()
	h.rateLimits = []*RateLimit{postZone}
	req, _ = newTestRequest(http.MethodGet, "http://example.com/", "203.0.113.10:1234")
	rec = httptest.NewRecorder()
	err = h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		t.Fatal("post-handler distributed check should reject up-front")
		return nil
	}))
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 from distributed post-handler check, got %v", err)
	}
}
