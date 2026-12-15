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

// This file implements the Caddy HTTP rate_limit middleware handler, including
// provisioning, pre- and post-handler zone enforcement, ban activation, and
// cleanup lifecycle management.
package caddyrl

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyevents"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Handler{})
}

// Handler implements rate limiting functionality.
//
// If a rate limit is exceeded, an HTTP error with status 429 will be
// returned. This error can be handled using the conventional error
// handling routes in your config. An additional placeholder is made
// available, called `{http.rate_limit.exceeded.name}`, which you can
// use for logging or handling; it contains the name of the rate limit
// zone which limit was exceeded.
type Handler struct {
	// RateLimits contains the definitions of the rate limit zones, evaluated in
	// configured order. Each zone_name **MUST** be globally unique across all
	// instances of this handler.
	RateLimits []*RateLimit `json:"rate_limits,omitempty"`

	// Percentage jitter on expiration times (example: 0.2 means 20% jitter)
	Jitter float64 `json:"jitter,omitempty"`

	// How often to scan for expired rate limit states. Default: 1m.
	SweepInterval caddy.Duration `json:"sweep_interval,omitempty"`

	// Enables distributed rate limiting. For this to work properly, rate limit
	// zones must have the same configuration for all instances in the cluster
	// because an instance's own configuration is used to calculate whether a
	// rate limit is exceeded. As usual, a cluster is defined to be all instances
	// sharing the same storage configuration.
	Distributed *DistributedRateLimiting `json:"distributed,omitempty"`

	// Storage backend through which rate limit state is synced. If not set,
	// the global or default storage configuration will be used.
	StorageRaw json.RawMessage `json:"storage,omitempty" caddy:"namespace=caddy.storage inline_key=module"`

	// LogKey, if true, will log the key used for rate limiting.
	// Defaults to `false` because keys can contain sensitive information.
	LogKey bool `json:"log_key,omitempty"`

	// DisableMetrics, if true, disables Prometheus metrics for this rate_limit
	// handler even when Caddy global metrics are enabled.
	DisableMetrics bool `json:"disable_metrics,omitempty"`

	rateLimits []*RateLimit
	storage    certmagic.Storage
	logger     *zap.Logger
	ctx        caddy.Context
	events     *caddyevents.App
	metrics    *metricsCollector

	// whether this handler holds a reference on the shared sweeper
	// (set only once Provision can no longer fail, so Cleanup stays balanced)
	sweeperRef bool
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.rate_limit",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision sets up the handler.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.ctx = ctx
	h.logger = ctx.Logger(h)

	if err := h.provisionMetrics(ctx); err != nil {
		return err
	}

	eventsAppIface, err := ctx.App("events")
	if err != nil {
		return fmt.Errorf("getting events app: %v", err)
	}
	h.events = eventsAppIface.(*caddyevents.App)

	if err := h.provisionDistributed(ctx); err != nil {
		return err
	}

	// Provision each rate limit in configured order.
	for _, rl := range h.RateLimits {
		if rl.ZoneName == "" {
			return fmt.Errorf("zone_name is empty or missing")
		}
		if err := rl.provision(ctx, rl.ZoneName); err != nil {
			return fmt.Errorf("setting up rate limit %s: %v", rl.ZoneName, err)
		}
		rl.limitersMap.metricsEnabled.Store(h.metrics.enabled)
		h.rateLimits = append(h.rateLimits, rl)
		h.metrics.recordConfig(rl.ZoneName, rl.MaxEvents, time.Duration(rl.Window), rl.IPv4Prefix, rl.IPv6Prefix)
	}

	if h.Jitter < 0 {
		return fmt.Errorf("jitter must be at least zero")
	}

	// Take the sweeper reference last so a failed Provision never strands one.
	if h.SweepInterval == 0 {
		h.SweepInterval = caddy.Duration(1 * time.Minute)
	}
	return h.startSweeper()
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	startTime := time.Now()
	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)

	var matchedZone bool
	var lastZoneName, lastKey string
	var postZones []matchedPostZone

	for _, rl := range h.rateLimits {
		matched, err := rl.matcherSets.AnyMatchWithError(r)
		if err != nil {
			return err
		}
		if !matched {
			continue
		}

		matchedZone = true
		lastZoneName = rl.ZoneName
		key := applyNetworkPrefix(repl.ReplaceAll(rl.Key, ""), rl.IPv4Prefix, rl.IPv6Prefix)
		lastKey = key

		if rl.isPostHandler() {
			if err := h.checkPostZoneUpFront(w, r, repl, rl, key, startTime); err != nil {
				return err
			}
			postZones = append(postZones, matchedPostZone{rl: rl, key: key})
			continue
		}

		if err := h.enforcePreZone(w, r, repl, rl, key, startTime); err != nil {
			return err
		}
	}

	// Record request and processing-time metrics before invoking next.ServeHTTP
	// so streaming or upgraded connections do not skew process_time_seconds.
	h.recordAllowedMetrics(startTime, matchedZone, lastZoneName, lastKey)

	// Zero response-wrapping overhead when no post-handler zone applies.
	if len(postZones) == 0 {
		return next.ServeHTTP(w, r)
	}

	scw := newStatusCaptureWriter(w)
	err := next.ServeHTTP(scw, r)
	h.recordPostZones(r, postZones, scw.resolvedStatus(err))
	return err
}

// Cleanup cleans up the handler.
func (h *Handler) Cleanup() error {
	// Remove only zones that were provisioned by this handler so LoadOrStore/Delete stay balanced.
	for _, rl := range h.rateLimits {
		rateLimits.Delete(rl.ZoneName)
	}
	h.rateLimits = nil

	// Release this handler's reference on the shared sweeper; the gate keeps
	// Provision/Cleanup balanced (negative UsagePool refcounts panic).
	if h.sweeperRef {
		h.sweeperRef = false
		_, _ = sweepers.Delete(sweeperPoolKey)
	}
	return nil
}

type matchedPostZone struct {
	rl  *RateLimit
	key string
}

func (h *Handler) provisionMetrics(ctx caddy.Context) error {
	appCtx, err := ctx.App(moduleName)
	if err != nil {
		return fmt.Errorf("getting %s app: %v", moduleName, err)
	}
	app, ok := appCtx.(*RateLimitApp)
	if !ok {
		return fmt.Errorf("unexpected %s app type %T", moduleName, appCtx)
	}

	httpAppCtx, err := ctx.App("http")
	if err != nil {
		return fmt.Errorf("getting http app: %v", err)
	}
	httpApp, ok := httpAppCtx.(*caddyhttp.App)
	if !ok {
		return fmt.Errorf("unexpected http app type %T", httpAppCtx)
	}

	enableMetrics := !h.DisableMetrics && httpApp.Metrics != nil
	h.metrics = newMetricsCollector(enableMetrics, app)
	if !h.metrics.enabled {
		return nil
	}

	registry := ctx.GetMetricsRegistry()
	if registry == nil {
		h.logger.Warn("metrics registry not available, disabling metrics")
		h.metrics.enabled = false
		return nil
	}
	if err := registerMetrics(registry); err != nil {
		h.logger.Warn("failed to register rate limit metrics", zap.Error(err))
		h.metrics.enabled = false
		return nil
	}
	h.logger.Info("rate limit metrics enabled")
	return nil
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

// startSweeper takes this handler's reference on the shared sweeper, creating
// it if it isn't running. Known quirk: the first-provisioned handler's
// SweepInterval wins until refs hit 0 (LoadOrNew constructs only once).
func (h *Handler) startSweeper() error {
	_, _, err := sweepers.LoadOrNew(sweeperPoolKey, func() (caddy.Destructor, error) {
		s := &globalSweeper{interval: time.Duration(h.SweepInterval), stop: make(chan struct{})}
		go s.run()
		return s, nil
	})
	if err != nil {
		return err
	}
	h.sweeperRef = true
	return nil
}

func (h Handler) checkPostZoneUpFront(w http.ResponseWriter, r *http.Request, repl *caddy.Replacer, rl *RateLimit, key string, startTime time.Time) error {
	if rl.MaxEvents == 0 {
		h.recordDeclinedMetrics(startTime, rl.ZoneName, key)
		return h.rateLimitExceeded(w, r, repl, rl.ZoneName, key, time.Duration(rl.Window))
	}

	if h.Distributed != nil {
		if dur := h.distributedCheckOnly(rl, key); dur > 0 {
			h.recordDeclinedMetrics(startTime, rl.ZoneName, key)
			return h.rateLimitExceeded(w, r, repl, rl.ZoneName, key, dur)
		}
		return nil
	}

	limiter, ok := rl.limitersMap.get(key)
	if !ok {
		return nil
	}
	dur, expiredBan := checkLimiter(limiter)
	if expiredBan && h.metrics != nil {
		h.metrics.recordBanExpired(rl.ZoneName)
	}
	if dur > 0 {
		h.recordDeclinedMetrics(startTime, rl.ZoneName, key)
		return h.rateLimitExceeded(w, r, repl, rl.ZoneName, key, dur)
	}
	return nil
}

func (h Handler) enforcePreZone(w http.ResponseWriter, r *http.Request, repl *caddy.Replacer, rl *RateLimit, key string, startTime time.Time) error {
	limiter := rl.limitersMap.getOrInsert(key, rl.MaxEvents, time.Duration(rl.Window))

	if h.Distributed == nil {
		dur, newlyBanned, expiredBan := allowOrBan(limiter, time.Duration(rl.BanDuration))
		if expiredBan && h.metrics != nil {
			h.metrics.recordBanExpired(rl.ZoneName)
		}
		if dur > 0 {
			if newlyBanned {
				h.onBanActivated(r, rl.ZoneName, key, time.Duration(rl.BanDuration))
			}
			h.recordDeclinedMetrics(startTime, rl.ZoneName, key)
			return h.rateLimitExceeded(w, r, repl, rl.ZoneName, key, dur)
		}
	} else {
		if err := h.distributedRateLimiting(w, r, repl, limiter, key, rl.ZoneName, time.Duration(rl.BanDuration)); err != nil {
			if h.metrics != nil {
				if caddyErr, ok := err.(caddyhttp.HandlerError); ok && caddyErr.StatusCode == http.StatusTooManyRequests {
					h.metrics.recordDeclinedRequest(rl.ZoneName, key)
				}
				h.metrics.recordRequestPerKey(rl.ZoneName, key)
				h.metrics.recordProcessTimePerKey(time.Since(startTime), rl.ZoneName, key)
			}
			return err
		}
	}

	if h.metrics != nil {
		h.metrics.updateKeysCount(rl.ZoneName, rl.limitersMap.len())
	}
	return nil
}

func (h Handler) recordPostZones(r *http.Request, postZones []matchedPostZone, status int) {
	for _, pz := range postZones {
		if !pz.rl.statusMatcher.match(status) {
			continue
		}
		limiter := pz.rl.limitersMap.getOrInsert(pz.key, pz.rl.MaxEvents, time.Duration(pz.rl.Window))
		newlyBanned, expiredBan := recordLimiterEvent(limiter, time.Duration(pz.rl.BanDuration))
		if expiredBan && h.metrics != nil {
			h.metrics.recordBanExpired(pz.rl.ZoneName)
		}
		if newlyBanned {
			h.onBanActivated(r, pz.rl.ZoneName, pz.key, time.Duration(pz.rl.BanDuration))
		}
		if h.metrics != nil {
			h.metrics.updateKeysCount(pz.rl.ZoneName, pz.rl.limitersMap.len())
		}
	}
}

func (h Handler) recordAllowedMetrics(startTime time.Time, matchedZone bool, zoneName, key string) {
	if h.metrics == nil {
		return
	}
	if matchedZone {
		h.metrics.recordRequestPerKey(zoneName, key)
		h.metrics.recordProcessTimePerKey(time.Since(startTime), zoneName, key)
	} else {
		h.metrics.recordRequest(false)
		h.metrics.recordProcessTime(time.Since(startTime), false)
	}
}

func (h Handler) recordDeclinedMetrics(startTime time.Time, zoneName, key string) {
	if h.metrics == nil {
		return
	}
	h.metrics.recordDeclinedRequest(zoneName, key)
	h.metrics.recordRequestPerKey(zoneName, key)
	h.metrics.recordProcessTimePerKey(time.Since(startTime), zoneName, key)
}

func (h *Handler) rateLimitExceeded(w http.ResponseWriter, r *http.Request, repl *caddy.Replacer, zoneName, key string, wait time.Duration) error {
	if h.Jitter > 0 {
		wait += time.Duration(h.randomFloatInRange(0, float64(wait)*h.Jitter))
	}

	// Add 0.5 to ceil() instead of round() which FormatFloat() does automatically.
	w.Header().Set("Retry-After", strconv.FormatFloat(wait.Seconds()+0.5, 'f', 0, 64))

	remoteIP := remoteIPFromRequest(r)
	h.logZoneEvent("rate limit exceeded", zoneName, key, remoteIP, zap.Duration("wait", wait))

	if h.events != nil {
		h.events.Emit(h.ctx, "rate_limit_exceeded", map[string]any{
			"zone":      zoneName,
			"wait":      wait,
			"remote_ip": remoteIP,
		})
	}

	repl.Set("http.rate_limit.exceeded.name", zoneName)
	return caddyhttp.Error(http.StatusTooManyRequests, nil)
}

func (h Handler) onBanActivated(r *http.Request, zoneName, key string, banDuration time.Duration) {
	if h.metrics != nil {
		h.metrics.recordBan(zoneName, key)
	}

	remoteIP := remoteIPFromRequest(r)
	h.logZoneEvent("rate limit ban activated", zoneName, key, remoteIP, zap.Duration("ban_duration", banDuration))

	if h.events != nil {
		h.events.Emit(h.ctx, "rate_limit_banned", map[string]any{
			"zone":         zoneName,
			"ban_duration": banDuration,
			"remote_ip":    remoteIP,
		})
	}
}

func (h Handler) logZoneEvent(msg, zoneName, key, remoteIP string, field zap.Field) {
	if h.logger == nil {
		return
	}
	logger := h.logger.With(
		zap.String("zone", zoneName),
		field,
		zap.String("remote_ip", remoteIP),
	)
	if h.LogKey {
		logger = logger.With(zap.String("key", key))
	}
	logger.Info(msg)
}

func remoteIPFromRequest(r *http.Request) string {
	remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return remoteIP
}

func (h Handler) randomFloatInRange(min, max float64) float64 {
	if h.Jitter <= 0 {
		return 0
	}
	return min + rand.Float64()*(max-min)
}

// applyNetworkPrefix masks an IP address key to a network prefix if the
// corresponding prefix length is configured. If the key is not a valid IP
// address, or the prefix length for that IP version is 0 (unconfigured),
// the key is returned unchanged.
func applyNetworkPrefix(key string, ipv4Prefix, ipv6Prefix int) string {
	if ipv4Prefix == 0 && ipv6Prefix == 0 {
		return key
	}

	ip := net.ParseIP(key)
	if ip == nil {
		return key
	}

	var prefixLen, maxBits int
	if ip.To4() != nil {
		if ipv4Prefix == 0 {
			return key
		}
		prefixLen = ipv4Prefix
		maxBits = 32
	} else {
		if ipv6Prefix == 0 {
			return key
		}
		prefixLen = ipv6Prefix
		maxBits = 128
	}

	mask := net.CIDRMask(prefixLen, maxBits)
	network := net.IPNet{IP: ip.Mask(mask), Mask: mask}
	return network.String()
}

// rateLimits persists RL zones through config changes.
var rateLimits = caddy.NewUsagePool()

// Interface guards
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
