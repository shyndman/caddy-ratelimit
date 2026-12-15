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
	// RateLimits contains the definitions of the rate limit zones, keyed by name.
	// The name **MUST** be globally unique across all other instances of this handler.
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
	enableMetrics := httpApp.Metrics != nil
	h.metrics = newMetricsCollector(enableMetrics, app)

	// Register metrics with Caddy's internal metrics registry
	if h.DisableMetrics {
		h.metrics.enabled = false
	} else if !h.metrics.enabled {
		// global metrics are not enabled
	} else if registry := ctx.GetMetricsRegistry(); registry != nil {
		if err := registerMetrics(registry); err != nil {
			h.logger.Warn("failed to register rate limit metrics", zap.Error(err))
			h.metrics.enabled = false
		} else {
			h.logger.Info("rate limit metrics enabled")
		}
	} else {
		h.logger.Warn("metrics registry not available, disabling metrics")
		h.metrics.enabled = false
	}

	eventsAppIface, err := ctx.App("events")
	if err != nil {
		return fmt.Errorf("getting events app: %v", err)
	}
	h.events = eventsAppIface.(*caddyevents.App)

	// Only initialize storage when distributed rate limiting is configured,
	// since storage is only used for cross-instance state sync.
	if h.Distributed != nil {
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

		// TODO: maybe choose defaults intelligently based on window durations?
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

		// gather distributed RL states right away so we can properly adjust
		// our rate limiting decisions to account for other instances
		err = h.syncDistributedRead(ctx)
		if err != nil {
			h.logger.Error("gathering initial rate limiter states", zap.Error(err))
		}

		// keep RL state synced
		go h.syncDistributed(ctx)
	}

	// provision each rate limit and put them in a slice so the order
	// defined in the configuration is preserved
	for _, rl := range h.RateLimits {
		if rl.ZoneName == "" {
			return fmt.Errorf("zone_name is empty or missing")
		}
		err := rl.provision(ctx, rl.ZoneName)
		if err != nil {
			return fmt.Errorf("setting up rate limit %s: %v", rl.ZoneName, err)
		}
		rl.limitersMap.metricsEnabled.Store(h.metrics.enabled)
		h.rateLimits = append(h.rateLimits, rl)

		// Record configuration metrics
		h.metrics.recordConfig(rl.ZoneName, rl.MaxEvents, time.Duration(rl.Window), rl.IPv4Prefix, rl.IPv6Prefix)
	}

	if h.Jitter < 0 {
		return fmt.Errorf("jitter must be at least zero")
	}

	// Use a single global sweep goroutine shared across all handler instances,
	// since sweep iterates the global rateLimits pool anyway. Take the
	// reference as the last step so a failed Provision never strands one.
	if h.SweepInterval == 0 {
		h.SweepInterval = caddy.Duration(1 * time.Minute)
	}
	return h.startSweeper()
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

type matchedPostZone struct {
	rl  *RateLimit
	key string
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	startTime := time.Now()
	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)

	var matchedZone bool
	var lastZoneName, lastKey string
	var postZones []matchedPostZone

	// iterate the slice, not the map, so the order is deterministic
	for _, rl := range h.rateLimits {
		// ignore rate limit if request doesn't qualify
		{
			matched, err := rl.matcherSets.AnyMatchWithError(r)
			if err != nil {
				return err
			}
			if !matched {
				continue
			}
		}

		matchedZone = true
		lastZoneName = rl.ZoneName

		// make key for the individual rate limiter in this zone
		key := repl.ReplaceAll(rl.Key, "")
		key = applyNetworkPrefix(key, rl.IPv4Prefix, rl.IPv6Prefix)
		lastKey = key

		if rl.isPostHandler() {
			// Up-front enforcement without inserting an entry for benign traffic.
			if rl.MaxEvents == 0 {
				h.recordDeclinedMetrics(startTime, rl.ZoneName, key)
				return h.rateLimitExceeded(w, r, repl, rl.ZoneName, key, time.Duration(rl.Window))
			}
			if limiter, ok := rl.limitersMap.get(key); ok {
				if dur, _ := checkLimiter(limiter); dur > 0 {
					h.recordDeclinedMetrics(startTime, rl.ZoneName, key)
					return h.rateLimitExceeded(w, r, repl, rl.ZoneName, key, dur)
				}
			}
			postZones = append(postZones, matchedPostZone{rl: rl, key: key})
			continue
		}

		limiter := rl.limitersMap.getOrInsert(key, rl.MaxEvents, time.Duration(rl.Window))

		if h.Distributed == nil {
			// internal rate limiter only
			if dur, newlyBanned, _ := allowOrBan(limiter, time.Duration(rl.BanDuration)); dur > 0 {
				if newlyBanned {
					h.onBanActivated(r, rl.ZoneName, key, time.Duration(rl.BanDuration))
				}
				h.recordDeclinedMetrics(startTime, rl.ZoneName, key)
				return h.rateLimitExceeded(w, r, repl, rl.ZoneName, key, dur)
			}
		} else {
			// distributed rate limiting; add last known state of other instances
			if err := h.distributedRateLimiting(w, r, repl, limiter, key, rl.ZoneName, time.Duration(rl.BanDuration)); err != nil {
				// Record metrics for declined request if it was a rate limit error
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

		// Update keys count for this zone
		if h.metrics != nil {
			h.metrics.updateKeysCount(rl.ZoneName, rl.limitersMap.len())
		}
	}

	// Record request and processing-time metrics before invoking next.ServeHTTP
	// so streaming or long-lived upgraded connections don't skew process_time_seconds.
	if h.metrics != nil {
		if matchedZone {
			h.metrics.recordRequestPerKey(lastZoneName, lastKey)
			h.metrics.recordProcessTimePerKey(time.Since(startTime), lastZoneName, lastKey)
		} else {
			h.metrics.recordRequest(false)
			h.metrics.recordProcessTime(time.Since(startTime), false)
		}
	}

	// Zero response-wrapping overhead when no post-handler zone applies.
	if len(postZones) == 0 {
		return next.ServeHTTP(w, r)
	}

	scw := newStatusCaptureWriter(w)
	err := next.ServeHTTP(scw, r)
	status := scw.resolvedStatus(err)

	for _, pz := range postZones {
		if !pz.rl.statusMatcher.match(status) {
			continue
		}
		limiter := pz.rl.limitersMap.getOrInsert(pz.key, pz.rl.MaxEvents, time.Duration(pz.rl.Window))
		if recordLimiterEvent(limiter, time.Duration(pz.rl.BanDuration)) {
			h.onBanActivated(r, pz.rl.ZoneName, pz.key, time.Duration(pz.rl.BanDuration))
		}
		if h.metrics != nil {
			h.metrics.updateKeysCount(pz.rl.ZoneName, pz.rl.limitersMap.len())
		}
	}

	return err
}

func (h Handler) recordDeclinedMetrics(startTime time.Time, zoneName, key string) {
	if h.metrics == nil {
		return
	}
	h.metrics.recordDeclinedRequest(zoneName, key)
	h.metrics.recordRequestPerKey(zoneName, key)
	h.metrics.recordProcessTimePerKey(time.Since(startTime), zoneName, key)
}

func (h Handler) onBanActivated(r *http.Request, zoneName, key string, banDuration time.Duration) {
	if h.metrics != nil {
		h.metrics.recordBan(zoneName, key)
	}

	remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteIP = r.RemoteAddr
	}

	if h.logger != nil {
		logger := h.logger.With(
			zap.String("zone", zoneName),
			zap.Duration("ban_duration", banDuration),
			zap.String("remote_ip", remoteIP),
		)
		if h.LogKey {
			logger = logger.With(zap.String("key", key))
		}
		logger.Info("rate limit ban activated")
	}

	if h.events != nil {
		h.events.Emit(h.ctx, "rate_limit_banned", map[string]any{
			"zone":         zoneName,
			"ban_duration": banDuration,
			"remote_ip":    remoteIP,
		})
	}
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

func (h *Handler) rateLimitExceeded(w http.ResponseWriter, r *http.Request, repl *caddy.Replacer, zoneName string, key string, wait time.Duration) error {
	// add jitter, if configured
	if h.Jitter > 0 {
		jitter := h.randomFloatInRange(0, float64(wait)*h.Jitter)
		wait += time.Duration(jitter)
	}

	// add 0.5 to ceil() instead of round() which FormatFloat() does automatically
	w.Header().Set("Retry-After", strconv.FormatFloat(wait.Seconds()+0.5, 'f', 0, 64))

	// emit log about exceeding rate limit (see #37)
	remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteIP = r.RemoteAddr // assume there was no port, I guess
	}

	// Create logger with common fields
	if h.logger != nil {
		logger := h.logger.With(
			zap.String("zone", zoneName),
			zap.Duration("wait", wait),
			zap.String("remote_ip", remoteIP),
		)

		// Conditionally add the key field
		if h.LogKey {
			logger = logger.With(zap.String("key", key))
		}

		// Log the rate limit exceeded message
		logger.Info("rate limit exceeded")
	}

	// also emit event so user can configure custom responses to rate limit violations
	if h.events != nil {
		h.events.Emit(h.ctx, "rate_limit_exceeded", map[string]any{
			"zone":      zoneName,
			"wait":      wait,
			"remote_ip": remoteIP,
		})
	}

	// make some information about this rate limit available
	repl.Set("http.rate_limit.exceeded.name", zoneName)

	return caddyhttp.Error(http.StatusTooManyRequests, nil)
}

// Cleanup cleans up the handler.
func (h *Handler) Cleanup() error {
	// remove only zones that were provisioned by this handler so LoadOrStore/Delete stay balanced
	for _, rl := range h.rateLimits {
		rateLimits.Delete(rl.ZoneName)
	}
	h.rateLimits = nil
	// release this handler's reference on the shared sweeper; the gate keeps
	// Provision/Cleanup balanced (negative UsagePool refcounts panic)
	if h.sweeperRef {
		h.sweeperRef = false
		_, _ = sweepers.Delete(sweeperPoolKey)
	}
	return nil
}

func (h Handler) randomFloatInRange(min, max float64) float64 {
	if h.Jitter <= 0 {
		return 0
	}
	return min + rand.Float64()*(max-min)
}

const sweeperPoolKey = "sweeper"

// sweepers holds the single global sweeper, refcounted by live handlers via
// caddy.UsagePool: reloads overlap (new config provisions before the old one
// cleans up), so refs never hit 0 across a reload and the goroutine survives.
// The old ctx-bound implementation died on every reload, leaving every other
// config epoch with NO eviction at all. NOTE: do not put the sweeper in the
// rateLimits pool — its Range type-asserts *rateLimitersMap.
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

// rateLimits persists RL zones through config changes.
var rateLimits = caddy.NewUsagePool()

// Interface guards
var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
