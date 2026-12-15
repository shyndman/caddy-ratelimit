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

// Package caddyrl implements HTTP rate limiting for Caddy.
// This file parses and evaluates HTTP response status code filters (exact codes
// and inclusive ranges) for post-handler rate limit zones.
package caddyrl

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	minHTTPStatus = 100
	maxHTTPStatus = 599
)

// statusRange represents an inclusive HTTP status code range [min, max].
// An exact status code is represented with min == max.
type statusRange struct {
	min int
	max int
}

// statusMatcher matches HTTP response status codes against configured exact
// codes and inclusive ranges.
type statusMatcher struct {
	ranges []statusRange
}

// parseStatusMatcher parses status specifications such as "401" or "400-499".
func parseStatusMatcher(specs []string) (statusMatcher, error) {
	if len(specs) == 0 {
		return statusMatcher{}, nil
	}

	ranges := make([]statusRange, 0, len(specs))
	for _, raw := range specs {
		r, err := parseStatusSpec(raw)
		if err != nil {
			return statusMatcher{}, err
		}
		ranges = append(ranges, r)
	}

	return statusMatcher{ranges: ranges}, nil
}

func (m statusMatcher) enabled() bool {
	return len(m.ranges) > 0
}

func (m statusMatcher) match(code int) bool {
	for _, r := range m.ranges {
		if code >= r.min && code <= r.max {
			return true
		}
	}
	return false
}

func parseStatusSpec(raw string) (statusRange, error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return statusRange{}, fmt.Errorf("empty status code specification")
	}

	if loStr, hiStr, isRange := strings.Cut(spec, "-"); isRange {
		lo, err := parseHTTPStatusCode(loStr)
		if err != nil {
			return statusRange{}, fmt.Errorf("invalid status range %q: %w", raw, err)
		}
		hi, err := parseHTTPStatusCode(hiStr)
		if err != nil {
			return statusRange{}, fmt.Errorf("invalid status range %q: %w", raw, err)
		}
		if lo > hi {
			return statusRange{}, fmt.Errorf("invalid status range %q: start %d is greater than end %d", raw, lo, hi)
		}
		return statusRange{min: lo, max: hi}, nil
	}

	code, err := parseHTTPStatusCode(spec)
	if err != nil {
		return statusRange{}, fmt.Errorf("invalid status code %q: %w", raw, err)
	}
	return statusRange{min: code, max: code}, nil
}

func parseHTTPStatusCode(s string) (int, error) {
	code, err := strconv.Atoi(s)
	if err != nil || code < minHTTPStatus || code > maxHTTPStatus {
		return 0, fmt.Errorf("must be an HTTP status code between %d and %d", minHTTPStatus, maxHTTPStatus)
	}
	return code, nil
}
