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
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestParseStatusMatcher(t *testing.T) {
	sm, err := parseStatusMatcher([]string{"401", "403", "500-504"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !sm.enabled() {
		t.Fatal("expected matcher to be enabled")
	}

	for _, code := range []int{401, 403, 500, 502, 504} {
		if !sm.match(code) {
			t.Errorf("expected status %d to match", code)
		}
	}
	for _, code := range []int{200, 302, 400, 402, 404, 499, 505} {
		if sm.match(code) {
			t.Errorf("expected status %d not to match", code)
		}
	}

	empty, err := parseStatusMatcher(nil)
	if err != nil {
		t.Fatalf("unexpected error for empty specs: %v", err)
	}
	if empty.enabled() {
		t.Fatal("expected empty matcher to be disabled")
	}

	invalidCases := [][]string{
		{""},
		{"abc"},
		{"99"},
		{"600"},
		{"4xx"},
		{"500-400"},
		{"400-600"},
		{"400-450-499"},
	}
	for _, specs := range invalidCases {
		if _, err := parseStatusMatcher(specs); err == nil {
			t.Errorf("expected error for invalid status specs %v, got nil", specs)
		}
	}
}

type fullFeatureResponseWriter struct {
	header       http.Header
	statusWrites []int
	body         bytes.Buffer
	flushed      int
	hijacked     bool
	readFromUsed bool
	pushedTarget string
}

func newFullFeatureResponseWriter() *fullFeatureResponseWriter {
	return &fullFeatureResponseWriter{header: make(http.Header)}
}

func (f *fullFeatureResponseWriter) Header() http.Header { return f.header }
func (f *fullFeatureResponseWriter) WriteHeader(code int) {
	f.statusWrites = append(f.statusWrites, code)
}
func (f *fullFeatureResponseWriter) Write(p []byte) (int, error) {
	return f.body.Write(p)
}
func (f *fullFeatureResponseWriter) Flush() {
	f.flushed++
}
func (f *fullFeatureResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	f.hijacked = true
	return nil, nil, nil
}
func (f *fullFeatureResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	f.readFromUsed = true
	return io.Copy(&f.body, r)
}
func (f *fullFeatureResponseWriter) Push(target string, _ *http.PushOptions) error {
	f.pushedTarget = target
	return nil
}

func TestStatusCaptureWriterPassthrough(t *testing.T) {
	t.Run("Flusher_Hijacker_ReaderFrom_Pusher", func(t *testing.T) {
		base := newFullFeatureResponseWriter()
		scw := newStatusCaptureWriter(base)

		// Direct interface assertion for http.Flusher
		flusher, ok := http.ResponseWriter(scw).(http.Flusher)
		if !ok {
			t.Fatal("statusCaptureWriter must implement http.Flusher")
		}
		flusher.Flush()
		if base.flushed != 1 {
			t.Fatalf("expected 1 flush via direct interface, got %d", base.flushed)
		}

		// http.ResponseController.Flush()
		if err := http.NewResponseController(scw).Flush(); err != nil {
			t.Fatalf("ResponseController.Flush error: %v", err)
		}
		if base.flushed != 2 {
			t.Fatalf("expected 2 flushes after ResponseController, got %d", base.flushed)
		}

		// Direct interface assertion for http.Hijacker
		hijacker, ok := http.ResponseWriter(scw).(http.Hijacker)
		if !ok {
			t.Fatal("statusCaptureWriter must implement http.Hijacker")
		}
		if _, _, err := hijacker.Hijack(); err != nil {
			t.Fatalf("direct Hijack error: %v", err)
		}
		if !base.hijacked {
			t.Fatal("expected underlying Hijack to be called")
		}

		// http.ResponseController.Hijack()
		base.hijacked = false
		if _, _, err := http.NewResponseController(scw).Hijack(); err != nil {
			t.Fatalf("ResponseController.Hijack error: %v", err)
		}
		if !base.hijacked {
			t.Fatal("expected underlying Hijack via ResponseController")
		}

		// io.ReaderFrom passthrough and implicit 200 status (wrap reader to hide strings.Reader.WriteTo)
		n, err := io.Copy(scw, struct{ io.Reader }{strings.NewReader("streamed-body")})
		if err != nil || n != int64(len("streamed-body")) {
			t.Fatalf("io.Copy failed: n=%d err=%v", n, err)
		}
		if !base.readFromUsed {
			t.Fatal("expected underlying io.ReaderFrom to be used")
		}
		if got := scw.resolvedStatus(nil); got != http.StatusOK {
			t.Fatalf("expected implicit status 200 after ReadFrom, got %d", got)
		}

		// http.Pusher passthrough
		if err := scw.Push("/asset.js", nil); err != nil {
			t.Fatalf("Push error: %v", err)
		}
		if base.pushedTarget != "/asset.js" {
			t.Fatalf("expected pushed target /asset.js, got %q", base.pushedTarget)
		}
	})

	t.Run("HijackUnsupportedReturnsErrNotSupported", func(t *testing.T) {
		rec := httptest.NewRecorder()
		scw := newStatusCaptureWriter(rec)
		_, _, err := scw.Hijack()
		if !errors.Is(err, http.ErrNotSupported) {
			t.Fatalf("expected http.ErrNotSupported, got %v", err)
		}
	})

	t.Run("Informational1xxThenFinalStatus", func(t *testing.T) {
		base := newFullFeatureResponseWriter()
		scw := newStatusCaptureWriter(base)
		scw.WriteHeader(http.StatusContinue)
		scw.WriteHeader(http.StatusUnauthorized)
		if got := scw.resolvedStatus(nil); got != http.StatusUnauthorized {
			t.Fatalf("expected final status 401 after 100 Continue, got %d", got)
		}
	})

	t.Run("Informational103ThenHandlerError", func(t *testing.T) {
		base := newFullFeatureResponseWriter()
		scw := newStatusCaptureWriter(base)
		scw.WriteHeader(http.StatusEarlyHints)
		err := caddyhttp.Error(http.StatusUnauthorized, errors.New("denied"))
		if got := scw.resolvedStatus(err); got != http.StatusUnauthorized {
			t.Fatalf("expected 401 from HandlerError after 103 Early Hints, got %d", got)
		}
	})

	t.Run("SwitchingProtocols101Captured", func(t *testing.T) {
		base := newFullFeatureResponseWriter()
		scw := newStatusCaptureWriter(base)
		scw.WriteHeader(http.StatusSwitchingProtocols)
		if got := scw.resolvedStatus(nil); got != http.StatusSwitchingProtocols {
			t.Fatalf("expected status 101, got %d", got)
		}
	})

	t.Run("ResolvedStatusPaths", func(t *testing.T) {
		// HandlerError without WriteHeader
		scw := newStatusCaptureWriter(httptest.NewRecorder())
		err := caddyhttp.Error(http.StatusForbidden, errors.New("denied"))
		if got := scw.resolvedStatus(err); got != http.StatusForbidden {
			t.Fatalf("expected 403 from HandlerError, got %d", got)
		}

		// Plain non-HandlerError error defaults to 500
		scw = newStatusCaptureWriter(httptest.NewRecorder())
		if got := scw.resolvedStatus(errors.New("boom")); got != http.StatusInternalServerError {
			t.Fatalf("expected 500 from plain error, got %d", got)
		}

		// Empty nil return defaults to 200
		scw = newStatusCaptureWriter(httptest.NewRecorder())
		if got := scw.resolvedStatus(nil); got != http.StatusOK {
			t.Fatalf("expected 200 from nil return, got %d", got)
		}
	})
}
