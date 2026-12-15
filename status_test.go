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
	if len(sm) == 0 {
		t.Fatal("expected matcher to be non-empty")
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
	if len(empty) != 0 {
		t.Fatal("expected empty matcher to have length 0")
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

func wrapCapture(w http.ResponseWriter) *statusCaptureWriter {
	return &statusCaptureWriter{ResponseWriterWrapper: caddyhttp.ResponseWriterWrapper{ResponseWriter: w}}
}

func TestStatusCaptureWriterPassthrough(t *testing.T) {
	t.Run("Flusher_Hijacker_ReaderFrom", func(t *testing.T) {
		base := newFullFeatureResponseWriter()
		scw := wrapCapture(base)

		scw.Flush()
		if base.flushed != 1 {
			t.Fatalf("expected 1 flush via direct interface, got %d", base.flushed)
		}
		if err := http.NewResponseController(scw).Flush(); err != nil {
			t.Fatalf("ResponseController.Flush error: %v", err)
		}
		if base.flushed != 2 {
			t.Fatalf("expected 2 flushes after ResponseController, got %d", base.flushed)
		}

		if _, _, err := scw.Hijack(); err != nil {
			t.Fatalf("direct Hijack error: %v", err)
		}
		if !base.hijacked {
			t.Fatal("expected underlying Hijack to be called")
		}

		base.hijacked = false
		if _, _, err := http.NewResponseController(scw).Hijack(); err != nil {
			t.Fatalf("ResponseController.Hijack error: %v", err)
		}
		if !base.hijacked {
			t.Fatal("expected underlying Hijack via ResponseController")
		}

		// Wrap reader to hide strings.Reader.WriteTo and exercise ReadFrom directly.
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
	})

	t.Run("ResolvedStatus", func(t *testing.T) {
		cases := []struct {
			name   string
			writes []int
			err    error
			want   int
		}{
			{"1xx_then_final", []int{http.StatusContinue, http.StatusUnauthorized}, nil, http.StatusUnauthorized},
			{"103_then_handler_error", []int{http.StatusEarlyHints}, caddyhttp.Error(http.StatusUnauthorized, errors.New("denied")), http.StatusUnauthorized},
			{"101_captured", []int{http.StatusSwitchingProtocols}, nil, http.StatusSwitchingProtocols},
			{"handler_error_only", nil, caddyhttp.Error(http.StatusForbidden, errors.New("denied")), http.StatusForbidden},
			{"plain_error_500", nil, errors.New("boom"), http.StatusInternalServerError},
			{"nil_default_200", nil, nil, http.StatusOK},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				scw := wrapCapture(httptest.NewRecorder())
				for _, code := range tc.writes {
					scw.WriteHeader(code)
				}
				if got := scw.resolvedStatus(tc.err); got != tc.want {
					t.Fatalf("resolvedStatus = %d, want %d", got, tc.want)
				}
			})
		}
	})
}
