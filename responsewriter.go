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

// This file implements a non-buffering http.ResponseWriter wrapper that captures
// final HTTP status codes (including caddyhttp.HandlerError returns) while
// transparently preserving streaming and connection-upgrade interfaces.
package caddyrl

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

const maxInformationalStatus = 199

// statusCaptureWriter wraps an http.ResponseWriter to observe the final HTTP
// status code without buffering the body, while preserving standard streaming
// and connection-upgrade interfaces (http.Flusher, http.Hijacker, http.Pusher,
// io.ReaderFrom, and http.ResponseController unwrapping).
type statusCaptureWriter struct {
	w           http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

func newStatusCaptureWriter(w http.ResponseWriter) *statusCaptureWriter {
	return &statusCaptureWriter{w: w}
}

func (scw *statusCaptureWriter) Header() http.Header {
	return scw.w.Header()
}

func (scw *statusCaptureWriter) WriteHeader(code int) {
	if !scw.wroteHeader {
		// 1xx informational responses (except 101 Switching Protocols) are not final.
		if code < minHTTPStatus || code > maxInformationalStatus || code == http.StatusSwitchingProtocols {
			scw.statusCode = code
			scw.wroteHeader = true
		}
	}
	scw.w.WriteHeader(code)
}

func (scw *statusCaptureWriter) Write(b []byte) (int, error) {
	if !scw.wroteHeader {
		scw.statusCode = http.StatusOK
		scw.wroteHeader = true
	}
	return scw.w.Write(b)
}

func (scw *statusCaptureWriter) ReadFrom(r io.Reader) (int64, error) {
	if !scw.wroteHeader {
		scw.statusCode = http.StatusOK
		scw.wroteHeader = true
	}
	if rf, ok := scw.w.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(scw.w, r)
}

// Unwrap returns the underlying http.ResponseWriter for http.ResponseController.
func (scw *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return scw.w
}

// Flush implements http.Flusher.
func (scw *statusCaptureWriter) Flush() {
	_ = http.NewResponseController(scw.w).Flush()
}

// FlushError supports http.ResponseController.Flush without masking errors.
func (scw *statusCaptureWriter) FlushError() error {
	return http.NewResponseController(scw.w).Flush()
}

// Hijack implements http.Hijacker for WebSocket and protocol upgrades.
func (scw *statusCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(scw.w).Hijack()
}

// Push implements http.Pusher.
func (scw *statusCaptureWriter) Push(target string, opts *http.PushOptions) error {
	if pusher, ok := scw.w.(http.Pusher); ok {
		return pusher.Push(target, opts)
	}
	return http.ErrNotSupported
}

// resolvedStatus returns the effective HTTP status code produced by the
// downstream handler chain, accounting for both direct ResponseWriter writes
// and returned caddyhttp.HandlerError values.
func (scw *statusCaptureWriter) resolvedStatus(err error) int {
	if scw.wroteHeader {
		return scw.statusCode
	}
	if err != nil {
		var handlerErr caddyhttp.HandlerError
		if errors.As(err, &handlerErr) && handlerErr.StatusCode > 0 {
			return handlerErr.StatusCode
		}
		return http.StatusInternalServerError
	}
	return http.StatusOK
}

// Interface guards
var (
	_ http.ResponseWriter = (*statusCaptureWriter)(nil)
	_ http.Flusher        = (*statusCaptureWriter)(nil)
	_ http.Hijacker       = (*statusCaptureWriter)(nil)
	_ http.Pusher         = (*statusCaptureWriter)(nil)
	_ io.ReaderFrom       = (*statusCaptureWriter)(nil)
)
