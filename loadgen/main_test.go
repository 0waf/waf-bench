package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func decodeResult(t *testing.T, out []byte) result {
	t.Helper()
	var res result
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("decode result JSON: %v\n%s", err, out)
	}
	return res
}

func TestPercentileNearestRank(t *testing.T) {
	t.Parallel()
	latencies := make([]int64, 0, 100)
	for i := int64(1); i <= 100; i++ {
		latencies = append(latencies, i*1_000_000)
	}
	stats := summarizeLatencies(latencies)
	if stats.P50MS != 50 || stats.P95MS != 95 || stats.P99MS != 99 {
		t.Fatalf(
			"percentiles = p50:%v p95:%v p99:%v, want 50/95/99",
			stats.P50MS,
			stats.P95MS,
			stats.P99MS,
		)
	}
	if stats.MeanMS != 50.5 || stats.MinMS != 1 || stats.MaxMS != 100 {
		t.Fatalf("mean/min/max = %+v, want 50.5/1/100", stats)
	}
	if got := summarizeLatencies(nil); got != (latencyStats{}) {
		t.Fatalf("empty latency stats = %+v, want zero value", got)
	}
	if got := percentileMS([]int64{1_000_000, 2_000_000, 3_000_000, 4_000_000}, 95); got != 4 {
		t.Fatalf("p95 of 4 samples = %v, want 4", got)
	}
}

func TestLoadgenKeepAliveConcurrencyAndBodyText(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	connections := make(map[string]struct{})
	var bodyBytesSeen int64
	var methodSeen atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			return
		}
		if len(body) > 0 {
			atomic.StoreInt64(&bodyBytesSeen, int64(len(body)))
		}
		if got := r.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
			t.Errorf("Content-Type = %q, want application/x-www-form-urlencoded", got)
		}
		methodSeen.Store(r.Method)
		mu.Lock()
		connections[r.RemoteAddr] = struct{}{}
		mu.Unlock()
		w.Header().Set("Content-Length", "12")
		_, _ = w.Write([]byte("upstream-ok\n"))
	}))
	defer server.Close()

	var out, errOut bytes.Buffer
	interrupted, err := runWithContext(context.Background(), []string{
		"-name", "keepalive-test",
		"-url", server.URL + "/allow",
		"-method", "POST",
		"-body-text", "abc123",
		"-header", "Content-Type: application/x-www-form-urlencoded",
		"-requests", "40",
		"-concurrency", "2",
		"-timeout", "5s",
	}, &out, &errOut)
	if err != nil {
		t.Fatalf("runWithContext: %v (stderr=%s)", err, errOut.String())
	}
	if interrupted {
		t.Fatal("unexpected interrupted result")
	}
	res := decodeResult(t, out.Bytes())
	if res.Name != "keepalive-test" || res.Concurrency != 2 {
		t.Fatalf("unexpected result metadata: %+v", res)
	}
	if res.TotalRequests != 40 || res.CompletedRequests != 40 || res.ErrorCount != 0 {
		t.Fatalf("request counts = %+v", res)
	}
	if res.StatusCounts["200"] != 40 {
		t.Fatalf("status counts = %v, want 40 x 200", res.StatusCounts)
	}
	if res.RequestBodyBytes != 6 || atomic.LoadInt64(&bodyBytesSeen) != 6 {
		t.Fatalf("request body bytes = %d / %d, want 6", res.RequestBodyBytes, bodyBytesSeen)
	}
	if got, _ := methodSeen.Load().(string); got != "POST" {
		t.Fatalf("method = %q, want POST", got)
	}
	if res.LatencyMS.P50MS <= 0 || res.LatencyMS.P99MS < res.LatencyMS.P50MS {
		t.Fatalf("unexpected latency summary: %+v", res.LatencyMS)
	}
	if res.RequestsPerSec <= 0 {
		t.Fatalf("requests_per_sec = %v, want > 0", res.RequestsPerSec)
	}
	mu.Lock()
	connectionCount := len(connections)
	mu.Unlock()
	if connectionCount < 1 || connectionCount > 2 {
		t.Fatalf("connections = %d, want 1..2 reused connections", connectionCount)
	}
}

func TestLoadgenDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()

	var targetHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	var out, errOut bytes.Buffer
	if _, err := runWithContext(context.Background(), []string{
		"-url", server.URL + "/redirect",
		"-requests", "1",
		"-timeout", "5s",
	}, &out, &errOut); err != nil {
		t.Fatalf("runWithContext: %v (stderr=%s)", err, errOut.String())
	}
	res := decodeResult(t, out.Bytes())
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was followed %d times", targetHits.Load())
	}
	if res.StatusCounts["302"] != 1 || res.CompletedRequests != 1 || res.ErrorCount != 0 {
		t.Fatalf("redirect result = %+v", res)
	}
}

func TestLoadgenBodyFile(t *testing.T) {
	t.Parallel()

	var bodyBytesSeen atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			return
		}
		bodyBytesSeen.Store(int64(len(body)))
		w.Header().Set("Content-Length", "12")
		_, _ = w.Write([]byte("upstream-ok\n"))
	}))
	defer server.Close()

	bodyPath := filepath.Join(t.TempDir(), "body.bin")
	payload := bytes.Repeat([]byte("x"), 4096)
	if err := os.WriteFile(bodyPath, payload, 0o600); err != nil {
		t.Fatalf("write body file: %v", err)
	}

	var out, errOut bytes.Buffer
	if _, err := runWithContext(context.Background(), []string{
		"-url", server.URL + "/body/allow",
		"-method", "POST",
		"-body-file", bodyPath,
		"-requests", "3",
		"-timeout", "5s",
	}, &out, &errOut); err != nil {
		t.Fatalf("runWithContext: %v (stderr=%s)", err, errOut.String())
	}
	res := decodeResult(t, out.Bytes())
	if res.RequestBodyBytes != int64(len(payload)) ||
		bodyBytesSeen.Load() != int64(len(payload)) {
		t.Fatalf(
			"body bytes = %d / %d, want %d",
			res.RequestBodyBytes,
			bodyBytesSeen.Load(),
			len(payload),
		)
	}
	if res.CompletedRequests != 3 || res.ErrorCount != 0 || res.StatusCounts["200"] != 3 {
		t.Fatalf("body file result = %+v", res)
	}
}

func TestLoadgenDurationMode(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "12")
		_, _ = w.Write([]byte("upstream-ok\n"))
	}))
	defer server.Close()

	var out, errOut bytes.Buffer
	if _, err := runWithContext(context.Background(), []string{
		"-url", server.URL + "/allow",
		"-duration", "100ms",
		"-concurrency", "2",
		"-timeout", "5s",
	}, &out, &errOut); err != nil {
		t.Fatalf("runWithContext: %v (stderr=%s)", err, errOut.String())
	}
	res := decodeResult(t, out.Bytes())
	if res.TotalRequests == 0 || res.CompletedRequests == 0 {
		t.Fatalf("duration mode made no requests: %+v", res)
	}
	if res.ErrorCount != 0 {
		t.Fatalf("duration mode errors = %+v", res)
	}
	if res.RequestedDurationSec != 0.1 {
		t.Fatalf("requested duration = %v, want 0.1", res.RequestedDurationSec)
	}
	if res.ElapsedSeconds < 0.1 {
		t.Fatalf("elapsed = %v, want >= 0.1", res.ElapsedSeconds)
	}
}

func TestLoadgenBoundedResponseBody(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2048")
		_, _ = w.Write(bytes.Repeat([]byte("x"), 2048))
	}))
	defer server.Close()

	var out, errOut bytes.Buffer
	if _, err := runWithContext(context.Background(), []string{
		"-url", server.URL + "/big",
		"-requests", "1",
		"-timeout", "5s",
		"-max-response-bytes", "1024",
	}, &out, &errOut); err != nil {
		t.Fatalf("runWithContext: %v (stderr=%s)", err, errOut.String())
	}
	res := decodeResult(t, out.Bytes())
	if res.TotalRequests != 1 || res.CompletedRequests != 0 || res.ErrorCount != 1 {
		t.Fatalf("large response result = %+v", res)
	}
	if res.ErrorsByKind["response_too_large"] != 1 {
		t.Fatalf("errors = %v, want response_too_large", res.ErrorsByKind)
	}
}

func TestLoadgenRejectsInvalidOptions(t *testing.T) {
	t.Parallel()

	bodyPath := filepath.Join(t.TempDir(), "body.bin")
	if err := os.WriteFile(bodyPath, []byte("body"), 0o600); err != nil {
		t.Fatalf("write body file: %v", err)
	}

	cases := []struct {
		name string
		args []string
	}{
		{name: "missing url", args: []string{"-requests", "1"}},
		{name: "bad scheme", args: []string{"-url", "ftp://127.0.0.1/", "-requests", "1"}},
		{name: "no limit", args: []string{"-url", "http://127.0.0.1/"}},
		{name: "bad concurrency", args: []string{
			"-url", "http://127.0.0.1/", "-requests", "1", "-concurrency", "0",
		}},
		{name: "both body sources", args: []string{
			"-url", "http://127.0.0.1/", "-requests", "1",
			"-body-text", "x", "-body-file", bodyPath,
		}},
		{name: "zero timeout", args: []string{
			"-url", "http://127.0.0.1/", "-requests", "1", "-timeout", "0s",
		}},
		{name: "zero response limit", args: []string{
			"-url", "http://127.0.0.1/", "-requests", "1",
			"-max-response-bytes", "0",
		}},
		{name: "negative requests", args: []string{
			"-url", "http://127.0.0.1/", "-requests", "-1",
		}},
		{name: "unexpected arg", args: []string{
			"-url", "http://127.0.0.1/", "-requests", "1", "extra",
		}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			if _, err := runWithContext(context.Background(), tc.args, &out, &errOut); err == nil {
				t.Fatalf("runWithContext(%v) succeeded, want error", tc.args)
			}
		})
	}
}

func TestLoadgenTimeoutCountsError(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	defer close(release)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()

	var out, errOut bytes.Buffer
	if _, err := runWithContext(context.Background(), []string{
		"-url", server.URL + "/slow",
		"-requests", "1",
		"-timeout", "50ms",
	}, &out, &errOut); err != nil {
		t.Fatalf("runWithContext: %v (stderr=%s)", err, errOut.String())
	}
	res := decodeResult(t, out.Bytes())
	if res.TotalRequests != 1 || res.CompletedRequests != 0 || res.ErrorCount != 1 {
		t.Fatalf("timeout result = %+v", res)
	}
	if res.ErrorsByKind["timeout"] != 1 {
		t.Fatalf("errors = %v, want timeout", res.ErrorsByKind)
	}
	if res.StatusCounts == nil {
		t.Fatal("status_counts must be an empty object, not null")
	}
}
