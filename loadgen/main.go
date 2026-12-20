// Command loadgen is a small stdlib-only HTTP/1.1 keep-alive load generator
// used by scripts/bench-performance.py. It reports latency percentiles,
// throughput, errors, and status-code counts as JSON on stdout.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	resultSchemaVersion      = 1
	maxRequestBodyBytes      = 64 << 20
	defaultMaxResponseBytes  = 1 << 20
	defaultUserAgent         = "waf-perf-loadgen/1.0"
	responseReadBufferSize   = 32 * 1024
	maxErrorSamplesPerWorker = 2
	maxErrorSamplesInResult  = 5
)

var errInterrupted = errors.New("interrupted")

type options struct {
	name             string
	target           string
	method           string
	headers          []string
	bodyFile         string
	bodyText         string
	concurrency      int
	duration         time.Duration
	requests         int64
	timeout          time.Duration
	maxResponseBytes int64
}

type latencyStats struct {
	MeanMS float64 `json:"mean"`
	P50MS  float64 `json:"p50"`
	P95MS  float64 `json:"p95"`
	P99MS  float64 `json:"p99"`
	MinMS  float64 `json:"min"`
	MaxMS  float64 `json:"max"`
}

type result struct {
	SchemaVersion        int              `json:"schema_version"`
	Name                 string           `json:"name,omitempty"`
	URL                  string           `json:"url"`
	Method               string           `json:"method"`
	Concurrency          int              `json:"concurrency"`
	RequestBodyBytes     int64            `json:"request_body_bytes"`
	RequestedDurationSec float64          `json:"requested_duration_seconds,omitempty"`
	RequestedRequests    int64            `json:"requested_requests,omitempty"`
	TimeoutSeconds       float64          `json:"timeout_seconds"`
	ElapsedSeconds       float64          `json:"elapsed_seconds"`
	TotalRequests        int64            `json:"total_requests"`
	CompletedRequests    int64            `json:"completed_requests"`
	ErrorCount           int64            `json:"error_count"`
	RequestsPerSec       float64          `json:"requests_per_sec"`
	AttemptsPerSec       float64          `json:"attempts_per_sec"`
	LatencyMS            latencyStats     `json:"latency_ms"`
	StatusCounts         map[string]int64 `json:"status_counts"`
	ErrorsByKind         map[string]int64 `json:"errors_by_kind,omitempty"`
	ErrorSamples         []string         `json:"error_samples,omitempty"`
	ResponseBytesRead    int64            `json:"response_bytes_read"`
	MaxResponseBytes     int64            `json:"max_response_bytes"`
}

type workerResult struct {
	attempted     int64
	completed     int64
	responseBytes int64
	latenciesNS   []int64
	statuses      map[int]int64
	errors        map[string]int64
	errorSamples  []string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if errors.Is(err, errInterrupted) {
			os.Exit(130)
		}
		fmt.Fprintf(os.Stderr, "waf-perf-loadgen: %v\n", err)
		os.Exit(2)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	ctx, stopSignals := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stopSignals()

	interrupted, err := runWithContext(ctx, args, stdout, stderr)
	if err != nil {
		return err
	}
	if interrupted {
		return errInterrupted
	}
	return nil
}

func runWithContext(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
) (bool, error) {
	opts, err := parseOptions(args, stderr)
	if err != nil {
		return false, err
	}
	body, hasBody, err := loadRequestBody(opts)
	if err != nil {
		return false, err
	}
	res, err := execute(ctx, opts, body, hasBody)
	if err != nil {
		return false, err
	}

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		return false, fmt.Errorf("encode result JSON: %w", err)
	}
	return ctx.Err() != nil, nil
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opts options
	fs := flag.NewFlagSet("waf-perf-loadgen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.name, "name", "", "optional scenario label included in JSON output")
	fs.StringVar(&opts.target, "url", "", "target HTTP/HTTPS URL (required)")
	fs.StringVar(&opts.method, "method", http.MethodGet, "HTTP method")
	fs.Func(
		"header",
		"repeatable request header in 'Name: Value' form",
		func(value string) error {
			name, headerValue, ok := strings.Cut(value, ":")
			name = strings.TrimSpace(name)
			if !ok || name == "" {
				return fmt.Errorf(
					"invalid -header %q: expected 'Name: Value'",
					value,
				)
			}
			if strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf(
					"invalid -header %q: newline characters are not allowed",
					value,
				)
			}
			opts.headers = append(
				opts.headers,
				name+": "+strings.TrimSpace(headerValue),
			)
			return nil
		},
	)
	fs.StringVar(&opts.bodyFile, "body-file", "", "path to request body file")
	fs.StringVar(&opts.bodyText, "body-text", "", "inline request body text")
	fs.IntVar(&opts.concurrency, "concurrency", 1, "number of concurrent keep-alive workers")
	fs.DurationVar(&opts.duration, "duration", 0, "run duration (for example 3s); 0 disables the duration limit")
	fs.Int64Var(&opts.requests, "requests", 0, "total request count; 0 disables the request-count limit")
	fs.DurationVar(&opts.timeout, "timeout", 10*time.Second, "per-request timeout")
	fs.Int64Var(
		&opts.maxResponseBytes,
		"max-response-bytes",
		defaultMaxResponseBytes,
		"maximum response body bytes to read and discard per response",
	)
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if opts.target == "" {
		return options{}, errors.New("-url is required")
	}
	parsed, err := url.Parse(opts.target)
	if err != nil {
		return options{}, fmt.Errorf("invalid -url: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return options{}, errors.New("-url must be an absolute http:// or https:// URL")
	}
	if opts.method == "" {
		return options{}, errors.New("-method must not be empty")
	}
	if _, err := http.NewRequest(opts.method, opts.target, nil); err != nil {
		return options{}, fmt.Errorf("invalid -method or -url: %w", err)
	}
	if opts.bodyFile != "" && opts.bodyText != "" {
		return options{}, errors.New("-body-file and -body-text are mutually exclusive")
	}
	if opts.concurrency < 1 || opts.concurrency > 65536 {
		return options{}, errors.New("-concurrency must be between 1 and 65536")
	}
	if opts.duration < 0 || opts.requests < 0 {
		return options{}, errors.New("-duration and -requests must not be negative")
	}
	if opts.duration == 0 && opts.requests == 0 {
		return options{}, errors.New("at least one of -duration or -requests must be greater than zero")
	}
	if opts.timeout <= 0 {
		return options{}, errors.New("-timeout must be greater than zero")
	}
	if opts.maxResponseBytes <= 0 {
		return options{}, errors.New("-max-response-bytes must be greater than zero")
	}
	if opts.maxResponseBytes == math.MaxInt64 {
		opts.maxResponseBytes--
	}
	return opts, nil
}

func loadRequestBody(opts options) ([]byte, bool, error) {
	if opts.bodyFile != "" {
		info, err := os.Stat(opts.bodyFile)
		if err != nil {
			return nil, false, fmt.Errorf("stat -body-file: %w", err)
		}
		if info.IsDir() {
			return nil, false, fmt.Errorf("-body-file is a directory: %s", opts.bodyFile)
		}
		if !info.Mode().IsRegular() {
			return nil, false, fmt.Errorf("-body-file must be a regular file: %s", opts.bodyFile)
		}
		if info.Size() > maxRequestBodyBytes {
			return nil, false, fmt.Errorf(
				"-body-file exceeds %d bytes",
				maxRequestBodyBytes,
			)
		}
		body, err := os.ReadFile(opts.bodyFile)
		if err != nil {
			return nil, false, fmt.Errorf("read -body-file: %w", err)
		}
		if len(body) > maxRequestBodyBytes {
			return nil, false, fmt.Errorf(
				"-body-file exceeds %d bytes",
				maxRequestBodyBytes,
			)
		}
		return body, true, nil
	}
	if opts.bodyText != "" {
		if len(opts.bodyText) > maxRequestBodyBytes {
			return nil, false, fmt.Errorf(
				"-body-text exceeds %d bytes",
				maxRequestBodyBytes,
			)
		}
		return []byte(opts.bodyText), true, nil
	}
	return nil, false, nil
}

func execute(
	ctx context.Context,
	opts options,
	body []byte,
	hasBody bool,
) (result, error) {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   opts.timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        make(map[string]func(string, *tls.Conn) http.RoundTripper),
		MaxIdleConns:        opts.concurrency,
		MaxIdleConnsPerHost: opts.concurrency,
		MaxConnsPerHost:     opts.concurrency,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
		DisableKeepAlives:   false,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			close(stopCh)
		})
	}
	defer stop()

	start := time.Now()
	var timer *time.Timer
	if opts.duration > 0 {
		timer = time.AfterFunc(opts.duration, stop)
		defer timer.Stop()
	}
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-stopCh:
		}
	}()

	var claimed atomic.Int64
	workers := make([]workerResult, opts.concurrency)
	var wg sync.WaitGroup
	wg.Add(opts.concurrency)
	for i := 0; i < opts.concurrency; i++ {
		go func(idx int) {
			defer wg.Done()
			workers[idx] = runWorker(
				ctx,
				opts,
				body,
				hasBody,
				client,
				stopCh,
				&claimed,
			)
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	transport.CloseIdleConnections()

	return aggregateResults(opts, workers, elapsed, int64(len(body))), nil
}

func runWorker(
	ctx context.Context,
	opts options,
	body []byte,
	hasBody bool,
	client *http.Client,
	stopCh <-chan struct{},
	claimed *atomic.Int64,
) workerResult {
	out := workerResult{
		statuses: make(map[int]int64),
		errors:   make(map[string]int64),
	}
	buf := make([]byte, responseReadBufferSize)

	for {
		select {
		case <-stopCh:
			return out
		case <-ctx.Done():
			return out
		default:
		}
		if opts.requests > 0 {
			idx := claimed.Add(1)
			if idx > opts.requests {
				return out
			}
		}

		var reader io.Reader
		if hasBody {
			reader = bytes.NewReader(body)
		}
		attemptCtx, cancel := context.WithTimeout(ctx, opts.timeout)
		req, err := http.NewRequestWithContext(
			attemptCtx,
			opts.method,
			opts.target,
			reader,
		)
		if err != nil {
			cancel()
			out.attempted++
			out.recordError("request_build_error", err)
			continue
		}
		req.Header.Set("User-Agent", defaultUserAgent)
		for _, rawHeader := range opts.headers {
			headerName, headerValue, _ := strings.Cut(rawHeader, ":")
			req.Header.Set(strings.TrimSpace(headerName), strings.TrimSpace(headerValue))
		}

		reqStart := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			cancel()
			out.attempted++
			out.recordError(classifyError(err), err)
			continue
		}
		n, readErr := io.CopyBuffer(
			io.Discard,
			io.LimitReader(resp.Body, opts.maxResponseBytes+1),
			buf,
		)
		closeErr := resp.Body.Close()
		cancel()
		elapsed := time.Since(reqStart)

		out.attempted++
		if readErr != nil || closeErr != nil || n > opts.maxResponseBytes {
			switch {
			case n > opts.maxResponseBytes:
				out.recordError(
					"response_too_large",
					fmt.Errorf(
						"response body exceeds %d bytes",
						opts.maxResponseBytes,
					),
				)
			case readErr != nil:
				out.recordError("response_read_error", readErr)
			default:
				out.recordError("response_close_error", closeErr)
			}
			continue
		}
		out.completed++
		out.responseBytes += n
		out.statuses[resp.StatusCode]++
		out.latenciesNS = append(out.latenciesNS, elapsed.Nanoseconds())
	}
}

func (w *workerResult) recordError(kind string, err error) {
	w.errors[kind]++
	if len(w.errorSamples) >= maxErrorSamplesPerWorker || err == nil {
		return
	}
	w.errorSamples = append(w.errorSamples, truncateString(err.Error(), 240))
}

func classifyError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "unexpected_eof"
	}
	return "transport_error"
}

func aggregateResults(
	opts options,
	workers []workerResult,
	elapsed time.Duration,
	requestBodyBytes int64,
) result {
	var totalAttempted int64
	var totalCompleted int64
	var responseBytes int64
	latencies := make([]int64, 0)
	statuses := make(map[string]int64)
	errorsByKind := make(map[string]int64)
	errorSamples := make([]string, 0)
	seenSamples := make(map[string]struct{})

	for i := range workers {
		worker := &workers[i]
		totalAttempted += worker.attempted
		totalCompleted += worker.completed
		responseBytes += worker.responseBytes
		latencies = append(latencies, worker.latenciesNS...)
		for code, count := range worker.statuses {
			statuses[strconv.Itoa(code)] += count
		}
		for kind, count := range worker.errors {
			errorsByKind[kind] += count
		}
		for _, sample := range worker.errorSamples {
			if len(errorSamples) >= maxErrorSamplesInResult {
				break
			}
			if _, exists := seenSamples[sample]; exists {
				continue
			}
			seenSamples[sample] = struct{}{}
			errorSamples = append(errorSamples, sample)
		}
	}

	sort.Slice(latencies, func(i, j int) bool {
		return latencies[i] < latencies[j]
	})
	elapsedSeconds := elapsed.Seconds()
	res := result{
		SchemaVersion:     resultSchemaVersion,
		Name:              opts.name,
		URL:               opts.target,
		Method:            opts.method,
		Concurrency:       opts.concurrency,
		RequestBodyBytes:  requestBodyBytes,
		RequestedRequests: opts.requests,
		TimeoutSeconds:    opts.timeout.Seconds(),
		ElapsedSeconds:    elapsedSeconds,
		TotalRequests:     totalAttempted,
		CompletedRequests: totalCompleted,
		ErrorCount:        totalAttempted - totalCompleted,
		LatencyMS:         summarizeLatencies(latencies),
		StatusCounts:      statuses,
		ResponseBytesRead: responseBytes,
		MaxResponseBytes:  opts.maxResponseBytes,
	}
	if opts.duration > 0 {
		res.RequestedDurationSec = opts.duration.Seconds()
	}
	if len(errorsByKind) > 0 {
		res.ErrorsByKind = errorsByKind
	}
	if len(errorSamples) > 0 {
		res.ErrorSamples = errorSamples
	}
	if elapsedSeconds > 0 {
		res.RequestsPerSec = float64(totalCompleted) / elapsedSeconds
		res.AttemptsPerSec = float64(totalAttempted) / elapsedSeconds
	}
	return res
}

func summarizeLatencies(latenciesNS []int64) latencyStats {
	if len(latenciesNS) == 0 {
		return latencyStats{}
	}
	var sum float64
	for _, value := range latenciesNS {
		sum += float64(value)
	}
	return latencyStats{
		MeanMS: sum / float64(len(latenciesNS)) / 1e6,
		P50MS:  percentileMS(latenciesNS, 50),
		P95MS:  percentileMS(latenciesNS, 95),
		P99MS:  percentileMS(latenciesNS, 99),
		MinMS:  float64(latenciesNS[0]) / 1e6,
		MaxMS:  float64(latenciesNS[len(latenciesNS)-1]) / 1e6,
	}
}

// percentileMS returns the nearest-rank percentile from sorted latencies in
// nanoseconds, converted to milliseconds.
func percentileMS(sortedNS []int64, percentile float64) float64 {
	if len(sortedNS) == 0 {
		return 0
	}
	rank := int(math.Ceil(percentile/100.0*float64(len(sortedNS)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sortedNS) {
		rank = len(sortedNS) - 1
	}
	return float64(sortedNS[rank]) / 1e6
}

func truncateString(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max] + "..."
}
