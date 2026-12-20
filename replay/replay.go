package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	initialReadBufferSize      = 4 << 10
	maxResponseStatusLineBytes = 8 << 10
	maxResponseHeaderLineBytes = 16 << 10
	maxResponseHeaderBytes     = 64 << 10
	maxResponseHeaderLines     = 256
	maxResponseBodyBytes       = 1 << 20
	maxInterimResponses        = 8
	keepaliveErrorBackoff      = 10 * time.Millisecond
	maxKeepaliveErrorSamples   = 20
)

var (
	errProtocol         = errors.New("http protocol error")
	errResponseTooLarge = errors.New("response too large")
	errLineTooLong      = errors.New("response line too long")
)

type ReplayOptions struct {
	Target      string
	Concurrency int
	Timeout     time.Duration
}

type responseInfo struct {
	Status      int
	ShouldClose bool
	SawBytes    bool
}

type KeepaliveRunSummary struct {
	Run                      int            `json:"run"`
	Warmup                   bool           `json:"warmup"`
	RequestedDurationSeconds float64        `json:"requested_duration_seconds"`
	Concurrency              int            `json:"concurrency"`
	Attempted                int            `json:"attempted"`
	Completed                int            `json:"completed"`
	Errors                   int            `json:"errors"`
	TimeoutCount             int            `json:"timeout_count"`
	HitClientTimeout         bool           `json:"hit_client_timeout"`
	ElapsedSeconds           float64        `json:"elapsed_seconds"`
	RequestsPerSec           float64        `json:"requests_per_sec"`
	AttemptsPerSec           float64        `json:"attempts_per_sec"`
	ConnectionsOpened        int64          `json:"connections_opened"`
	StatusCounts             map[string]int `json:"status_counts"`
	WAFBlockCount            int            `json:"waf_block_count"`
	NonBlockValidCount       int            `json:"non_block_valid_count"`
	ErrorsByKind             map[string]int `json:"errors_by_kind"`
	ErrorSamples             []ErrorSample  `json:"error_samples,omitempty"`
	LatencyMS                LatencyStats   `json:"latency_ms"`
}

func protocolErrorf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errProtocol, fmt.Sprintf(format, args...))
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func sanitizeErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	text := strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t':
			return ' '
		default:
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}
	}, err.Error())
	text = strings.TrimSpace(text)
	if len(text) > 240 {
		text = text[:240] + "..."
	}
	return text
}

func readLineLimited(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		if len(line)+len(fragment) > limit {
			return nil, errLineTooLong
		}
		line = append(line, fragment...)
		if err == nil {
			if len(line) > 0 && line[len(line)-1] == '\n' {
				line = line[:len(line)-1]
			}
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			return line, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(line) == 0 {
				return nil, io.EOF
			}
			return line, io.ErrUnexpectedEOF
		}
		if len(line) == 0 {
			return nil, err
		}
		return line, err
	}
}

func parseStatusLine(line []byte) (string, int, error) {
	space := bytes.IndexByte(line, ' ')
	if space <= 0 {
		return "", 0, protocolErrorf("invalid HTTP status line")
	}
	version := line[:space]
	if !bytes.HasPrefix(version, []byte("HTTP/")) || len(version) < 8 {
		return "", 0, protocolErrorf("invalid HTTP response version")
	}
	for _, b := range version[5:] {
		if (b < '0' || b > '9') && b != '.' {
			return "", 0, protocolErrorf("invalid HTTP response version")
		}
	}
	rest := bytes.TrimLeft(line[space+1:], " ")
	if len(rest) < 3 {
		return "", 0, protocolErrorf("missing HTTP status code")
	}
	for i := 0; i < 3; i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return "", 0, protocolErrorf("invalid HTTP status code")
		}
	}
	if len(rest) > 3 && rest[3] != ' ' {
		return "", 0, protocolErrorf("invalid HTTP status code delimiter")
	}
	status := int(rest[0]-'0')*100 + int(rest[1]-'0')*10 + int(rest[2]-'0')
	if status < 100 || status > 599 {
		return "", 0, protocolErrorf("HTTP status code out of range")
	}
	return string(version), status, nil
}

func splitHeaderTokens(value string) []string {
	var tokens []string
	for _, part := range strings.Split(value, ",") {
		token := strings.ToLower(strings.TrimSpace(part))
		if token != "" {
			tokens = append(tokens, token)
		}
	}
	return tokens
}

func discardN(reader *bufio.Reader, remaining int64) error {
	var buffer [32 * 1024]byte
	for remaining > 0 {
		chunk := int64(len(buffer))
		if remaining < chunk {
			chunk = remaining
		}
		read, err := io.ReadFull(reader, buffer[:chunk])
		remaining -= int64(read)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

func discardUntilEOF(reader *bufio.Reader, maxBytes int64) error {
	var buffer [32 * 1024]byte
	var total int64
	for {
		read, err := reader.Read(buffer[:])
		total += int64(read)
		if total > maxBytes {
			return errResponseTooLarge
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func discardChunked(reader *bufio.Reader, maxBytes int64) error {
	var total int64
	for {
		line, err := readLineLimited(reader, 8<<10)
		if err != nil {
			return err
		}
		sizeText := line
		if semicolon := bytes.IndexByte(sizeText, ';'); semicolon >= 0 {
			sizeText = sizeText[:semicolon]
		}
		sizeText = bytes.TrimSpace(sizeText)
		if len(sizeText) == 0 {
			return protocolErrorf("empty chunk size")
		}
		for _, b := range sizeText {
			if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
				return protocolErrorf("invalid chunk size")
			}
		}
		size, err := strconv.ParseUint(string(sizeText), 16, 64)
		if err != nil || size > uint64(maxBytes) {
			return protocolErrorf("invalid or oversized chunk size")
		}
		if size == 0 {
			for trailers := 0; trailers < 256; trailers++ {
				trailer, err := readLineLimited(reader, 8<<10)
				if err != nil {
					return err
				}
				if len(trailer) == 0 {
					return nil
				}
			}
			return protocolErrorf("too many chunk trailers")
		}
		if int64(size) > maxBytes-total {
			return errResponseTooLarge
		}
		total += int64(size)
		if err := discardN(reader, int64(size)); err != nil {
			return err
		}
		terminator, err := readLineLimited(reader, 8)
		if err != nil {
			return err
		}
		if len(terminator) != 0 {
			return protocolErrorf("invalid chunk terminator")
		}
	}
}

func readHTTPResponse(
	reader *bufio.Reader,
	method string,
	maxBody int64,
) (responseInfo, error) {
	var info responseInfo
	for interim := 0; ; interim++ {
		line, err := readLineLimited(reader, maxResponseStatusLineBytes)
		if len(line) > 0 || err == nil {
			info.SawBytes = true
		}
		if err != nil {
			return info, err
		}
		version, status, err := parseStatusLine(line)
		if err != nil {
			return info, err
		}

		var (
			totalHeaderBytes  int
			headerCount       int
			connectionTokens  []string
			contentLengths    []string
			transferEncodings []string
		)
		for {
			headerLineBytes, err := readLineLimited(reader, maxResponseHeaderLineBytes)
			if len(headerLineBytes) > 0 || err == nil {
				info.SawBytes = true
			}
			if err != nil {
				return info, err
			}
			headerCount++
			totalHeaderBytes += len(headerLineBytes) + 2
			if headerCount > maxResponseHeaderLines || totalHeaderBytes > maxResponseHeaderBytes {
				return info, protocolErrorf("response headers too large")
			}
			if len(headerLineBytes) == 0 {
				break
			}
			if headerLineBytes[0] == ' ' || headerLineBytes[0] == '\t' {
				return info, protocolErrorf("obsolete folded response header")
			}
			colon := bytes.IndexByte(headerLineBytes, ':')
			if colon <= 0 || !validHeaderName(headerLineBytes[:colon]) {
				return info, protocolErrorf("malformed response header")
			}
			name := strings.ToLower(string(headerLineBytes[:colon]))
			value := strings.Trim(string(headerLineBytes[colon+1:]), " \t")
			switch name {
			case "content-length":
				contentLengths = append(contentLengths, value)
			case "transfer-encoding":
				transferEncodings = append(transferEncodings, value)
			case "connection":
				connectionTokens = append(connectionTokens, splitHeaderTokens(value)...)
			}
		}

		if status >= 100 && status < 200 && status != 101 {
			if interim >= maxInterimResponses {
				return info, protocolErrorf("too many interim responses")
			}
			continue
		}

		connectionSet := make(map[string]bool, len(connectionTokens))
		for _, token := range connectionTokens {
			connectionSet[token] = true
		}
		shouldClose := false
		switch {
		case status == 101:
			shouldClose = true
		case version == "HTTP/1.0":
			shouldClose = !connectionSet["keep-alive"]
		default:
			shouldClose = connectionSet["close"]
		}

		info.Status = status
		info.ShouldClose = shouldClose
		if method == http.MethodHead || status == 204 || status == 304 || status == 101 {
			return info, nil
		}

		if len(transferEncodings) > 0 {
			var tokens []string
			for _, value := range transferEncodings {
				tokens = append(tokens, splitHeaderTokens(value)...)
			}
			if len(tokens) > 0 && tokens[len(tokens)-1] == "chunked" {
				if err := discardChunked(reader, maxBody); err != nil {
					return info, err
				}
				return info, nil
			}
			if shouldClose {
				return info, discardUntilEOF(reader, maxBody)
			}
			return info, protocolErrorf("transfer-encoding without chunked framing")
		}

		if len(contentLengths) > 0 {
			length := int64(-1)
			for _, raw := range contentLengths {
				for _, part := range strings.Split(raw, ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						return info, protocolErrorf("empty content-length")
					}
					for _, c := range part {
						if c < '0' || c > '9' {
							return info, protocolErrorf("invalid content-length")
						}
					}
					value, err := strconv.ParseInt(part, 10, 64)
					if err != nil {
						return info, protocolErrorf("invalid content-length")
					}
					if length >= 0 && value != length {
						return info, protocolErrorf("conflicting content-length")
					}
					length = value
				}
			}
			if length > maxBody {
				return info, errResponseTooLarge
			}
			if length > 0 {
				return info, discardN(reader, length)
			}
			return info, nil
		}

		if !shouldClose {
			return info, protocolErrorf("response has no framing and connection is not closing")
		}
		return info, discardUntilEOF(reader, maxBody)
	}
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := conn.Write(data)
		if written > 0 {
			data = data[written:]
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func classifyError(err error, sawBytes bool) (string, string) {
	if err == nil {
		return "", ""
	}
	detail := sanitizeErrorDetail(err)
	switch {
	case isTimeoutError(err):
		return "timeout", detail
	case errors.Is(err, errResponseTooLarge):
		return "response_too_large", detail
	case errors.Is(err, errProtocol), errors.Is(err, errLineTooLong):
		return "protocol_error", detail
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED):
		return "connection_reset", detail
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused", detail
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected_eof", detail
	case errors.Is(err, io.EOF):
		if sawBytes {
			return "unexpected_eof", "connection closed before the response completed"
		}
		return "eof", "connection closed before any response bytes"
	case errors.Is(err, syscall.EPIPE):
		return "write_error", detail
	default:
		return "io_error", detail
	}
}

func classifyDialError(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	switch {
	case isTimeoutError(err):
		return "timeout", sanitizeErrorDetail(err)
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused", sanitizeErrorDetail(err)
	default:
		return "dial_error", sanitizeErrorDetail(err)
	}
}

func classifyWriteError(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	switch {
	case isTimeoutError(err):
		return "timeout", sanitizeErrorDetail(err)
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED):
		return "connection_reset", sanitizeErrorDetail(err)
	case errors.Is(err, syscall.EPIPE):
		return "write_error", sanitizeErrorDetail(err)
	default:
		return "write_error", sanitizeErrorDetail(err)
	}
}

type runController struct {
	cancel context.CancelFunc
	once   sync.Once
	err    error
}

func (c *runController) fail(err error) {
	c.once.Do(func() {
		c.err = err
		c.cancel()
	})
}

func sleepBrief(ctx context.Context) {
	timer := time.NewTimer(keepaliveErrorBackoff)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

type keepaliveWorkerResult struct {
	attempted         int
	completed         int
	connectionsOpened int64
	statuses          map[int]int
	errors            map[string]int
	errorSamples      []ErrorSample
	latenciesNS       []int64
}

func executeKeepaliveRun(
	ctx context.Context,
	samples []KeepaliveSample,
	opts ReplayOptions,
	duration time.Duration,
) (KeepaliveRunSummary, error) {
	if len(samples) == 0 {
		return KeepaliveRunSummary{}, errors.New("no keep-alive samples selected")
	}
	if duration <= 0 {
		return KeepaliveRunSummary{}, errors.New("keep-alive duration must be positive")
	}

	start := time.Now()
	stopAt := start.Add(duration)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var next atomic.Uint64
	var connectionsOpened atomic.Int64
	results := make([]keepaliveWorkerResult, opts.Concurrency)
	var wg sync.WaitGroup
	wg.Add(opts.Concurrency)

	for workerIndex := 0; workerIndex < opts.Concurrency; workerIndex++ {
		go func(index int) {
			defer wg.Done()
			local := &results[index]
			local.statuses = make(map[int]int)
			local.errors = make(map[string]int)
			var conn net.Conn
			var reader *bufio.Reader
			defer func() {
				if conn != nil {
					_ = conn.Close()
				}
			}()
			dropConn := func() {
				if conn != nil {
					_ = conn.Close()
				}
				conn = nil
				reader = nil
			}
			recordError := func(sampleID, kind, detail string) {
				local.errors[kind]++
				if len(local.errorSamples) < 2 {
					local.errorSamples = append(local.errorSamples, ErrorSample{
						ID:     sampleID,
						Kind:   kind,
						Detail: detail,
					})
				}
			}

			for {
				if runCtx.Err() != nil || !time.Now().Before(stopAt) {
					return
				}
				index := int((next.Add(1) - 1) % uint64(len(samples)))
				sample := samples[index]
				local.attempted++

				if conn == nil {
					dialer := net.Dialer{Timeout: opts.Timeout}
					newConn, err := dialer.DialContext(runCtx, "tcp", opts.Target)
					if err != nil {
						if runCtx.Err() != nil {
							return
						}
						kind, detail := classifyDialError(err)
						recordError(sample.Sample.ID, kind, detail)
						sleepBrief(runCtx)
						continue
					}
					conn = newConn
					reader = bufio.NewReaderSize(conn, initialReadBufferSize)
					connectionsOpened.Add(1)
				}

				requestStart := time.Now()
				if err := conn.SetDeadline(requestStart.Add(opts.Timeout)); err != nil {
					dropConn()
					recordError(sample.Sample.ID, "io_error", sanitizeErrorDetail(err))
					sleepBrief(runCtx)
					continue
				}
				if err := writeAll(conn, sample.Wire); err != nil {
					dropConn()
					if runCtx.Err() != nil {
						return
					}
					kind, detail := classifyWriteError(err)
					recordError(sample.Sample.ID, kind, detail)
					sleepBrief(runCtx)
					continue
				}
				info, err := readHTTPResponse(reader, sample.Method, maxResponseBodyBytes)
				latency := time.Since(requestStart).Nanoseconds()
				if err != nil {
					dropConn()
					if runCtx.Err() != nil {
						return
					}
					kind, detail := classifyError(err, info.SawBytes)
					recordError(sample.Sample.ID, kind, detail)
					sleepBrief(runCtx)
					continue
				}

				local.completed++
				local.statuses[info.Status]++
				local.latenciesNS = append(local.latenciesNS, latency)
				if info.ShouldClose {
					dropConn()
				}
			}
		}(workerIndex)
	}

	wg.Wait()
	elapsed := time.Since(start)
	if ctx.Err() != nil {
		return KeepaliveRunSummary{}, ctx.Err()
	}

	summary := KeepaliveRunSummary{
		RequestedDurationSeconds: duration.Seconds(),
		Concurrency:              opts.Concurrency,
		ElapsedSeconds:           elapsed.Seconds(),
		StatusCounts:             make(map[string]int),
		ErrorsByKind:             make(map[string]int),
		ConnectionsOpened:        connectionsOpened.Load(),
	}
	var latenciesNS []int64
	var allErrorSamples []ErrorSample
	for i := range results {
		local := &results[i]
		summary.Attempted += local.attempted
		summary.Completed += local.completed
		latenciesNS = append(latenciesNS, local.latenciesNS...)
		for status, count := range local.statuses {
			summary.StatusCounts[strconv.Itoa(status)] += count
		}
		for kind, count := range local.errors {
			summary.ErrorsByKind[kind] += count
		}
		allErrorSamples = append(allErrorSamples, local.errorSamples...)
	}
	summary.Errors = summary.Attempted - summary.Completed
	summary.TimeoutCount = summary.ErrorsByKind["timeout"]
	summary.HitClientTimeout = summary.TimeoutCount > 0
	summary.WAFBlockCount = summary.StatusCounts["403"]
	summary.NonBlockValidCount = summary.Completed - summary.WAFBlockCount
	if summary.ElapsedSeconds > 0 {
		summary.RequestsPerSec = float64(summary.Completed) / summary.ElapsedSeconds
		summary.AttemptsPerSec = float64(summary.Attempted) / summary.ElapsedSeconds
	}
	summary.LatencyMS = summarizeLatencies(latenciesNS)

	sort.Slice(allErrorSamples, func(i, j int) bool {
		if allErrorSamples[i].ID != allErrorSamples[j].ID {
			return allErrorSamples[i].ID < allErrorSamples[j].ID
		}
		if allErrorSamples[i].Kind != allErrorSamples[j].Kind {
			return allErrorSamples[i].Kind < allErrorSamples[j].Kind
		}
		return allErrorSamples[i].Detail < allErrorSamples[j].Detail
	})
	if len(allErrorSamples) > maxKeepaliveErrorSamples {
		allErrorSamples = allErrorSamples[:maxKeepaliveErrorSamples]
	}
	summary.ErrorSamples = allErrorSamples
	return summary, nil
}
