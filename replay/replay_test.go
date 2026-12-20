package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type testTCPServer struct {
	listener   net.Listener
	acceptDone chan struct{}
	handlers   sync.WaitGroup
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
}

func startTestTCPServer(t *testing.T, handle func(net.Conn)) *testTCPServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &testTCPServer{
		listener:   listener,
		acceptDone: make(chan struct{}),
		conns:      make(map[net.Conn]struct{}),
	}
	go func() {
		defer close(server.acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.mu.Lock()
			server.conns[conn] = struct{}{}
			server.mu.Unlock()
			server.handlers.Add(1)
			go func(c net.Conn) {
				defer server.handlers.Done()
				defer func() {
					_ = c.Close()
					server.mu.Lock()
					delete(server.conns, c)
					server.mu.Unlock()
				}()
				handle(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-server.acceptDone
		server.mu.Lock()
		for conn := range server.conns {
			_ = conn.Close()
		}
		server.mu.Unlock()
		server.handlers.Wait()
	})
	return server
}

func (s *testTCPServer) addr() string {
	return s.listener.Addr().String()
}

func writeFixedResponse(conn net.Conn, status int, body, connection string) {
	reason := "OK"
	if status == 403 {
		reason = "Forbidden"
	}
	_, _ = fmt.Fprintf(
		conn,
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n%s",
		status, reason, len(body), connection, body,
	)
}

func readFramedRequest(conn net.Conn) ([]byte, error) {
	reader := bufio.NewReaderSize(conn, 16*1024)
	var raw bytes.Buffer
	contentLength := int64(-1)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		raw.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			name := strings.ToLower(strings.TrimSpace(line[:colon]))
			value := strings.TrimSpace(line[colon+1:])
			if name == "content-length" {
				if length, err := strconv.ParseInt(value, 10, 64); err == nil {
					contentLength = length
				}
			}
		}
	}
	if contentLength > 0 {
		body := make([]byte, contentLength)
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil, err
		}
		raw.Write(body)
	}
	return raw.Bytes(), nil
}

func TestReadHTTPResponse(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		raw        string
		method     string
		wantStatus int
		wantClose  bool
	}{
		{
			name:       "content length 200",
			raw:        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
			method:     "GET",
			wantStatus: 200,
		},
		{
			name:       "content length 403",
			raw:        "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope",
			method:     "POST",
			wantStatus: 403,
			wantClose:  true,
		},
		{
			name:       "interim 100 continue",
			raw:        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
			method:     "POST",
			wantStatus: 200,
		},
		{
			name: "chunked with extensions and trailer",
			raw: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" +
				"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n",
			method:     "GET",
			wantStatus: 200,
			wantClose:  true,
		},
		{
			name:       "head has no body",
			raw:        "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n",
			method:     "HEAD",
			wantStatus: 200,
		},
		{
			name:       "204 has no body",
			raw:        "HTTP/1.1 204 No Content\r\nContent-Length: 10\r\n\r\n",
			method:     "GET",
			wantStatus: 204,
		},
		{
			name:       "close delimited",
			raw:        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-delimited-body",
			method:     "GET",
			wantStatus: 200,
			wantClose:  true,
		},
		{
			name:       "http10 close delimited",
			raw:        "HTTP/1.0 200 OK\r\n\r\nold-body",
			method:     "GET",
			wantStatus: 200,
			wantClose:  true,
		},
		{
			name:       "http10 keep alive with content length",
			raw:        "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok",
			method:     "GET",
			wantStatus: 200,
			wantClose:  false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := bufio.NewReaderSize(strings.NewReader(tc.raw), 4096)
			info, err := readHTTPResponse(reader, tc.method, maxResponseBodyBytes)
			if err != nil {
				t.Fatalf("readHTTPResponse: %v", err)
			}
			if info.Status != tc.wantStatus || info.ShouldClose != tc.wantClose || !info.SawBytes {
				t.Fatalf("info = %+v, want status=%d close=%v sawBytes=true", info, tc.wantStatus, tc.wantClose)
			}
		})
	}
}

func TestReadHTTPResponseErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		raw      string
		method   string
		maxBody  int64
		wantKind string
	}{
		{
			name:     "empty",
			raw:      "",
			maxBody:  maxResponseBodyBytes,
			wantKind: "eof",
		},
		{
			name:     "invalid status line",
			raw:      "ICY 200 OK\r\n\r\n",
			maxBody:  maxResponseBodyBytes,
			wantKind: "protocol_error",
		},
		{
			name:     "malformed header",
			raw:      "HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n",
			maxBody:  maxResponseBodyBytes,
			wantKind: "protocol_error",
		},
		{
			name:     "conflicting content lengths",
			raw:      "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
			maxBody:  maxResponseBodyBytes,
			wantKind: "protocol_error",
		},
		{
			name:     "invalid content length",
			raw:      "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
			maxBody:  maxResponseBodyBytes,
			wantKind: "protocol_error",
		},
		{
			name:     "oversized content length",
			raw:      "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
			maxBody:  10,
			wantKind: "response_too_large",
		},
		{
			name:     "truncated body",
			raw:      "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n123",
			maxBody:  maxResponseBodyBytes,
			wantKind: "unexpected_eof",
		},
		{
			name:     "invalid chunk size",
			raw:      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
			maxBody:  maxResponseBodyBytes,
			wantKind: "protocol_error",
		},
		{
			name:     "missing framing keepalive",
			raw:      "HTTP/1.1 200 OK\r\n\r\nbody",
			maxBody:  maxResponseBodyBytes,
			wantKind: "protocol_error",
		},
		{
			name:     "header termination EOF",
			raw:      "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n",
			maxBody:  maxResponseBodyBytes,
			wantKind: "unexpected_eof",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := bufio.NewReaderSize(strings.NewReader(tc.raw), 4096)
			info, err := readHTTPResponse(reader, tc.method, tc.maxBody)
			if err == nil {
				t.Fatalf("readHTTPResponse succeeded with %+v, want error", info)
			}
			kind, _ := classifyError(err, info.SawBytes)
			if kind != tc.wantKind {
				t.Fatalf("error kind = %q (%v), want %q", kind, err, tc.wantKind)
			}
		})
	}
}

func TestClassifyErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		err      error
		sawBytes bool
		want     string
	}{
		{name: "nil", err: nil, want: ""},
		{name: "deadline", err: os.ErrDeadlineExceeded, want: "timeout"},
		{name: "context deadline", err: context.DeadlineExceeded, want: "timeout"},
		{name: "reset", err: fmt.Errorf("wrapped: %w", syscall.ECONNRESET), want: "connection_reset"},
		{name: "refused", err: syscall.ECONNREFUSED, want: "connection_refused"},
		{name: "too large", err: errResponseTooLarge, want: "response_too_large"},
		{name: "protocol", err: protocolErrorf("bad"), want: "protocol_error"},
		{name: "line too long", err: errLineTooLong, want: "protocol_error"},
		{name: "unexpected eof", err: io.ErrUnexpectedEOF, want: "unexpected_eof"},
		{name: "eof no bytes", err: io.EOF, sawBytes: false, want: "eof"},
		{name: "eof with bytes", err: io.EOF, sawBytes: true, want: "unexpected_eof"},
		{name: "broken pipe", err: syscall.EPIPE, want: "write_error"},
		{name: "other", err: errors.New("misc"), want: "io_error"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, _ := classifyError(tc.err, tc.sawBytes)
			if got != tc.want {
				t.Fatalf("classifyError(%v, %v) = %q, want %q", tc.err, tc.sawBytes, got, tc.want)
			}
		})
	}
	if kind, _ := classifyDialError(syscall.ECONNREFUSED); kind != "connection_refused" {
		t.Fatalf("classifyDialError(refused) = %q", kind)
	}
	if kind, _ := classifyDialError(context.DeadlineExceeded); kind != "timeout" {
		t.Fatalf("classifyDialError(timeout) = %q", kind)
	}
	if kind, _ := classifyDialError(errors.New("other")); kind != "dial_error" {
		t.Fatalf("classifyDialError(other) = %q", kind)
	}
	if kind, _ := classifyWriteError(errors.New("other")); kind != "write_error" {
		t.Fatalf("classifyWriteError(other) = %q", kind)
	}
}

func TestFreshReplayAgainstFakeServer(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	rawByID := map[string]string{
		"b-block.black": "GET /block HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n",
		"b-miss.black":  "POST /miss?q=1 HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n",
		"b-frag.black":  "GET /frag#part HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"w-block.white": "GET /block-white HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
		"w-ok.white":    "GET /ok HTTP/1.1\r\nHost: example.com\r\n\r\n",
	}
	samples := make([]Sample, 0, len(rawByID))
	for id, raw := range rawByID {
		path := filepath.Join(root, id)
		writeTestFile(t, path, []byte(raw))
		label := labelWhite
		if strings.HasSuffix(id, ".black") {
			label = labelBlack
		}
		samples = append(samples, Sample{ID: id, Path: path, Label: label})
	}

	received := make(chan string, len(samples))
	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		raw, err := readFramedRequest(conn)
		if err != nil {
			return
		}
		received <- string(raw)
		firstLine := string(raw)
		if nl := strings.IndexByte(firstLine, '\n'); nl >= 0 {
			firstLine = firstLine[:nl]
		}
		status := 200
		if strings.Contains(firstLine, "/block") {
			status = 403
		}
		writeFixedResponse(conn, status, "upstream-ok\n", "close")
	})

	outcomes, elapsed, _, err := executeFullCorpusRun(context.Background(), samples, ReplayOptions{
		Target:      server.addr(),
		Concurrency: 2,
		Timeout:     3 * time.Second,
	})
	if err != nil {
		t.Fatalf("executeFullCorpusRun: %v", err)
	}
	if elapsed <= 0 {
		t.Fatalf("elapsed = %v, want > 0", elapsed)
	}

	expectedWire := make(map[string]bool, len(samples))
	for _, sample := range samples {
		expectedWire[string(normalizeConnectionKeepAlive([]byte(rawByID[sample.ID])))] = true
	}
	for i := 0; i < len(samples); i++ {
		got := <-received
		if !expectedWire[got] {
			t.Fatalf("server received unexpected request bytes:\n%s", got)
		}
		delete(expectedWire, got)
	}
	if len(expectedWire) != 0 {
		t.Fatalf("server did not receive %d expected normalized requests", len(expectedWire))
	}

	summary := summarizeFreshRun(outcomes, elapsed.Seconds(), 1, false)
	if summary.Attempted != 5 || summary.Completed != 5 || summary.Errors != 0 {
		t.Fatalf("summary counts = %+v", summary)
	}
	if summary.StatusCounts["403"] != 2 || summary.StatusCounts["200"] != 3 {
		t.Fatalf("status counts = %v, want 403:2 200:3", summary.StatusCounts)
	}
	full := summary.Metrics.Full.Conservative
	if full.Total != 5 || full.Black != 3 || full.White != 2 ||
		full.TP != 1 || full.FN != 2 || full.FP != 1 || full.TN != 1 ||
		!almostEqual(full.DetectionRate, 1.0/3.0) ||
		!almostEqual(full.FPRate, 0.5) ||
		!almostEqual(full.Accuracy, 0.4) {
		t.Fatalf("full conservative metrics = %+v", full)
	}
	effective := summary.Metrics.Effective.Conservative
	if effective.Total != 3 || effective.Black != 1 || effective.White != 2 ||
		effective.TP != 1 || effective.FN != 0 || effective.FP != 1 || effective.TN != 1 ||
		!almostEqual(effective.DetectionRate, 1.0) ||
		!almostEqual(effective.FPRate, 0.5) ||
		!almostEqual(effective.Accuracy, 2.0/3.0) {
		t.Fatalf("effective conservative metrics = %+v", effective)
	}
	if summary.EffectiveExclusions == nil ||
		summary.EffectiveExclusions.ExclusionBreakdown[exclusionMissingBodyFraming] != 1 ||
		summary.EffectiveExclusions.ExclusionBreakdown[exclusionURLFragment] != 1 {
		t.Fatalf("effective exclusions = %+v", summary.EffectiveExclusions)
	}
	if summary.RequestsPerSec <= 0 || summary.LatencyMS.Count != 5 || summary.LatencyMS.MaxMS <= 0 {
		t.Fatalf("throughput/latency = %+v", summary)
	}
}

func TestFullCorpusReplayReusesConnections(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	const sampleCount = 8
	samples := make([]Sample, 0, sampleCount)
	received := make(chan string, sampleCount)
	for i := 0; i < sampleCount; i++ {
		id := fmt.Sprintf("w-%02d.white", i)
		raw := fmt.Sprintf(
			"GET /ok%d HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nX-N: %d\r\n\r\n",
			i,
			i,
		)
		path := filepath.Join(root, id)
		writeTestFile(t, path, []byte(raw))
		samples = append(samples, Sample{ID: id, Path: path, Label: labelWhite})
	}
	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		for {
			raw, err := readFramedRequest(conn)
			if err != nil {
				return
			}
			received <- string(raw)
			writeFixedResponse(conn, 200, "upstream-ok\n", "keep-alive")
		}
	})
	outcomes, _, connectionsOpened, err := executeFullCorpusRun(
		context.Background(),
		samples,
		ReplayOptions{Target: server.addr(), Concurrency: 2, Timeout: 3 * time.Second},
	)
	if err != nil {
		t.Fatalf("executeFullCorpusRun: %v", err)
	}
	for _, outcome := range outcomes {
		if !outcome.Completed || outcome.Status != 200 {
			t.Fatalf("outcome = %+v, want completed 200", outcome)
		}
	}
	if connectionsOpened != 2 {
		t.Fatalf("connections_opened = %d, want 2 persistent worker connections", connectionsOpened)
	}
	for i := 0; i < sampleCount; i++ {
		raw := <-received
		if !strings.Contains(raw, "Connection: keep-alive\r\n") {
			t.Fatalf("request %d was not normalized to keep-alive:\n%s", i, raw)
		}
		if strings.Contains(raw, "Connection: close") {
			t.Fatalf("request %d kept Connection: close:\n%s", i, raw)
		}
	}
}

func TestFreshReplayUnresolvedEOFAndTimeout(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	eofRaw := []byte("GET /eof HTTP/1.1\r\nHost: x\r\n\r\n")
	slowRaw := []byte("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
	eofPath := filepath.Join(root, "eof.black")
	slowPath := filepath.Join(root, "slow.white")
	writeTestFile(t, eofPath, eofRaw)
	writeTestFile(t, slowPath, slowRaw)
	samples := []Sample{
		{ID: "eof.black", Path: eofPath, Label: labelBlack},
		{ID: "slow.white", Path: slowPath, Label: labelWhite},
	}

	release := make(chan struct{})
	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		raw, err := readFramedRequest(conn)
		if err != nil {
			return
		}
		if bytes.Contains(raw, []byte("/slow")) {
			select {
			case <-release:
			case <-time.After(2 * time.Second):
			}
		}
		// Closing after the client half-closed yields a deterministic EOF for
		// /eof and a client timeout for /slow.
	})

	outcomes, elapsed, _, err := executeFullCorpusRun(context.Background(), samples, ReplayOptions{
		Target:      server.addr(),
		Concurrency: 2,
		Timeout:     100 * time.Millisecond,
	})
	close(release)
	if err != nil {
		t.Fatalf("executeFullCorpusRun: %v", err)
	}
	summary := summarizeFreshRun(outcomes, elapsed.Seconds(), 1, false)
	if summary.Completed != 0 || summary.Errors != 2 {
		t.Fatalf("summary = %+v, want 0 completed and 2 errors", summary)
	}
	if !summary.HitClientTimeout || summary.TimeoutCount < 1 {
		t.Fatalf("timeout fields not set: %+v", summary)
	}
	if summary.ErrorsByKind["timeout"] != 1 {
		t.Fatalf("errors by kind = %v, want one timeout", summary.ErrorsByKind)
	}
	if summary.ErrorsByKind["eof"] != 1 && summary.ErrorsByKind["connection_reset"] != 1 {
		t.Fatalf("errors by kind = %v, want one EOF/reset", summary.ErrorsByKind)
	}
	fullConservative := summary.Metrics.Full.Conservative
	if fullConservative.Total != 2 || fullConservative.Black != 1 || fullConservative.White != 1 ||
		fullConservative.FN != 1 || fullConservative.TN != 1 || fullConservative.Unresolved != 2 {
		t.Fatalf("conservative metrics = %+v", fullConservative)
	}
	fullValidOnly := summary.Metrics.Full.ValidResponseOnly
	if fullValidOnly.Total != 0 || fullValidOnly.Unresolved != 2 {
		t.Fatalf("valid-only metrics = %+v", fullValidOnly)
	}
}

func TestFreshReplayEarlyBlockLargeBody(t *testing.T) {
	t.Parallel()
	body := bytes.Repeat([]byte("a"), 2<<20)
	raw := append([]byte(fmt.Sprintf(
		"POST /block HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n",
		len(body),
	)), body...)
	path := filepath.Join(t.TempDir(), "large.black")
	writeTestFile(t, path, raw)
	samples := []Sample{{ID: "large.black", Path: path, Label: labelBlack}}

	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReaderSize(conn, 16*1024)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		writeFixedResponse(conn, 403, "upstream-ok\n", "close")
		_, _ = io.Copy(io.Discard, reader)
	})

	outcomes, _, _, err := executeFullCorpusRun(context.Background(), samples, ReplayOptions{
		Target:      server.addr(),
		Concurrency: 1,
		Timeout:     3 * time.Second,
	})
	if err != nil {
		t.Fatalf("executeFullCorpusRun: %v", err)
	}
	if len(outcomes) != 1 || !outcomes[0].Completed || outcomes[0].Status != 403 {
		t.Fatalf("outcome = %+v, want completed 403", outcomes[0])
	}
}

func TestKeepaliveReplayAgainstFakeServer(t *testing.T) {
	t.Parallel()
	samples := []KeepaliveSample{
		{
			Sample: Sample{ID: "b1.black", Label: labelBlack},
			Wire:   []byte("GET /b1 HTTP/1.1\r\nHost: x\r\n\r\n"),
			Method: "GET",
		},
		{
			Sample: Sample{ID: "b2.black", Label: labelBlack},
			Wire:   []byte("GET /b2 HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n"),
			Method: "GET",
		},
		{
			Sample: Sample{ID: "w1.white", Label: labelWhite},
			Wire:   []byte("GET /w1 HTTP/1.1\r\nHost: x\r\n\r\n"),
			Method: "GET",
		},
		{
			Sample: Sample{ID: "w2.white", Label: labelWhite},
			Wire:   []byte("GET /w2 HTTP/1.1\r\nHost: x\r\n\r\n"),
			Method: "GET",
		},
	}
	allowed := make(map[string]bool)
	for _, sample := range samples {
		allowed[string(sample.Wire)] = true
	}
	var unexpected atomic.Value
	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReaderSize(conn, 4096)
		for {
			var request bytes.Buffer
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				request.WriteString(line)
				if line == "\r\n" {
					break
				}
			}
			raw := request.String()
			if !allowed[raw] {
				unexpected.Store(raw)
				return
			}
			status := 200
			if strings.Contains(raw, "/b") {
				status = 403
			}
			writeFixedResponse(conn, status, "upstream-ok\n", "keep-alive")
		}
	})

	summary, err := executeKeepaliveRun(
		context.Background(),
		samples,
		ReplayOptions{Target: server.addr(), Concurrency: 2, Timeout: 2 * time.Second},
		200*time.Millisecond,
	)
	if err != nil {
		t.Fatalf("executeKeepaliveRun: %v", err)
	}
	if bad := unexpected.Load(); bad != nil {
		t.Fatalf("server received altered request bytes: %q", bad)
	}
	if summary.Completed == 0 || summary.Errors != 0 || summary.HitClientTimeout {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.StatusCounts["403"] == 0 || summary.StatusCounts["200"] == 0 {
		t.Fatalf("status counts = %v, want both 403 and 200", summary.StatusCounts)
	}
	if summary.WAFBlockCount != summary.StatusCounts["403"] ||
		summary.NonBlockValidCount != summary.Completed-summary.StatusCounts["403"] {
		t.Fatalf("block/nonblock counts inconsistent: %+v", summary)
	}
	if summary.ConnectionsOpened < 1 || summary.ConnectionsOpened > 4 {
		t.Fatalf("connections_opened = %d, want 1..4 (connection reuse)", summary.ConnectionsOpened)
	}
	if summary.ConnectionsOpened >= int64(summary.Completed) && summary.Completed > 4 {
		t.Fatalf("connections_opened=%d completed=%d, expected reuse", summary.ConnectionsOpened, summary.Completed)
	}
	if summary.RequestsPerSec <= 0 || summary.ElapsedSeconds < 0.2 {
		t.Fatalf("rps/elapsed = %+v", summary)
	}
	if summary.LatencyMS.Count != summary.Completed || summary.LatencyMS.P95MS <= 0 {
		t.Fatalf("latency = %+v, completed=%d", summary.LatencyMS, summary.Completed)
	}
}

func TestKeepaliveReconnectsWhenServerCloses(t *testing.T) {
	t.Parallel()
	sample := KeepaliveSample{
		Sample: Sample{ID: "w.white", Label: labelWhite},
		Wire:   []byte("GET /w HTTP/1.1\r\nHost: x\r\n\r\n"),
		Method: "GET",
	}
	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		writeFixedResponse(conn, 200, "upstream-ok\n", "close")
	})

	summary, err := executeKeepaliveRun(
		context.Background(),
		[]KeepaliveSample{sample},
		ReplayOptions{Target: server.addr(), Concurrency: 2, Timeout: 2 * time.Second},
		100*time.Millisecond,
	)
	if err != nil {
		t.Fatalf("executeKeepaliveRun: %v", err)
	}
	if summary.Completed == 0 || summary.Errors != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.ConnectionsOpened < int64(summary.Completed) {
		t.Fatalf("connections_opened=%d completed=%d, want reconnect per response",
			summary.ConnectionsOpened, summary.Completed)
	}
}
