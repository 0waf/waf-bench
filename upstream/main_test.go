package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpstreamConsumesChunkedBodyAndKeepsAlive(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConn(server)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	chunked := "POST /chunked HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
	if _, err := io.WriteString(client, chunked); err != nil {
		t.Fatalf("write chunked request: %v", err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read chunked response: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != responseBody {
		t.Fatalf("chunked response = status %d body %q", response.StatusCode, body)
	}

	if _, err := io.WriteString(client, "GET /next HTTP/1.1\r\nHost: test\r\n\r\n"); err != nil {
		t.Fatalf("write second request: %v", err)
	}
	response, err = http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read second response: %v", err)
	}
	body, err = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read second body: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != responseBody {
		t.Fatalf("second response = status %d body %q", response.StatusCode, body)
	}
}

func TestUpstreamHeadAndClose(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConn(server)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(client, "HEAD / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write HEAD request: %v", err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodHead})
	if err != nil {
		t.Fatalf("read HEAD response: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read HEAD body: %v", err)
	}
	if response.StatusCode != http.StatusOK ||
		response.ContentLength != int64(len(responseBody)) ||
		len(body) != 0 ||
		!response.Close {
		t.Fatalf("HEAD response = status %d CL %d body %q close %v",
			response.StatusCode, response.ContentLength, body, response.Close)
	}
}

func TestUpstreamConsumesContentLengthBodyAndKeepsAlive(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveConn(server)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	body := bytes.Repeat([]byte("payload-"), 10*1024)
	request := fmt.Sprintf(
		"POST /body HTTP/1.1\r\nHost: test\r\nContent-Length: %d\r\n\r\n%s",
		len(body),
		body,
	)
	if _, err := io.WriteString(client, request); err != nil {
		t.Fatalf("write content-length request: %v", err)
	}
	reader := bufio.NewReader(client)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read content-length response: %v", err)
	}
	responseBodyBytes, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read content-length response body: %v", err)
	}
	if response.StatusCode != http.StatusOK ||
		string(responseBodyBytes) != responseBody {
		t.Fatalf(
			"content-length response = status %d body %q",
			response.StatusCode,
			responseBodyBytes,
		)
	}

	if _, err := io.WriteString(
		client,
		"GET /next HTTP/1.1\r\nHost: test\r\n\r\n",
	); err != nil {
		t.Fatalf("write second request: %v", err)
	}
	response, err = http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read second response: %v", err)
	}
	responseBodyBytes, err = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read second body: %v", err)
	}
	if response.StatusCode != http.StatusOK ||
		string(responseBodyBytes) != responseBody {
		t.Fatalf(
			"second response = status %d body %q",
			response.StatusCode,
			responseBodyBytes,
		)
	}
}

func TestUpstreamRejectsOversizedRequestByContentLength(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var total atomic.Int64
		cfg := defaultConfig()
		cfg.MaxRequestBytes = 10
		cfg.MaxConnectionBodyBytes = 100
		cfg.MaxTotalBodyBytes = 1000
		cfg.IdleTimeout = time.Second
		serveConnWithConfig(server, cfg, &total)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		client,
		"POST /big HTTP/1.1\r\nHost: test\r\nContent-Length: 20\r\n\r\n",
	); err != nil {
		t.Fatalf("write oversized header: %v", err)
	}
	response, err := http.ReadResponse(
		bufio.NewReader(client),
		&http.Request{Method: http.MethodPost},
	)
	if err != nil {
		t.Fatalf("read rejection response: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", response.StatusCode)
	}
}

func TestUpstreamRejectsOversizedChunkedBody(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var total atomic.Int64
		cfg := defaultConfig()
		cfg.MaxRequestBytes = 10
		cfg.MaxConnectionBodyBytes = 100
		cfg.MaxTotalBodyBytes = 1000
		cfg.IdleTimeout = time.Second
		serveConnWithConfig(server, cfg, &total)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	go func() {
		_, _ = io.WriteString(
			client,
			"POST /chunked HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n"+
				"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
		)
	}()
	response, err := http.ReadResponse(
		bufio.NewReader(client),
		&http.Request{Method: http.MethodPost},
	)
	if err != nil {
		t.Fatalf("read rejection response: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", response.StatusCode)
	}
}

func TestUpstreamRejectsTotalBodyBudgetExceeded(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var total atomic.Int64
		cfg := defaultConfig()
		cfg.MaxRequestBytes = 100
		cfg.MaxConnectionBodyBytes = 1000
		cfg.MaxTotalBodyBytes = 10
		cfg.IdleTimeout = time.Second
		serveConnWithConfig(server, cfg, &total)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(client)
	first := "POST /first HTTP/1.1\r\nHost: test\r\nContent-Length: 6\r\n\r\nabcdef"
	if _, err := io.WriteString(client, first); err != nil {
		t.Fatalf("write first request: %v", err)
	}
	response, err := http.ReadResponse(
		reader, &http.Request{Method: http.MethodPost},
	)
	if err != nil {
		t.Fatalf("read first response: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != responseBody {
		t.Fatalf("first response = %d %q", response.StatusCode, body)
	}
	second := "POST /second HTTP/1.1\r\nHost: test\r\nContent-Length: 6\r\n\r\nabcdef"
	if _, err := io.WriteString(client, second); err != nil {
		t.Fatalf("write second request: %v", err)
	}
	response, err = http.ReadResponse(
		reader, &http.Request{Method: http.MethodPost},
	)
	if err != nil {
		t.Fatalf("read second response: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second status = %d, want 503", response.StatusCode)
	}
}

func TestUpstreamIdleTimeoutClosesConnection(t *testing.T) {
	t.Parallel()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var total atomic.Int64
		cfg := defaultConfig()
		cfg.IdleTimeout = 50 * time.Millisecond
		serveConnWithConfig(server, cfg, &total)
	}()
	defer func() {
		_ = client.Close()
		<-done
	}()

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 1)
	start := time.Now()
	if _, err := client.Read(buffer); err == nil {
		t.Fatal("expected connection close after idle timeout")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatalf("idle timeout did not close connection: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("unexpected idle close delay: %v", elapsed)
	}
}

func TestUpstreamConnectionLimitRejectsExcessClients(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg := defaultConfig()
	cfg.MaxConnections = 1
	cfg.IdleTimeout = 2 * time.Second
	done := make(chan error, 1)
	go func() {
		done <- serveListener(listener, cfg)
	}()
	defer func() {
		_ = listener.Close()
		if err := <-done; err != nil {
			t.Fatalf("serveListener: %v", err)
		}
	}()

	first, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial first: %v", err)
	}
	defer first.Close()
	_ = first.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(
		first,
		"GET / HTTP/1.1\r\nHost: test\r\n\r\n",
	); err != nil {
		t.Fatalf("write first request: %v", err)
	}
	firstReader := bufio.NewReader(first)
	response, err := http.ReadResponse(
		firstReader, &http.Request{Method: http.MethodGet},
	)
	if err != nil {
		t.Fatalf("read first response: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d", response.StatusCode)
	}

	second, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("dial second: %v", err)
	}
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(second).ReadString('\n')
	if err != nil {
		t.Fatalf("read second response line: %v", err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 503") {
		t.Fatalf("second response line = %q, want 503", line)
	}
}
