package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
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
