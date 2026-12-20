// Command upstream is a tiny loopback HTTP/1.1 upstream shared by the
// performance benchmark harnesses. It fully consumes every request body
// (including chunked bodies) and returns a deterministic "upstream-ok" 200
// response.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	responseBody    = "upstream-ok\n"
	connectionTTL   = 120 * time.Second
	readBufferBytes = 32 * 1024
)

var readerPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, readBufferBytes)
	},
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "loopback address host:port to listen on")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "upstream: unexpected arguments: %v\n", flag.Args())
		os.Exit(2)
	}
	if err := serve(*listen); err != nil {
		fmt.Fprintf(os.Stderr, "upstream: %v\n", err)
		os.Exit(1)
	}
}

func serve(address string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen %s: %w", address, err)
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		go serveConn(conn)
	}
}

func serveConn(conn net.Conn) {
	reader := readerPool.Get().(*bufio.Reader)
	reader.Reset(conn)
	defer func() {
		reader.Reset(nil)
		readerPool.Put(reader)
		_ = conn.Close()
	}()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(connectionTTL))
		request, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		if strings.EqualFold(strings.TrimSpace(request.Header.Get("Expect")), "100-continue") {
			_ = conn.SetWriteDeadline(time.Now().Add(connectionTTL))
			if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				return
			}
		}
		if request.Body != nil {
			if _, err := io.Copy(io.Discard, request.Body); err != nil {
				_ = request.Body.Close()
				return
			}
			_ = request.Body.Close()
		}

		connection := "keep-alive"
		if request.Close {
			connection = "close"
		}
		body := responseBody
		if request.Method == http.MethodHead {
			body = ""
		}
		response := "HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Content-Length: " + strconv.Itoa(len(responseBody)) + "\r\n" +
			"Connection: " + connection + "\r\n\r\n" + body
		_ = conn.SetWriteDeadline(time.Now().Add(connectionTTL))
		if _, err := io.WriteString(conn, response); err != nil {
			return
		}
		if request.Close {
			return
		}
	}
}
