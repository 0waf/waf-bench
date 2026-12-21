// Command upstream is a tiny loopback HTTP/1.1 upstream shared by the
// performance benchmark harnesses. It fully consumes every request body
// (including chunked bodies), enforces connection/body limits, and returns a
// deterministic "upstream-ok" 200 response.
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
	"sync/atomic"
	"time"
)

const (
	responseBody                  = "upstream-ok\n"
	readBufferBytes               = 32 * 1024
	defaultIdleTimeout            = 15 * time.Second
	defaultMaxConnections         = 256
	defaultMaxRequestBytes  int64 = 4 * 1024 * 1024
	defaultMaxConnBodyBytes int64 = 4 * 1024 * 1024 * 1024
	defaultMaxTotalBody     int64 = 1024 * 1024 * 1024 * 1024
	rejectWriteTimeout            = 2 * time.Second
)

type serverConfig struct {
	MaxConnections         int
	MaxRequestBytes        int64
	MaxConnectionBodyBytes int64
	MaxTotalBodyBytes      int64
	IdleTimeout            time.Duration
}

func defaultConfig() serverConfig {
	return serverConfig{
		MaxConnections:         defaultMaxConnections,
		MaxRequestBytes:        defaultMaxRequestBytes,
		MaxConnectionBodyBytes: defaultMaxConnBodyBytes,
		MaxTotalBodyBytes:      defaultMaxTotalBody,
		IdleTimeout:            defaultIdleTimeout,
	}
}

func (cfg serverConfig) validate() error {
	if cfg.MaxConnections <= 0 {
		return fmt.Errorf("max-connections must be positive")
	}
	if cfg.MaxRequestBytes <= 0 {
		return fmt.Errorf("max-request-bytes must be positive")
	}
	if cfg.MaxConnectionBodyBytes <= 0 {
		return fmt.Errorf("max-connection-bytes must be positive")
	}
	if cfg.MaxTotalBodyBytes <= 0 {
		return fmt.Errorf("max-total-bytes must be positive")
	}
	if cfg.IdleTimeout <= 0 {
		return fmt.Errorf("idle-timeout must be positive")
	}
	return nil
}

var readerPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, readBufferBytes)
	},
}

var (
	errRequestBodyTooLarge = errors.New("request body exceeds limit")
	errTotalBodyTooLarge   = errors.New("total request body exceeds limit")
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "loopback address host:port to listen on")
	maxConnections := flag.Int(
		"max-connections",
		defaultMaxConnections,
		"maximum concurrent client connections",
	)
	maxRequestBytes := flag.Int64(
		"max-request-bytes",
		defaultMaxRequestBytes,
		"maximum body bytes per request",
	)
	maxConnectionBytes := flag.Int64(
		"max-connection-bytes",
		defaultMaxConnBodyBytes,
		"maximum cumulative body bytes per connection",
	)
	maxTotalBytes := flag.Int64(
		"max-total-bytes",
		defaultMaxTotalBody,
		"maximum cumulative request body bytes for the process",
	)
	idleTimeout := flag.Duration(
		"idle-timeout",
		defaultIdleTimeout,
		"idle read/write timeout per connection",
	)
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "upstream: unexpected arguments: %v\n", flag.Args())
		os.Exit(2)
	}
	cfg := serverConfig{
		MaxConnections:         *maxConnections,
		MaxRequestBytes:        *maxRequestBytes,
		MaxConnectionBodyBytes: *maxConnectionBytes,
		MaxTotalBodyBytes:      *maxTotalBytes,
		IdleTimeout:            *idleTimeout,
	}
	if err := cfg.validate(); err != nil {
		fmt.Fprintf(os.Stderr, "upstream: invalid configuration: %v\n", err)
		os.Exit(2)
	}
	if err := serveWithConfig(*listen, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "upstream: %v\n", err)
		os.Exit(1)
	}
}

func serve(address string) error {
	return serveWithConfig(address, defaultConfig())
}

func serveWithConfig(address string, cfg serverConfig) error {
	if err := cfg.validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen %s: %w", address, err)
	}
	return serveListener(listener, cfg)
}

func serveListener(listener net.Listener, cfg serverConfig) error {
	if err := cfg.validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	defer listener.Close()
	slots := make(chan struct{}, cfg.MaxConnections)
	var totalBody atomic.Int64
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		select {
		case slots <- struct{}{}:
			go func(client net.Conn) {
				defer func() { <-slots }()
				serveConnWithConfig(client, cfg, &totalBody)
			}(conn)
		default:
			writeSimpleResponse(
				conn,
				http.StatusServiceUnavailable,
				"Service Unavailable",
				rejectWriteTimeout,
			)
			_ = conn.Close()
		}
	}
}

func writeSimpleResponse(conn net.Conn, status int, reason string, timeout time.Duration) {
	if timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	}
	_, _ = io.WriteString(
		conn,
		fmt.Sprintf(
			"HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			status,
			reason,
		),
	)
}

func serveConn(conn net.Conn) {
	var totalBody atomic.Int64
	serveConnWithConfig(conn, defaultConfig(), &totalBody)
}

func serveConnWithConfig(conn net.Conn, cfg serverConfig, totalBody *atomic.Int64) {
	reader := readerPool.Get().(*bufio.Reader)
	reader.Reset(conn)
	scratch := make([]byte, readBufferBytes)
	defer func() {
		reader.Reset(nil)
		readerPool.Put(reader)
		_ = conn.Close()
	}()
	var connBodyBytes int64
	for {
		_ = conn.SetReadDeadline(time.Now().Add(cfg.IdleTimeout))
		request, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		rejectStatus := precheckRequest(request, cfg, connBodyBytes, totalBody)
		if rejectStatus != 0 {
			if request.Body != nil {
				_ = request.Body.Close()
			}
			writeSimpleResponse(
				conn,
				rejectStatus,
				http.StatusText(rejectStatus),
				rejectWriteTimeout,
			)
			return
		}
		if strings.EqualFold(strings.TrimSpace(request.Header.Get("Expect")), "100-continue") {
			_ = conn.SetWriteDeadline(time.Now().Add(cfg.IdleTimeout))
			if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
				if request.Body != nil {
					_ = request.Body.Close()
				}
				return
			}
		}
		if request.Body != nil {
			n, err := drainRequestBody(
				request.Body,
				scratch,
				cfg,
				connBodyBytes,
				totalBody,
				conn,
			)
			_ = request.Body.Close()
			if err != nil {
				switch {
				case errors.Is(err, errRequestBodyTooLarge):
					writeSimpleResponse(
						conn,
						http.StatusRequestEntityTooLarge,
						http.StatusText(http.StatusRequestEntityTooLarge),
						rejectWriteTimeout,
					)
				case errors.Is(err, errTotalBodyTooLarge):
					writeSimpleResponse(
						conn,
						http.StatusServiceUnavailable,
						http.StatusText(http.StatusServiceUnavailable),
						rejectWriteTimeout,
					)
				}
				return
			}
			connBodyBytes += n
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
		_ = conn.SetWriteDeadline(time.Now().Add(cfg.IdleTimeout))
		if _, err := io.WriteString(conn, response); err != nil {
			return
		}
		if request.Close {
			return
		}
	}
}

func precheckRequest(
	request *http.Request,
	cfg serverConfig,
	connBodyBytes int64,
	totalBody *atomic.Int64,
) int {
	length := request.ContentLength
	if length < 0 {
		return 0
	}
	if length > cfg.MaxRequestBytes ||
		length > cfg.MaxConnectionBodyBytes-connBodyBytes {
		return http.StatusRequestEntityTooLarge
	}
	if length > cfg.MaxTotalBodyBytes-totalBody.Load() {
		return http.StatusServiceUnavailable
	}
	return 0
}

func drainRequestBody(
	body io.Reader,
	scratch []byte,
	cfg serverConfig,
	already int64,
	totalBody *atomic.Int64,
	conn net.Conn,
) (int64, error) {
	var readBytes int64
	for {
		_ = conn.SetReadDeadline(time.Now().Add(cfg.IdleTimeout))
		n, err := body.Read(scratch)
		if n > 0 {
			readBytes += int64(n)
			if readBytes > cfg.MaxRequestBytes ||
				already+readBytes > cfg.MaxConnectionBodyBytes {
				return readBytes, errRequestBodyTooLarge
			}
			if totalBody.Add(int64(n)) > cfg.MaxTotalBodyBytes {
				return readBytes, errTotalBodyTooLarge
			}
		}
		if err == io.EOF {
			return readBytes, nil
		}
		if err != nil {
			return readBytes, err
		}
	}
}
