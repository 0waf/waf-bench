package main

import (
	"bufio"
	"context"
	"net"
	"sync/atomic"
	"time"
)

type persistentClient struct {
	target            string
	timeout           time.Duration
	connectionsOpened *atomic.Int64
	conn              net.Conn
	reader            *bufio.Reader
}

func (c *persistentClient) closeConn() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.reader = nil
	}
}

func (c *persistentClient) dial(ctx context.Context) error {
	dialer := net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.target)
	if err != nil {
		return err
	}
	c.conn = conn
	c.reader = bufio.NewReaderSize(conn, initialReadBufferSize)
	c.connectionsOpened.Add(1)
	return nil
}

func (c *persistentClient) replay(
	ctx context.Context,
	wire []byte,
	method string,
	halfClose bool,
	reusableRequest bool,
) (status int, latencyNS int64, errorKind, errorDetail string) {
	start := time.Now()
	for attempt := 0; attempt < 2; attempt++ {
		hadConn := c.conn != nil
		if c.conn == nil {
			if err := c.dial(ctx); err != nil {
				kind, detail := classifyDialError(err)
				return 0, time.Since(start).Nanoseconds(), kind, detail
			}
		}
		conn := c.conn
		reader := c.reader
		if err := conn.SetDeadline(start.Add(c.timeout)); err != nil {
			c.closeConn()
			if hadConn && attempt == 0 && ctx.Err() == nil {
				continue
			}
			return 0, time.Since(start).Nanoseconds(), "io_error", sanitizeErrorDetail(err)
		}

		writeDone := make(chan error, 1)
		go func(conn net.Conn) {
			writeErr := writeAll(conn, wire)
			if writeErr == nil && halfClose {
				if closeWriter, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = closeWriter.CloseWrite()
				}
			}
			writeDone <- writeErr
		}(conn)

		info, readErr := readHTTPResponse(reader, method, maxResponseBodyBytes)
		latency := time.Since(start).Nanoseconds()

		abortedWrite := false
		var writeErr error
		select {
		case writeErr = <-writeDone:
		default:
			abortedWrite = true
			_ = conn.Close()
			writeErr = <-writeDone
		}

		if readErr != nil {
			c.closeConn()
			kind, detail := classifyError(readErr, info.SawBytes)
			if kind == "io_error" && writeErr != nil {
				kind, detail = classifyWriteError(writeErr)
			}
			staleReuse := hadConn && attempt == 0 && !info.SawBytes &&
				ctx.Err() == nil &&
				(kind == "eof" || kind == "connection_reset" ||
					(writeErr != nil && kind != "timeout"))
			if staleReuse {
				continue
			}
			return 0, latency, kind, detail
		}

		keep := reusableRequest && !halfClose && !info.ShouldClose &&
			!abortedWrite && writeErr == nil
		if !keep {
			c.closeConn()
		}
		return info.Status, latency, "", ""
	}
	return 0, time.Since(start).Nanoseconds(), "io_error", "connection retry exhausted"
}
