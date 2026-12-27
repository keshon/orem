package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

type relayPaths map[string]*relayPath

type relayPath struct {
	serverName string
	upstream   string
	tls        *atomic.Pointer[tls.Config]
	cancel     context.CancelFunc
}

type clientHelloReader struct {
	net.Conn
	reader   io.Reader
	captured bytes.Buffer
}

func (c *clientHelloReader) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c *clientHelloReader) Write([]byte) (int, error) {
	return 0, errors.New("client hello inspection cannot write to the socket")
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c replayConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c replayConn) CloseWrite() error {
	if socket, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return socket.CloseWrite()
	}
	return c.Conn.Close()
}

func clientHello(ctx context.Context, conn net.Conn) (net.Conn, string, []string) {
	peek := &clientHelloReader{Conn: conn}
	peek.reader = io.TeeReader(io.LimitReader(conn, 64<<10), &peek.captured)
	var name string
	var protocols []string
	config := &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		name = strings.ToLower(hello.ServerName)
		protocols = append([]string(nil), hello.SupportedProtos...)
		return nil, errors.New("client hello captured")
	}}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
	}
	_ = tls.Server(peek, config).HandshakeContext(ctx)
	_ = conn.SetReadDeadline(time.Time{})
	return replayConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(peek.captured.Bytes()), conn)}, name, protocols
}
