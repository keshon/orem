// Package transport forwards opaque streams between route listeners.
package transport

import (
	"io"
	"net"
	"time"
)

// ServeTCP limits concurrent connections across listeners sharing slots.
// Closing the listener stops accepting without interrupting accepted streams.
func ServeTCP(listener net.Listener, slots chan struct{}, forward func(net.Conn)) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				forward(conn)
			}()
		default:
			conn.Close()
		}
	}
}

func ForwardTCP(front net.Conn, target string, timeout time.Duration) {
	upstream, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return
	}
	defer upstream.Close()
	ProxyTCP(front, upstream)
}

// ProxyTCP preserves half-closed streams until both directions finish.
func ProxyTCP(front, upstream net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(upstream, front)
	}()
	copyStream(front, upstream)
	<-done
}

func copyStream(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if err == nil {
		if socket, ok := dst.(interface{ CloseWrite() error }); ok {
			err = socket.CloseWrite()
			if err == nil {
				return
			}
		}
	}
	dst.Close()
	src.Close()
}
