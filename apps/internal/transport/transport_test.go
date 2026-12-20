package transport

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestTCPChainPreservesHalfClose(t *testing.T) {
	origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	payload := []byte("request across two relays")
	done := make(chan error, 1)
	go func() {
		conn, err := origin.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		request, err := io.ReadAll(conn)
		if err != nil {
			done <- err
			return
		}
		_, err = conn.Write(request)
		done <- err
	}()

	target := origin.Addr().String()
	slots := make(chan struct{}, 10)
	for range 2 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		upstream := target
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			ServeTCP(listener, slots, func(conn net.Conn) {
				ForwardTCP(conn, upstream, time.Second)
			})
		}()
		t.Cleanup(func() {
			listener.Close()
			<-stopped
		})
		target = listener.Addr().String()
	}

	address, err := net.ResolveTCPAddr("tcp4", target)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialTCP("tcp4", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = client.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	err = client.CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(client)
	if err != nil || !bytes.Equal(reply, payload) {
		t.Fatalf("reply %q, error %v", reply, err)
	}
	err = <-done
	if err != nil {
		t.Fatal(err)
	}
}
