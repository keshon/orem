package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestUDPChainPreservesDatagramsAndSessions(t *testing.T) {
	origin, peers := echoDatagrams(t)
	second := startDatagramRelay(t, DatagramConfig{Upstream: datagramTarget(origin), MaxSessions: 4, IdleTimeout: time.Second})
	first := startDatagramRelay(t, DatagramConfig{Upstream: datagramTarget(second), MaxSessions: 4, IdleTimeout: time.Second})
	a := dialDatagrams(t, first)
	b := dialDatagrams(t, first)

	payloads := [][]byte{[]byte("first"), bytes.Repeat([]byte{0xa5}, 1360), {}, []byte("last")}
	var aPeer, bPeer netip.AddrPort
	for i, payload := range payloads {
		roundTripDatagram(t, a, payload)
		peer := readPeer(t, peers)
		if i == 0 {
			aPeer = peer
		}
		if peer != aPeer {
			t.Fatalf("client A upstream changed from %s to %s", aPeer, peer)
		}

		roundTripDatagram(t, b, payload)
		peer = readPeer(t, peers)
		if i == 0 {
			bPeer = peer
		}
		if peer != bPeer || peer == aPeer {
			t.Fatalf("client B has an unstable or shared upstream: %s", peer)
		}
	}
}

func TestUDPRelayReclaimsIdleSession(t *testing.T) {
	origin, _ := echoDatagrams(t)
	relay := startDatagramRelay(t, DatagramConfig{Upstream: datagramTarget(origin), MaxSessions: 1, IdleTimeout: 500 * time.Millisecond})
	first := dialDatagrams(t, relay)
	second := dialDatagrams(t, relay)
	roundTripDatagram(t, first, []byte("first"))

	_, err := second.Write([]byte("blocked"))
	if err != nil {
		t.Fatal(err)
	}
	err = second.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	var buffer [32]byte
	_, err = second.Read(buffer[:])
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("session limit did not reject second client: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, err = second.Write([]byte("available"))
		if err != nil {
			t.Fatal(err)
		}
		err = second.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		n, err := second.Read(buffer[:])
		if err == nil {
			if string(buffer[:n]) != "available" {
				t.Fatalf("unexpected datagram %q", buffer[:n])
			}
			return
		}
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatal(err)
		}
	}
	t.Fatal("idle session was not reclaimed")
}

func datagramTarget(address netip.AddrPort) *atomic.Pointer[netip.AddrPort] {
	target := new(atomic.Pointer[netip.AddrPort])
	target.Store(&address)
	return target
}

func TestUDPRelayRetargetKeepsEstablishedSessions(t *testing.T) {
	old, oldPeers := echoDatagrams(t)
	next, newPeers := echoDatagrams(t)
	target := datagramTarget(old)
	relay := startDatagramRelay(t, DatagramConfig{Upstream: target, MaxSessions: 4, IdleTimeout: time.Second})
	first := dialDatagrams(t, relay)
	roundTripDatagram(t, first, []byte("old"))
	peer := readPeer(t, oldPeers)
	target.Store(&next)
	second := dialDatagrams(t, relay)
	roundTripDatagram(t, second, []byte("new"))
	readPeer(t, newPeers)
	roundTripDatagram(t, first, []byte("old again"))
	if got := readPeer(t, oldPeers); got != peer {
		t.Fatal("an established UDP session changed its next hop")
	}
}

func echoDatagrams(t *testing.T) (netip.AddrPort, <-chan netip.AddrPort) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	peers := make(chan netip.AddrPort, 32)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, datagramSize)
		for {
			n, peer, err := listener.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			select {
			case peers <- peer:
			default:
			}
			_, err = listener.WriteToUDPAddrPort(buffer[:n], peer)
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	return listener.LocalAddr().(*net.UDPAddr).AddrPort(), peers
}

func startDatagramRelay(t *testing.T, config DatagramConfig) netip.AddrPort {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- ServeUDP(ctx, listener, config) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("datagram relay did not stop")
		}
	})
	return listener.LocalAddr().(*net.UDPAddr).AddrPort()
}

func dialDatagrams(t *testing.T, endpoint netip.AddrPort) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func roundTripDatagram(t *testing.T, conn *net.UDPConn, payload []byte) {
	t.Helper()
	err := conn.SetDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, datagramSize)
	n, err := conn.Read(buffer)
	if err != nil || !bytes.Equal(buffer[:n], payload) {
		t.Fatalf("received %d bytes, want %d, error %v", n, len(payload), err)
	}
}

func readPeer(t *testing.T, peers <-chan netip.AddrPort) netip.AddrPort {
	t.Helper()
	select {
	case peer := <-peers:
		return peer
	case <-time.After(time.Second):
		t.Fatal("origin did not record source")
		return netip.AddrPort{}
	}
}
