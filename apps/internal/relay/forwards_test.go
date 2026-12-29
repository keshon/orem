package relay

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestForwardBindPreservesPrivateInterfaceBehindNAT(t *testing.T) {
	snapshot := nodepolicy.Snapshot{
		Relay: &nodepolicy.RelayConfig{Address: "192.0.2.10"},
		Links: &nodepolicy.LinkConfig{Address: netip.MustParseAddr("10.247.1.2")},
	}
	for _, test := range []struct {
		endpoint string
		want     string
	}{
		{"192.0.2.10:31000", "0.0.0.0:31000"},
		{"10.247.1.2:31000", "10.247.1.2:31000"},
		{"10.247.1.3:31000", ""},
		{"192.0.2.11:31000", ""},
	} {
		bind, err := forwardBind(netip.MustParseAddrPort(test.endpoint), snapshot)
		if test.want == "" {
			if err == nil {
				t.Fatalf("accepted foreign listener %s", test.endpoint)
			}
			continue
		}
		if err != nil || bind.String() != test.want {
			t.Fatalf("bind %s: got %s, error %v", test.endpoint, bind, err)
		}
	}
}

func TestOnlyUDPForwardsCanBindAndReleaseSockets(t *testing.T) {
	address := netip.MustParseAddr("127.0.0.1")
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tcp.Addr().(*net.TCPAddr).AddrPort().Port()
	if err = tcp.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := managedListeners(strconv.Itoa(int(port)), make(chan struct{}, 4))
	if err != nil {
		t.Fatal(err)
	}
	runtime := nodeRuntime{relay: relayRuntime{entries: entries}}
	defer func() {
		for _, socket := range runtime.forwards {
			socket.close()
		}
	}()
	bind := netip.AddrPortFrom(address, port)
	target := netip.MustParseAddrPort("10.247.1.1:30000")
	snapshot := nodepolicy.Snapshot{Links: &nodepolicy.LinkConfig{Address: address}, Forwards: []nodepolicy.Forward{
		{Route: "test", Bind: bind, Target: target},
		{Route: "test", Bind: bind, Target: target, UDP: true},
	}}
	ctx := context.Background()
	if stage, err := runtime.stageForwards(nodepolicy.Snapshot{Forwards: snapshot.Forwards[:1], Links: snapshot.Links}); err == nil || len(stage.sockets) != 0 {
		t.Fatal("accepted retired TCP forward")
	}
	for _, plans := range [][]nodepolicy.Forward{snapshot.Forwards[1:], nil} {
		snapshot.Forwards = plans
		err = runtime.reconcileForwards(ctx, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if len(runtime.forwards) != len(plans) {
			t.Fatal("forwarding listeners do not match the applied policy")
		}
		if len(plans) < 2 {
			listener, err := net.Listen("tcp4", bind.String())
			if err != nil {
				t.Fatal("disabled TCP listener still owns its port", err)
			}
			listener.Close()
		}
		if len(plans) == 0 {
			listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
			if err != nil {
				t.Fatal("disabled UDP listener still owns its port", err)
			}
			listener.Close()
		}
	}
}
