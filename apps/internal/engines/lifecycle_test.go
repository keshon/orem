package engines

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestProtocolSwitchesReleaseEngineSockets(t *testing.T) {
	xray, tcpPorts := startListenerFixture(t, "tcp", 2)
	hysteria, udpPorts := startListenerFixture(t, "udp", 1)
	engine := &routeEngine{
		plan:        nodepolicy.Engine{Route: "test", RealityPort: tcpPorts[0], TrojanPort: tcpPorts[1], HysteriaPort: udpPorts[0]},
		xrayProcess: xray, hysteriaProcess: hysteria,
	}
	defer engine.close()
	plan := engine.plan
	plan.TrojanPort = 0
	engine.switchProtocols(plan)
	if xray.alive() || !hysteria.alive() || engine.xrayProcess != nil || engine.hysteriaProcess != hysteria {
		t.Fatal("changing the TCP protocols must leave Hysteria running")
	}
	for _, port := range tcpPorts {
		listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		if err != nil {
			t.Fatal("retired Xray process still owns a TCP port", err)
		}
		listener.Close()
	}
	plan.HysteriaPort = 0
	engine.switchProtocols(plan)
	if hysteria.alive() || engine.hysteriaProcess != nil {
		t.Fatal("disabled Hysteria process is still running")
	}
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), udpPorts[0])
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal("retired Hysteria process still owns its UDP port", err)
	}
	listener.Close()
}

// TestListenerFixture runs in a child test process so closing a process must
// release real sockets, just as when Xray or Hysteria is terminated.
func TestListenerFixture(t *testing.T) {
	args := os.Args
	if len(args) < 4 || args[len(args)-4] != "orem-listener-fixture" {
		t.Skip("requires an engine lifecycle test subprocess")
	}
	network, ready := args[len(args)-3], args[len(args)-2]
	count, err := strconv.Atoi(args[len(args)-1])
	if err != nil {
		t.Fatal(err)
	}
	var ports []uint16
	for range count {
		if network == "tcp" {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ports = append(ports, listener.Addr().(*net.TCPAddr).AddrPort().Port())
		} else {
			listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ports = append(ports, listener.LocalAddr().(*net.UDPAddr).AddrPort().Port())
		}
	}
	raw, err := json.Marshal(ports)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(ready, raw, 0600)
	if err != nil {
		t.Fatal(err)
	}
	for {
		time.Sleep(time.Second)
	}
}

func startListenerFixture(t *testing.T, network string, count int) (*engineProcess, []uint16) {
	t.Helper()
	ready := filepath.Join(t.TempDir(), "ports.json")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	process, err := startProcess(t.Context(), binary, "-test.run=^TestListenerFixture$", "--", "orem-listener-fixture", network, ready, strconv.Itoa(count))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(process.close)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && process.alive() {
		raw, err := os.ReadFile(ready)
		if err == nil {
			var ports []uint16
			err = json.Unmarshal(raw, &ports)
			if err == nil && len(ports) == count {
				return process, ports
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("listener fixture did not start")
	return nil, nil
}
