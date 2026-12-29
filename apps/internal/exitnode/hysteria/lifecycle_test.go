package hysteria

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
	hysteria, udpPorts := startListenerFixture(t, "udp", 1)
	engine := &routeEngine{
		plan:            nodepolicy.Engine{Route: "test", HysteriaPort: udpPorts[0]},
		hysteriaProcess: hysteria,
	}
	defer engine.close()
	routes := Routes{active: map[string]*routeEngine{"test": engine}}
	routes.Commit(nodepolicy.Snapshot{})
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
// release real sockets when Hysteria is terminated.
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
