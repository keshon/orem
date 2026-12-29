package fleet

import (
	"errors"
	"net/netip"
	"os"
	"strings"

	"github.com/keshon/orem/apps/internal/wireguard"
)

// AllocateAddress finds an unused address under the registration lock.
func AllocateAddress(dir string, public netip.Addr) (netip.Addr, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return netip.Addr{}, err
	}
	used := make(map[netip.Addr]bool)
	for _, file := range files {
		id, ok := strings.CutSuffix(file.Name(), ".registration")
		if !ok {
			continue
		}
		record, err := Load(dir, id)
		if err != nil {
			return netip.Addr{}, err
		}
		if record.Node == nil {
			continue
		}
		if record.Node.Address == public {
			return netip.Addr{}, errors.New("This host is already registered")
		}
		used[record.Node.PrivateAddress] = true
	}
	for address := netip.MustParseAddr("10.247.1.1"); wireguard.Pool.Contains(address); address = address.Next() {
		if !used[address] && address != netip.MustParseAddr("10.247.255.255") {
			return address, nil
		}
	}
	return netip.Addr{}, errors.New("Private link address pool exhausted")
}
