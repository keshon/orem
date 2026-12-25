package relay

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Read the node's network namespace, including wildcard Docker publications.
// TCP connections are excluded; only listening TCP and bound UDP ports matter.
func occupiedPorts() (string, error) {
	return readOccupiedPorts("/proc/net")
}

func readOccupiedPorts(dir string) (string, error) {
	ports := make(map[uint16]bool)
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		file, err := os.Open(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) && strings.HasSuffix(name, "6") {
			continue
		}
		if err != nil {
			return "", err
		}
		scanner := bufio.NewScanner(file)
		if !scanner.Scan() { // Column headings.
			file.Close()
			return "", fmt.Errorf("missing socket table headings in %s", name)
		}
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				file.Close()
				return "", fmt.Errorf("invalid socket table %s", name)
			}
			if strings.HasPrefix(name, "tcp") && fields[3] != "0A" {
				continue
			}
			_, text, ok := strings.Cut(fields[1], ":")
			port, err := strconv.ParseUint(text, 16, 16)
			if !ok || err != nil {
				file.Close()
				return "", fmt.Errorf("invalid socket address in %s", name)
			}
			if port >= 1024 {
				ports[uint16(port)] = true
			}
		}
		err = scanner.Err()
		file.Close()
		if err != nil {
			return "", err
		}
	}
	if len(ports) > 4096 {
		return "", errors.New("occupied-port report exceeds 4096 ports")
	}
	if len(ports) == 0 {
		return "none", nil
	}
	values := make([]int, 0, len(ports))
	for port := range ports {
		values = append(values, int(port))
	}
	slices.Sort(values)
	text := make([]string, 0, len(values))
	for _, port := range values {
		text = append(text, strconv.Itoa(port))
	}
	return strings.Join(text, ","), nil
}
