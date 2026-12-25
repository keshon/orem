package panel

import (
	"errors"
	"strconv"
	"strings"
)

func parseOccupiedPorts(report string) ([]uint16, error) {
	if report == "none" {
		return []uint16{}, nil
	}
	if report == "" || len(report) > 24575 {
		return nil, errors.New("occupied-port report unavailable")
	}
	fields := strings.Split(report, ",")
	if len(fields) > 4096 {
		return nil, errors.New("occupied-port report too large")
	}
	ports := make([]uint16, 0, len(fields))
	for _, text := range fields {
		port, err := strconv.ParseUint(text, 10, 16)
		if err != nil || port < 1024 || len(text) > 5 {
			return nil, errors.New("invalid occupied port")
		}
		ports = append(ports, uint16(port))
	}
	return ports, nil
}
