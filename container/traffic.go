package main

import (
	"strconv"
	"strings"
)

func parseTraffic(text string) (uint64, uint64, bool) {
	for _, line := range strings.Split(text, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != "axvpn0" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			return 0, 0, false
		}
		down, e := strconv.ParseUint(fields[0], 10, 64)
		up, e2 := strconv.ParseUint(fields[8], 10, 64)
		return down, up, e == nil && e2 == nil
	}
	return 0, 0, false
}
