//go:build linux

package probe

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func defaultInterface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseProcRoute(f)
}

func linkKind(iface string) string {
	if _, err := os.Stat(filepath.Join("/sys/class/net", iface, "wireless")); err == nil {
		return LinkWiFi
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", iface, "device")); err == nil {
		return LinkEthernet
	}
	return ""
}

func linkSpeedMbps(iface string) float64 {
	b, err := os.ReadFile(filepath.Join("/sys/class/net", iface, "speed"))
	if err != nil {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || v >= 1e6 {
		return 0
	}
	return float64(v)
}
