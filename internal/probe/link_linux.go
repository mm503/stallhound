//go:build linux

package probe

import (
	"os"
	"path/filepath"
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
