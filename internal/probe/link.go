package probe

import (
	"bufio"
	"io"
	"strings"

	"github.com/mm503/stallhound/internal/config"
)

// Link kinds.
const (
	LinkEthernet = "ethernet"
	LinkWiFi     = "wifi"
)

// Link is the interface probes leave by.
type Link struct {
	Iface string
	Kind  string // LinkEthernet, LinkWiFi, or "" when unknown
	// CapacityMbps is the configured wan_capacity_mbps, else 0. The
	// interface's own link speed is not used: it is rarely the bottleneck
	// (a 10 GbE port behind a 2 Gbps line), and too high a capacity hides a
	// batch that filled the line.
	CapacityMbps float64
}

// DetectLink finds the default-route interface, unless the config names
// one, and what kind of link it is.
func DetectLink(cfg *config.Config) Link {
	l := Link{Iface: cfg.Context.Interface}
	if l.Iface == "" {
		l.Iface = defaultInterface()
	}
	if l.Iface != "" {
		l.Kind = linkKind(l.Iface)
	}
	l.CapacityMbps = cfg.Context.WANCapacityMbps
	return l
}

// parseProcRoute returns the interface of the IPv4 default route in a
// /proc/net/route table.
func parseProcRoute(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && fs[1] == "00000000" {
			return fs[0]
		}
	}
	return ""
}

// parseHardwarePorts reads `networksetup -listallhardwareports` output into
// device -> link kind; devices that are neither Wi-Fi nor Ethernet are left
// out.
func parseHardwarePorts(out string) map[string]string {
	kinds := map[string]string{}
	port := ""
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "Hardware Port: "); ok {
			port = v
			continue
		}
		if dev, ok := strings.CutPrefix(line, "Device: "); ok {
			switch {
			case port == "Wi-Fi" || port == "AirPort":
				kinds[dev] = LinkWiFi
			case strings.Contains(port, "Ethernet") || strings.Contains(port, "LAN"):
				kinds[dev] = LinkEthernet
			}
		}
	}
	return kinds
}
