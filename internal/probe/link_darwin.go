//go:build darwin

package probe

import (
	"net"
	"os/exec"
	"syscall"

	"golang.org/x/net/route"
)

// defaultInterface reads the IPv4 default route from the routing table.
func defaultInterface() string {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return ""
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return ""
	}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&syscall.RTF_GATEWAY == 0 || len(rm.Addrs) <= syscall.RTAX_DST {
			continue
		}
		if dst, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr); ok && dst.IP == [4]byte{} {
			if ifc, err := net.InterfaceByIndex(rm.Index); err == nil {
				return ifc.Name
			}
		}
	}
	return ""
}

func linkKind(iface string) string {
	out, err := exec.Command("networksetup", "-listallhardwareports").Output()
	if err != nil {
		return ""
	}
	return parseHardwarePorts(string(out))[iface]
}

// linkSpeedMbps is unknown on macOS; set context.wan_capacity_mbps instead.
func linkSpeedMbps(string) float64 { return 0 }
