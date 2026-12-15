package probe

import (
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/config"
)

func TestParseProcRoute(t *testing.T) {
	const table = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	0001A8C0	00000000	0001	0	0	0	00FFFFFF	0	0	0
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
`
	if got := parseProcRoute(strings.NewReader(table)); got != "eth0" {
		t.Errorf("default interface = %q, want eth0", got)
	}
}

func TestParseHardwarePorts(t *testing.T) {
	const out = `
Hardware Port: Ethernet
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:00

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: aa:bb:cc:dd:ee:01

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: N/A
`
	got := parseHardwarePorts(out)
	if got["en0"] != LinkEthernet || got["en1"] != LinkWiFi || got["bridge0"] != "" {
		t.Errorf("kinds = %v", got)
	}
}

func TestDetectLinkHonoursConfig(t *testing.T) {
	cfg, err := config.Parse([]byte("builtin_targets: false\ncontext: {interface: lo-test, wan_capacity_mbps: 2500}\ntargets: [{name: a, kind: icmp, addr: 1.1.1.1}]"))
	if err != nil {
		t.Fatal(err)
	}
	l := DetectLink(cfg)
	if l.Iface != "lo-test" || l.CapacityMbps != 2500 {
		t.Errorf("link = %+v, want the configured interface and capacity", l)
	}
}
