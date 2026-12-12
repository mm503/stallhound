package probe

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mm503/stallhound/internal/config"
	"github.com/mm503/stallhound/internal/record"
)

// DefaultInterface returns the interface of the IPv4 default route, read
// from /proc/net/route, or "" when it cannot be determined.
func DefaultInterface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && fs[1] == "00000000" {
			return fs[0]
		}
	}
	return ""
}

// ContextReader reads the local interface counters each interval and turns
// them into rates, a WAN load ratio and an error delta.
type ContextReader struct {
	Iface    string
	capMbps  float64
	prev     map[string]uint64
	prevTime time.Time
}

// NewContextReader picks the interface and capacity from the configuration,
// falling back to the default-route interface and its link speed.
func NewContextReader(cfg *config.Config) *ContextReader {
	c := &ContextReader{Iface: cfg.Context.Interface, capMbps: cfg.Context.WANCapacityMbps}
	if c.Iface == "" {
		c.Iface = DefaultInterface()
	}
	if c.capMbps == 0 && c.Iface != "" {
		if v, ok := readUint(filepath.Join("/sys/class/net", c.Iface, "speed")); ok && v < 1e6 {
			c.capMbps = float64(v)
		}
	}
	return c
}

// CapacityMbps is the WAN capacity load ratios are computed against: the
// configured wan_capacity_mbps, else the interface's link speed, else 0.
func (c *ContextReader) CapacityMbps() float64 { return c.capMbps }

func readUint(path string) (uint64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

var counterNames = []string{"rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped", "rx_crc_errors"}

// Read returns a context observation; rate fields are absent on the first
// call and where the counters cannot be read.
func (c *ContextReader) Read() record.Obs {
	now := time.Now()
	o := record.Obs{TS: now, Kind: record.ObsContext, Iface: c.Iface}
	if c.Iface == "" {
		return o
	}
	cur := map[string]uint64{}
	for _, n := range counterNames {
		if v, ok := readUint(filepath.Join("/sys/class/net", c.Iface, "statistics", n)); ok {
			cur[n] = v
		}
	}
	if len(cur) == 0 {
		return o
	}
	if c.prev != nil {
		dt := now.Sub(c.prevTime).Seconds()
		delta := func(n string) uint64 {
			if cur[n] < c.prev[n] {
				return 0 // counter reset
			}
			return cur[n] - c.prev[n]
		}
		if dt > 0 {
			rx := float64(delta("rx_bytes")) * 8 / dt / 1e6
			tx := float64(delta("tx_bytes")) * 8 / dt / 1e6
			o.RxMbps, o.TxMbps = &rx, &tx
			if c.capMbps > 0 {
				o.WANLoad = new(max(rx, tx) / c.capMbps)
			}
		}
		var errs uint64
		for _, n := range counterNames[2:] {
			errs += delta(n)
		}
		o.IfErrors = &errs
	}
	c.prev, c.prevTime = cur, now
	return o
}
