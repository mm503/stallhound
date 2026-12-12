// Package plugins holds the optional context sources: ISP-gateway optics
// and the firewall's gateway status.
package plugins

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mm503/stallhound/internal/config"
)

// Optics scrapes optical receive and transmit power from the ISP gateway's
// status page. Readings are on the gateway's own scale.
type Optics struct {
	cfg    *config.Optics
	rx, tx *regexp.Regexp
	client *http.Client
}

// NewOptics compiles the configured patterns.
func NewOptics(cfg *config.Optics) (*Optics, error) {
	rx, err := regexp.Compile(cfg.RxPattern)
	if err != nil {
		return nil, fmt.Errorf("optics.rx_pattern: %w", err)
	}
	tx, err := regexp.Compile(cfg.TxPattern)
	if err != nil {
		return nil, fmt.Errorf("optics.tx_pattern: %w", err)
	}
	return &Optics{cfg: cfg, rx: rx, tx: tx, client: &http.Client{Timeout: 10 * time.Second}}, nil
}

// Read returns the receive and transmit power; either may be nil when the
// page does not show it.
func (o *Optics) Read(ctx context.Context) (rx, tx *float64, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.cfg.URL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, nil, err
	}
	rx, tx = find(o.rx, body), find(o.tx, body)
	if rx == nil && tx == nil {
		return nil, nil, fmt.Errorf("no optics reading found at %s; adjust plugins.optics.rx_pattern", o.cfg.URL)
	}
	return rx, tx, nil
}

func find(re *regexp.Regexp, body []byte) *float64 {
	m := re.FindSubmatch(body)
	if len(m) < 2 {
		return nil
	}
	v, err := strconv.ParseFloat(string(m[1]), 64)
	if err != nil {
		return nil
	}
	return &v
}

// Gateway reads the firewall's gateway status over SSH.
type Gateway struct{ cfg *config.Gateway }

func NewGateway(cfg *config.Gateway) *Gateway { return &Gateway{cfg} }

var gatewayStates = map[string]bool{"online": true, "offline": true, "down": true, "loss": true, "delay": true,
	"highloss": true, "highdelay": true, "force_down": true, "none": true, "pending": true, "unknown": true}

// ParseGateways reads a status table: the first column is the gateway name
// and one later column is a status word.
func ParseGateways(out string) map[string]string {
	gw := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		fs := strings.Fields(line)
		if len(fs) < 2 {
			continue
		}
		for _, f := range fs[1:] {
			if gatewayStates[strings.ToLower(f)] {
				gw[fs[0]] = strings.ToLower(f)
				break
			}
		}
	}
	return gw
}

// Read returns each gateway's status.
func (g *Gateway) Read(ctx context.Context) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "--",
		g.cfg.SSH, g.cfg.Command).Output()
	if err != nil {
		return nil, fmt.Errorf("gateway status from %s: %w", g.cfg.SSH, err)
	}
	gw := ParseGateways(string(out))
	if len(gw) == 0 {
		return nil, fmt.Errorf("gateway status from %s: no gateways in the output", g.cfg.SSH)
	}
	return gw, nil
}
