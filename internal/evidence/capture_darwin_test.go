//go:build darwin

package evidence

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/config"
)

// Without root or ChmodBPF, Start must fail with a message that says so,
// never panic. With access, it must be running.
func TestStartDarwin(t *testing.T) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		t.Skip("no default route")
	}
	iface := ""
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			iface = v
		}
	}
	cfg, _ := config.Parse([]byte("builtin_targets: false\ntargets: [{name: a, kind: icmp, addr: 1.1.1.1}]"))
	c := NewCapturer(cfg.Capture)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.Start(ctx, iface); err != nil {
		if !strings.Contains(err.Error(), "/dev/bpf") && !strings.Contains(err.Error(), "Ethernet") {
			t.Fatalf("unhelpful error: %v", err)
		}
		t.Skipf("capture not available here: %v", err)
	}
	if !c.Running() {
		t.Fatal("Start returned nil but the capture is not running")
	}
}
