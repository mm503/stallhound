//go:build darwin

package probe

import (
	"os/exec"
	"strings"
	"testing"
)

func TestDefaultInterfaceDarwin(t *testing.T) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		t.Skip("no default route")
	}
	want := ""
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			want = v
		}
	}
	if got := defaultInterface(); got != want {
		t.Errorf("defaultInterface() = %q, route says %q", got, want)
	}
}
