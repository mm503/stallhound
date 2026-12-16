package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinOnly(t *testing.T) {
	c, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"debian-fastly", "cloudflare-down", "cloudflare-up", "leaseweb-dal",
		"clouvider-dal", "hetzner-ash", "leaseweb-long", "github-ssh", "ghcr-tls", "icmp-cloudflare", "icmp-github", "mlab"} {
		if c.Target(name) == nil {
			t.Errorf("built-in target %s missing", name)
		}
	}
	if got := c.Target("debian-fastly").Flows; got != 8 {
		t.Errorf("defaults not applied to built-ins: flows = %d", got)
	}
	// Hetzner's speed-test servers answer HTTP 429 to a third concurrent
	// connection from one address, so a default batch of 8 is always refused.
	if got := c.Target("hetzner-ash").Flows; got != 2 {
		t.Errorf("hetzner-ash flows = %d, want 2: the server refuses more at once", got)
	}
}

func TestUserTargetReplacesBuiltin(t *testing.T) {
	c, err := Parse([]byte(`
targets:
  - {name: debian-fastly, group: fastly, kind: http_parallel, url: "https://example.com/big", flows: 4}
  - {name: mine, group: mine, kind: http_parallel, url: "https://example.org/big"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Target("debian-fastly").URL != "https://example.com/big" || c.Target("debian-fastly").Flows != 4 {
		t.Errorf("user target did not replace the built-in: %+v", c.Target("debian-fastly"))
	}
	if c.Target("mine") == nil || c.Target("cloudflare-down") == nil {
		t.Error("user target not added, or built-ins lost")
	}
}

func TestBuiltinOff(t *testing.T) {
	c, err := Parse([]byte("builtin_targets: false\ntargets: [{name: a, kind: icmp, addr: 1.1.1.1}]"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Targets) != 1 {
		t.Errorf("%d targets, want only the user's one", len(c.Targets))
	}
}

func TestAgentKeysRefused(t *testing.T) {
	for _, y := range []string{
		`listen: ":9799"`,
		`data_dir: /var/lib/stallhound`,
		`budget: {daily_bytes: 1GiB}`,
		`capture: {window: 60s}`,
		`context: {every: 60s}`,
		`targets: [{name: x, kind: http_parallel, url: "https://example.com/f", every: 15m}]`,
	} {
		_, err := Parse([]byte(y))
		if err == nil || !strings.Contains(err.Error(), "old background agent") {
			t.Errorf("%s: err = %v, want a message naming the old background agent", y, err)
		}
	}
}

func TestLoadMissingDefaultUsesBuiltins(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SUDO_USER", "")
	c, path, err := Load("")
	if err != nil || path != "" || c.Target("debian-fastly") == nil {
		t.Fatalf("Load(\"\") = %v, %q, %v; want built-ins, no path, no error", c != nil, path, err)
	}
}

func TestLoadDefaultFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("SUDO_USER", "")
	p := filepath.Join(dir, "stallhound", "config.yaml")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("targets: [{name: mine, kind: icmp, addr: 1.1.1.1}]"), 0o644)
	c, path, err := Load("")
	if err != nil || path != p || c.Target("mine") == nil {
		t.Fatalf("Load(\"\") = %v, %q, %v; want the file at %s", c != nil, path, err, p)
	}
}

func TestLoadExplicitMissingIsAnError(t *testing.T) {
	if _, _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("a missing -config file must be an error")
	}
}
