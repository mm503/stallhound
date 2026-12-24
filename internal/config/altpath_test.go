package config

import (
	"strings"
	"testing"
)

func TestAltPathAddresses(t *testing.T) {
	c, err := Parse([]byte(`
plugins:
  alt_path:
    addresses:
      Speed.Cloudflare.com: 172.67.70.1
      deb.debian.org: "::ffff:151.101.194.132"
`))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Plugins.AltPath
	for host, want := range map[string]string{"speed.cloudflare.com": "172.67.70.1", "DEB.debian.org": "151.101.194.132"} {
		if ip, ok := a.Address(host); !ok || ip.String() != want {
			t.Errorf("%s: %s, %v; want %s", host, ip, ok, want)
		}
	}
	if _, ok := a.Address("example.com"); ok || len(a.Reserved()) != 2 {
		t.Errorf("reserved = %v, want the two addresses given", a.Reserved())
	}
	if _, err := c.NewURLTarget("x", "https://172.67.70.1/f"); err == nil || !strings.Contains(err.Error(), "alt_path.addresses") {
		t.Errorf("a URL on a reserved address: err = %v", err)
	}
	// With no plugin nothing is reserved.
	c, _ = Parse(nil)
	if _, ok := c.Plugins.AltPath.Address("deb.debian.org"); ok || len(c.Plugins.AltPath.Reserved()) != 0 {
		t.Error("addresses are reserved with no alt_path plugin")
	}
}

func TestAltPathRefusals(t *testing.T) {
	const plugin = "plugins: {alt_path: {addresses: {a.example: 192.0.2.1}}}\n"
	for name, c := range map[string]struct{ yaml, want string }{
		"neither":         {"plugins: {alt_path: {}}", "set addresses or source_ip"},
		"both":            {"plugins: {alt_path: {source_ip: 192.0.2.9, addresses: {a.example: 192.0.2.1}}}", "not both"},
		"not an address":  {"plugins: {alt_path: {addresses: {a.example: b.example}}}", `a.example: "b.example" is not an IP address`},
		"bad source":      {"plugins: {alt_path: {source_ip: nope}}", `source_ip "nope" is not an IP address`},
		"twice":           {"plugins: {alt_path: {addresses: {a.example: 192.0.2.1, b.example: 192.0.2.1}}}", "a.example and b.example have the same address"},
		"name twice":      {"plugins: {alt_path: {addresses: {A.example: 192.0.2.1, a.example: 192.0.2.2}}}", "A.example and a.example are the same name"},
		"ping target":     {plugin + "targets: [{name: p, kind: icmp, addr: 192.0.2.1}]", "target p: 192.0.2.1 is reserved"},
		"connect target":  {plugin + `targets: [{name: c, kind: tcp_connect, addr: "192.0.2.1:443"}]`, "target c: 192.0.2.1 is reserved"},
		"download target": {plugin + `targets: [{name: d, kind: http_parallel, url: "https://192.0.2.1/f"}]`, "target d: 192.0.2.1 is reserved"},
	} {
		if _, err := Parse([]byte(c.yaml)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}
