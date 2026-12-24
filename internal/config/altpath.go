package config

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// AltPath is how the second internet line is reached. Exactly one of the
// two is set.
type AltPath struct {
	// SourceIP is a second address of this computer that the router sends
	// out the second line.
	SourceIP string `yaml:"source_ip"`
	// Addresses maps a server name to one server address that the router
	// sends out the second line. No normal test uses these addresses.
	Addresses map[string]string `yaml:"addresses"`

	reserved map[string]netip.Addr // Addresses, parsed, by lower-case name
}

// Address is the reserved address for a server name.
func (a *AltPath) Address(host string) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	ip, ok := a.reserved[strings.ToLower(host)]
	return ip, ok
}

// Reserved lists every reserved address.
func (a *AltPath) Reserved() []netip.Addr {
	if a == nil {
		return nil
	}
	return slices.Collect(maps.Values(a.reserved))
}

// check validates the settings and parses the addresses.
func (a *AltPath) check() error {
	switch {
	case a.SourceIP == "" && len(a.Addresses) == 0:
		return errors.New("plugins.alt_path: set addresses or source_ip")
	case a.SourceIP != "" && len(a.Addresses) > 0:
		return errors.New("plugins.alt_path: set addresses or source_ip, not both")
	case a.SourceIP != "":
		if net.ParseIP(a.SourceIP) == nil {
			return fmt.Errorf("plugins.alt_path.source_ip %q is not an IP address", a.SourceIP)
		}
		return nil
	}
	a.reserved = map[string]netip.Addr{}
	by, names := map[netip.Addr]string{}, map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(a.Addresses)) {
		low := strings.ToLower(name)
		if other, ok := names[low]; ok {
			return fmt.Errorf("plugins.alt_path.addresses: %s and %s are the same name", other, name)
		}
		names[low] = name
		ip, err := netip.ParseAddr(a.Addresses[name])
		if err != nil {
			return fmt.Errorf("plugins.alt_path.addresses: %s: %q is not an IP address", name, a.Addresses[name])
		}
		ip = ip.Unmap()
		if other, ok := by[ip]; ok {
			return fmt.Errorf("plugins.alt_path.addresses: %s and %s have the same address %s", other, name, ip)
		}
		by[ip] = name
		a.reserved[low] = ip
	}
	return nil
}

// refuseReserved refuses a target whose own host is a reserved address: its
// normal test would use the second line.
func (a *AltPath) refuseReserved(t *Target) error {
	host := t.Addr
	if h, _, err := net.SplitHostPort(t.Addr); err == nil {
		host = h
	}
	if u, err := url.Parse(t.URL); err == nil && t.URL != "" {
		host = u.Hostname()
	}
	if ip, err := netip.ParseAddr(host); err == nil && slices.Contains(a.Reserved(), ip.Unmap()) {
		return fmt.Errorf("%s is reserved for the backup line by plugins.alt_path.addresses, so it cannot be tested as a target", ip.Unmap())
	}
	return nil
}
