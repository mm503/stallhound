package probe

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/mm503/stallhound/internal/record"
)

// reservedEnv reserves 127.0.0.1, the only IPv4 address of "localhost", so a
// name whose every address is reserved can be tested without a network.
func reservedEnv(t *testing.T, target string) *Env {
	t.Helper()
	e := testEnv(t, target)
	e.DNS.reserved = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	return e
}

func TestReservedAddressesLeaveEveryLookup(t *testing.T) {
	r := NewResolver("127.0.0.1:1", []netip.Addr{netip.MustParseAddr("192.0.2.1")})
	got := r.unreserved([]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")})
	if fmt.Sprint(got) != "[192.0.2.2]" {
		t.Errorf("left = %v, want only the address that is not reserved", got)
	}
	e := reservedEnv(t, "  - {name: x, kind: icmp, addr: 127.0.0.9}\n")
	for _, host := range []string{"localhost", "127.0.0.1"} {
		_, err := e.DNS.Lookup(context.Background(), host, "ipv4")
		var rsv *ReservedError
		if !errors.As(err, &rsv) || !strings.Contains(err.Error(), "plugins.alt_path.addresses") {
			t.Errorf("%s: err = %v, want one that names the setting", host, err)
		}
	}
}

// The small preparing requests must not use the second line either.
func TestPreparingRequestAvoidsReservedAddresses(t *testing.T) {
	srv := rangeServer(t)
	u, _ := url.Parse(srv.URL)
	link := "http://localhost:" + u.Port()
	target := fmt.Sprintf("  - {name: lo, group: g, kind: http_parallel, url: %q, range: 1MiB, families: [ipv4]}\n", link)

	resp, err := testEnv(t, target).plainClient("ipv4").Get(link)
	if err != nil || resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("nothing reserved: %v", err)
	}
	resp.Body.Close()

	e := reservedEnv(t, target)
	_, err = e.plainClient("ipv4").Get(link)
	var rsv *ReservedError
	if !errors.As(err, &rsv) {
		t.Errorf("reserved: err = %v, want ReservedError", err)
	}
	var un *ErrUnsuitable
	if err := e.Validate(context.Background(), e.Cfg.Target("lo"), "ipv4"); !errors.As(err, &un) || !strings.Contains(err.Error(), "plugins.alt_path.addresses") {
		t.Errorf("validate: err = %v, want the target skipped with a reason that names the setting", err)
	}
	b := e.RunParallel(context.Background(), e.Cfg.Target("lo"), "ipv4", BatchOpts{})
	if b.SetupErr == "" || b.Conns[0].ErrKind != record.ErrDNS {
		t.Errorf("batch: setup error %q, kind %s; want a lookup failure", b.SetupErr, b.Conns[0].ErrKind)
	}
}
