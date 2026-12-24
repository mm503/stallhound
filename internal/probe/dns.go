package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mm503/stallhound/internal/record"
)

// Resolver resolves targets through the system resolver and one fixed public
// resolver, and remembers which CDN each name was steered to.
type Resolver struct {
	system *net.Resolver
	public *net.Resolver
	// reserved addresses belong to the second line (plugins.alt_path): no
	// lookup returns one, whatever name it is for.
	reserved []netip.Addr
	mu       sync.Mutex
	cdn      map[string]string // host -> last CDN guess
}

// NewResolver uses publicAddr (host:port) as the fixed public resolver, and
// keeps the reserved addresses out of every answer.
func NewResolver(publicAddr string, reserved []netip.Addr) *Resolver {
	return &Resolver{
		reserved: reserved,
		system:   net.DefaultResolver,
		public: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, publicAddr)
		}},
		cdn: map[string]string{},
	}
}

// NoAddressError means a name resolves, but not in the family asked for:
// github.com, for one, has no IPv6 address.
type NoAddressError struct {
	Host, Family string
	Err          error
}

func (e *NoAddressError) Error() string {
	rr, fam, other := "A", "IPv4", "IPv6"
	if e.Family == "ipv6" {
		rr, fam, other = "AAAA", "IPv6", "IPv4"
	}
	return fmt.Sprintf("%s has no %s address (no %s record; it does resolve over %s)", e.Host, fam, rr, other)
}

func (e *NoAddressError) Unwrap() error { return e.Err }

// ReservedError means every address of a name is reserved for the second
// line, so no normal test can reach it.
type ReservedError struct{ Host string }

func (e *ReservedError) Error() string {
	return e.Host + " has no other address than the one plugins.alt_path.addresses reserves for the backup line"
}

func ipNetwork(family string) string {
	if family == "ipv6" {
		return "ip6"
	}
	return "ip4"
}

func lookup(ctx context.Context, r *net.Resolver, host, family string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Is4() == (family == "ipv4") {
			return []netip.Addr{a}, nil
		}
		return nil, fmt.Errorf("%s is not an %s address", host, family)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := r.LookupNetIP(ctx, ipNetwork(family), host)
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		// Go reports a name with no record of this family as "no such
		// host", which reads like a broken resolver. Say which it is.
		other := "ipv6"
		if family == "ipv6" {
			other = "ipv4"
		}
		if alt, aerr := r.LookupNetIP(ctx, ipNetwork(other), host); aerr == nil && len(alt) > 0 {
			return nil, &NoAddressError{Host: host, Family: family, Err: err}
		}
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	return addrs, err
}

// Lookup resolves host for one family through the system resolver.
func (r *Resolver) Lookup(ctx context.Context, host, family string) ([]netip.Addr, error) {
	addrs, err := lookup(ctx, r.system, host, family)
	if err != nil {
		return addrs, err
	}
	free := r.unreserved(addrs)
	if len(free) == 0 && len(addrs) > 0 {
		return nil, &ReservedError{host}
	}
	return free, nil
}

func (r *Resolver) unreserved(addrs []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return slices.Contains(r.reserved, a) })
}

var cdnSuffixes = []struct{ suffix, cdn string }{
	{"fastly.net.", "fastly"}, {"fastlylb.net.", "fastly"}, {"githubusercontent.com.", "fastly"},
	{"cloudfront.net.", "cloudfront"}, {"cloudflare.net.", "cloudflare"}, {"cloudflare.com.", "cloudflare"},
	{"akamai.net.", "akamai"}, {"akamaiedge.net.", "akamai"}, {"edgekey.net.", "akamai"},
	{"edgesuite.net.", "akamai"}, {"akadns.net.", "akamai"},
}

func guessCDN(cname string) string {
	for _, s := range cdnSuffixes {
		if strings.HasSuffix(cname, s.suffix) {
			return s.cdn
		}
	}
	return ""
}

// Probe resolves host through both resolvers for one family and returns the
// DNS observation, plus a steering event when the name moved to another CDN.
func (r *Resolver) Probe(ctx context.Context, target, host, family string) (sys []netip.Addr, obs []record.Obs, err error) {
	sys, err = r.Lookup(ctx, host, family)
	if _, perr := netip.ParseAddr(host); perr == nil {
		return sys, nil, err
	}
	pub, _ := lookup(ctx, r.public, host, family)
	pub = r.unreserved(pub)
	o := record.Obs{TS: time.Now(), Kind: record.ObsDNS, Target: target, Family: family, Detail: host}
	for _, a := range sys {
		o.SystemIPs = append(o.SystemIPs, a.String())
	}
	for _, a := range pub {
		o.PublicIPs = append(o.PublicIPs, a.String())
	}
	// Rotating answers differ all the time; only disjoint sets are notable.
	if len(sys) > 0 && len(pub) > 0 {
		o.Disagree = !slices.ContainsFunc(sys, func(a netip.Addr) bool { return slices.Contains(pub, a) })
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	if cname, cerr := r.system.LookupCNAME(cctx, host); cerr == nil {
		o.CNAME = cname
	}
	cancel()
	obs = append(obs, o)
	if cdn := guessCDN(o.CNAME); cdn != "" {
		r.mu.Lock()
		prev := r.cdn[host]
		r.cdn[host] = cdn
		r.mu.Unlock()
		if prev != "" && prev != cdn {
			obs = append(obs, record.Obs{TS: o.TS, Kind: record.ObsEvent, Target: target, Event: record.EventSteering,
				Detail: fmt.Sprintf("%s moved from %s to %s", host, prev, cdn)})
		}
	}
	return sys, obs, err
}

// ASNResolver maps an IP to its origin ASN with Team Cymru's DNS service,
// caching every answer. Only edge IP addresses are sent.
type ASNResolver struct {
	enabled bool
	mu      sync.Mutex
	cache   map[netip.Addr]int
}

func NewASNResolver(enabled bool) *ASNResolver {
	return &ASNResolver{enabled: enabled, cache: map[netip.Addr]int{}}
}

// Lookup returns the ASN, or 0 when unknown.
func (r *ASNResolver) Lookup(ctx context.Context, ip netip.Addr) int {
	if r == nil || !r.enabled || !ip.IsValid() || ip.IsPrivate() || ip.IsLoopback() {
		return 0
	}
	r.mu.Lock()
	asn, ok := r.cache[ip]
	r.mu.Unlock()
	if ok {
		return asn
	}
	var name string
	if ip.Is4() {
		b := ip.As4()
		name = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	} else {
		b := ip.As16()
		var sb strings.Builder
		for i := 15; i >= 0; i-- {
			fmt.Fprintf(&sb, "%x.%x.", b[i]&0xf, b[i]>>4)
		}
		name = sb.String() + "origin6.asn.cymru.com"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	txt, err := net.DefaultResolver.LookupTXT(ctx, name)
	if err == nil && len(txt) > 0 { // "54113 | 185.199.108.0/22 | US | ..."
		first, _, _ := strings.Cut(txt[0], "|")
		asn, _ = strconv.Atoi(strings.Fields(first + " 0")[0])
	}
	if err == nil || ctx.Err() == nil { // cache answers and NXDOMAIN, not timeouts
		r.mu.Lock()
		r.cache[ip] = asn
		r.mu.Unlock()
	}
	return asn
}
