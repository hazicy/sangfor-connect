package resolve

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/patrickmn/go-cache"
	"go4.org/netipx"
)

// ErrVPNDNS prevents callers from resolving a VPN-only name via a direct dial.
var ErrVPNDNS = errors.New("VPN DNS unavailable")

type vpnDNSPolicy struct {
	resources *netipx.IPSet
	learned   *cache.Cache
	wait      func(context.Context) bool
}

// ProtectVPNDomains configures split DNS before the resolver starts serving.
// Keep only membership beyond the DNS TTL, never stale addresses.
func (r *Resolver) ProtectVPNDomains(resources *netipx.IPSet, wait func(context.Context) bool) {
	r.vpn = &vpnDNSPolicy{resources, cache.New(24*time.Hour, time.Hour), wait}
}

func (p *vpnDNSPolicy) remember(host string, ip net.IP) {
	if p == nil || p.resources == nil {
		return
	}
	addr, ok := netip.AddrFromSlice(ip)
	if ok && addr.Unmap().IsPrivate() && p.resources.Contains(addr.Unmap()) {
		p.learned.SetDefault(host, true)
	} else {
		p.learned.Delete(host)
	}
}

func (r *Resolver) vpnOnly(host string, matched bool) bool {
	if r.vpn == nil {
		return false
	}
	_, known := r.vpn.learned.Get(host)
	return matched || known
}
