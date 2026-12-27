package resolve

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/patrickmn/go-cache"
	"go4.org/netipx"
)

func TestVPNDNSFallbackPolicy(t *testing.T) {
	t.Run("with recovery", func(t *testing.T) { testVPNDNSFallback(t, true) })
	t.Run("without recovery", func(t *testing.T) { testVPNDNSFallback(t, false) })
}

func testVPNDNSFallback(t *testing.T, recovery bool) {
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	set, err := b.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	var secondary, waits atomic.Int32
	r := &Resolver{useRemoteDNS: true, remoteUDPResolver: failingNetResolver(), remoteTCPResolver: failingNetResolver(),
		domainIndex: newDomainResourceIndex(client.DomainResources{".internal.test": {{AppID: "vpn"}}}),
		dnsCache:    cache.New(time.Minute, 0),
		secondaryResolver: &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			secondary.Add(1)
			return nil, errors.New("secondary failed")
		}}}
	defer r.Close()
	var wait func(context.Context) bool
	var wantWaits int32
	if recovery {
		wait = func(context.Context) bool { waits.Add(1); return true }
		wantWaits = 2
	}
	r.ProtectVPNDomains(set, wait)
	_, _ = r.cacheFirstIP("learned.test", []net.IP{net.ParseIP("10.0.0.5")}, nil)
	r.dnsCache.Flush()
	for _, host := range []string{"learned.test", "host.internal.test"} {
		_, _, err := r.Resolve(context.Background(), host)
		if !errors.Is(err, ErrVPNDNS) {
			t.Fatalf("%s: %v", host, err)
		}
	}
	if secondary.Load() != 0 || waits.Load() != wantWaits {
		t.Fatalf("secondary %d waits %d", secondary.Load(), waits.Load())
	}
	r.vpn.remember("other.test", net.ParseIP("10.0.1.5"))
	_, _, _ = r.Resolve(context.Background(), "other.test")
	if secondary.Load() == 0 {
		t.Fatal("ordinary fallback disabled")
	}
}
