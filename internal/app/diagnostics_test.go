package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/internal/diagnostics"
	"github.com/miekg/dns"
)

func TestProxyChecks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("probe reached proxy upstream") }))
	defer server.Close()
	if err := probeProxy("HTTP", server.Listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	for _, method := range []byte{0, 2, 255} {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			var hello [4]byte
			if _, err = io.ReadFull(c, hello[:]); err == nil && hello == [4]byte{5, 2, 0, 2} {
				_, _ = c.Write([]byte{5, method})
			}
		}()
		err = probeProxy("SOCKS5", l.Addr().String())
		l.Close()
		if (err != nil) != (method == 255) {
			t.Fatalf("method %d: %v", method, err)
		}
	}
}

type probeStack struct{}

func (probeStack) DialUDP(context.Context, *net.UDPAddr) (net.Conn, error) {
	return nil, errors.New("udp offline")
}
func (probeStack) DialTCP(_ context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if addr.String() != "10.0.0.1:53" {
		return nil, errors.New("unexpected DNS address")
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		c := &dns.Conn{Conn: b}
		query, err := c.ReadMsg()
		if err != nil || query.Question[0].Name != "portal.internal." {
			return
		}
		reply := new(dns.Msg).SetReply(query)
		rr, _ := dns.NewRR("portal.internal. 60 IN A 10.0.0.2")
		reply.Answer = []dns.RR{rr}
		_ = c.WriteMsg(reply)
	}()
	return a, nil
}

func TestDoctorVPNDNS(t *testing.T) {
	p := networkProbes{stack: probeStack{}, dns: "10.0.0.1", domain: probeDomain(client.DomainResources{"*.internal": nil, "portal.internal": nil})}
	var s diagnostics.Snapshot
	p.checkDNS(&s, false)
	if len(s.Checks) != 1 || s.Checks[0].Result != "OK" {
		t.Fatal(s.Checks)
	}
}
