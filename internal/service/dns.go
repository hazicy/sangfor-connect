package service

import (
	"context"
	"fmt"
	"net"

	"github.com/hazicy/sangfor-connect/internal/hook"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/resolve"
	"github.com/miekg/dns"
)

type DNSServer struct {
	resolver *resolve.Resolver
	localDNS []net.IP
}

func (d DNSServer) serveDNSRequest(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Compress = false

	_ = d.handleSingleDNSResolve(context.Background(), r, m)

	_ = w.WriteMsg(m)
}

func (d DNSServer) HandleDnsMsg(ctx context.Context, requestMsg *dns.Msg) (*dns.Msg, error) {
	resMsg := new(dns.Msg)
	resMsg.SetReply(requestMsg)
	resMsg.Compress = false

	err := d.handleSingleDNSResolve(ctx, requestMsg, resMsg)
	return resMsg, err
}

func (d DNSServer) CheckDnsHijack(dstIP net.IP) bool {
	for _, ip := range d.localDNS {
		if ip.Equal(dstIP) {
			return false
		}
	}
	return true
}

func (d DNSServer) handleSingleDNSResolve(ctx context.Context, requestMsg *dns.Msg, resMsg *dns.Msg) error {
	switch requestMsg.Opcode {
	case dns.OpcodeQuery:
		for _, q := range requestMsg.Question {
			name := q.Name
			if len(name) > 1 && name[len(name)-1] == '.' {
				name = name[:len(name)-1]
			}

			switch q.Qtype {
			case dns.TypeA:
				if _, ip, err := d.resolver.Resolve(ctx, name); err == nil {
					if ip.To4() != nil {
						rr, err := dns.NewRR(fmt.Sprintf("%s A %s", q.Name, ip))
						if err == nil {
							resMsg.Answer = append(resMsg.Answer, rr)
						}
					}
				}
			case dns.TypeAAAA:
				if _, ip, err := d.resolver.Resolve(ctx, name); err == nil {
					if ip.To4() == nil {
						rr, err := dns.NewRR(fmt.Sprintf("%s AAAA %s", q.Name, ip))
						if err == nil {
							resMsg.Answer = append(resMsg.Answer, rr)
						}
					}
				}
			}
		}
	}
	return nil
}

func NewDnsServer(resolver *resolve.Resolver, dnsServers []string) DNSServer {
	netIPs := make([]net.IP, 0, len(dnsServers))
	for _, dnsServer := range dnsServers {
		if ip := net.ParseIP(dnsServer); ip != nil {
			netIPs = append(netIPs, ip)
		}
	}
	return DNSServer{resolver: resolver, localDNS: netIPs}
}

func StartDNS(addr string, d DNSServer, fail func(error)) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(d.serveDNSRequest), NotifyStartedFunc: func() { close(ready) }}
	done := make(chan error, 1)
	go func() {
		err := server.ActivateAndServe()
		done <- err
		if err != nil {
			fail(fmt.Errorf("DNS %s: %w", addr, err))
		}
	}()
	select {
	case err := <-done:
		_ = pc.Close()
		return err
	case <-ready:
		hook.RegisterTerminalFunc("CloseDNSListener", func(context.Context) error { return server.Shutdown() })
		log.Printf("DNS server listening on %s", pc.LocalAddr())
		return nil
	}
}
