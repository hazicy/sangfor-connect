package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/internal/diagnostics"
	"github.com/hazicy/sangfor-connect/internal/stack"
	"github.com/hazicy/sangfor-connect/internal/underlay"
	"github.com/miekg/dns"
)

// Keep actual listener addresses (including OS-selected ports), never credentials.
type networkProbes struct {
	socks, http, dns, domain string
	stack                    stack.Stack
}

func (p networkProbes) collector(vpn client.Client, m *underlay.Meter, tcpOnly bool) diagnostics.Collect {
	ready := time.Now()
	return func(s *diagnostics.Snapshot, doctor bool) {
		s.SOCKS, s.HTTP, s.DNS = p.socks, p.http, p.dns
		s.Download, s.Upload = m.Download.Load(), m.Upload.Load()
		s.Interface = m.InterfaceName()
		if ip, err := vpn.IP(); err == nil && ip != nil {
			s.VirtualIP = ip.String()
		}
		s.Session = "startup " + ready.Format(time.RFC3339)
		if r, ok := vpn.(interface {
			LastSessionCheck() int64
			TunnelSummary() (string, uint64, string)
		}); ok {
			s.Tunnel, s.Reconnects, s.Details = r.TunnelSummary()
			if ts := r.LastSessionCheck(); ts > 0 {
				s.Session = "last confirmed " + time.Unix(ts, 0).Format(time.RFC3339)
			} else if ts < 0 {
				s.Session = "invalid"
			}
		}
		if tcpOnly {
			s.Tunnel = "on-demand TCP"
		}
		if !doctor {
			return
		}
		s.Add("后台配置", "OK", s.Protocol+" · "+s.Gateway)
		if s.Session == "invalid" {
			s.Add("会话", "FAIL", "会话已失效，请重新登录")
		} else {
			s.Add("会话", "INFO", s.Session+"（未主动刷新）")
		}
		checkGateway(s, m.Dialer)
		p.checkDNS(s, tcpOnly)
		switch s.Tunnel {
		case "connected":
			s.Add("隧道", "OK", "connected")
		case "idle", "on-demand TCP", "":
			s.Add("隧道", "SKIP", "当前没有可验证的常驻隧道")
		default:
			s.Add("隧道", "FAIL", s.Tunnel+"，请检查网络并查看 sconnect logs")
		}
		checkProxy(s, "SOCKS5", p.socks)
		checkProxy(s, "HTTP", p.http)
	}
}

func checkGateway(s *diagnostics.Snapshot, d *underlay.Dialer) {
	start := time.Now()
	conn, err := d.DialTimeout("tcp", s.Gateway, 3*time.Second)
	if err != nil {
		s.Add("网关 TCP", "FAIL", fmt.Sprintf("%v，请检查网关、端口和网络", err))
		return
	}
	conn.Close()
	s.Add("网关 TCP", "OK", fmt.Sprintf("%s · %s", s.Gateway, time.Since(start).Round(time.Millisecond)))
}

// Prefer a concrete VPN resource over a wildcard or an invented hostname.
func probeDomain(resources client.DomainResources) string {
	var chosen string
	for name := range resources {
		if strings.HasPrefix(name, ".") || strings.Contains(name, "*") || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
			continue
		}
		if _, ok := dns.IsDomainName(name); ok && (chosen == "" || name < chosen) {
			chosen = name
		}
	}
	return chosen
}

// Query only the configured VPN DNS server. Never fall back to the system resolver.
func (p networkProbes) checkDNS(s *diagnostics.Snapshot, tcpOnly bool) {
	if p.dns == "" {
		s.Add("VPN DNS", "SKIP", "未启用远程 DNS")
		return
	}
	ip := net.ParseIP(p.dns)
	if ip == nil {
		s.Add("VPN DNS", "FAIL", "请检查 remote_dns_server 地址")
		return
	}
	var lastErr error
	for _, network := range []string{"udp", "tcp"} {
		if tcpOnly && network == "udp" {
			continue
		}
		lastErr = p.dnsQuery(ip, network)
		if lastErr == nil {
			detail := p.dns + " (" + network + ")"
			if p.domain != "" {
				detail += " · " + p.domain
			} else {
				detail += " · NS 查询，未提供具体内网域名"
			}
			s.Add("VPN DNS", "OK", detail)
			return
		}
	}
	s.Add("VPN DNS", "FAIL", fmt.Sprintf("%s %s %v，请检查隧道及 DNS 策略", p.dns, p.domain, lastErr))
}

func (p networkProbes) dnsQuery(ip net.IP, network string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	if network == "udp" {
		conn, err = p.stack.DialUDP(ctx, &net.UDPAddr{IP: ip, Port: 53})
	} else {
		conn, err = p.stack.DialTCP(ctx, &net.TCPAddr{IP: ip, Port: 53})
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	q := new(dns.Msg).SetQuestion(".", dns.TypeNS)
	if p.domain != "" {
		q.SetQuestion(dns.Fqdn(p.domain), dns.TypeA)
	}
	answer, _, err := (&dns.Client{Net: network}).ExchangeWithConnContext(ctx, q, &dns.Conn{Conn: conn})
	if err != nil {
		return err
	}
	if !answer.Response || answer.Truncated || answer.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("DNS %s", dns.RcodeToString[answer.Rcode])
	}
	for _, rr := range answer.Answer {
		if rr.Header().Rrtype == q.Question[0].Qtype {
			return nil
		}
	}
	return fmt.Errorf("未返回 %s 记录", dns.TypeToString[q.Question[0].Qtype])
}

func checkProxy(s *diagnostics.Snapshot, name, addr string) {
	if addr == "" {
		s.Add(name, "SKIP", "未启用")
		return
	}
	host, port, err := net.SplitHostPort(addr)
	if err == nil {
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		addr = net.JoinHostPort(host, port)
		err = probeProxy(name, addr)
	}
	if err != nil {
		s.Add(name, "FAIL", fmt.Sprintf("%s %v，请检查代理监听地址和日志", addr, err))
		return
	}
	s.Add(name, "OK", addr)
}

func probeProxy(name, addr string) error {
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if name == "SOCKS5" {
		if _, err = conn.Write([]byte{5, 2, 0, 2}); err != nil {
			return err
		}
		var b [2]byte
		if _, err = io.ReadFull(conn, b[:]); err != nil {
			return err
		}
		if b[0] != 5 || b[1] != 0 && b[1] != 2 {
			return fmt.Errorf("SOCKS5 negotiation failed")
		}
		return nil
	}
	// Go's HTTP server handles OPTIONS * locally without contacting an upstream.
	if _, err = io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
