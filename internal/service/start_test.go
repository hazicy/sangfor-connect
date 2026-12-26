package service

import (
	"net"
	"strings"
	"testing"
)

func TestListenerConflicts(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	if err := StartTCPForwarding(nil, tcp.Addr().String(), "192.0.2.1:53", nil); err == nil {
		t.Fatal("TCP bind conflict ignored")
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	addr := udp.LocalAddr().String()
	if err := StartDNS(addr, DNSServer{}, nil); err == nil {
		t.Fatal("DNS bind conflict ignored")
	}
	if err := StartUDPForwarding(nil, addr, "192.0.2.1:53"); err == nil {
		t.Fatal("UDP bind conflict ignored")
	}
	if err := StartShadowsocks(nil, "ss://AEAD_AES_128_GCM:test@"+addr); err == nil {
		t.Fatal("Shadowsocks UDP conflict ignored")
	} else if _, ok := err.(*net.OpError); !ok && !strings.Contains(err.Error(), "listen udp") {
		t.Fatal(err)
	}
	again, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal("Shadowsocks leaked TCP socket:", err)
	}
	again.Close()
}

func TestDNSExclusions(t *testing.T) {
	d := NewDnsServer(nil, []string{"192.0.2.1", "auto", "192.0.2.2"})
	if len(d.localDNS) != 2 || d.CheckDnsHijack(net.ParseIP("192.0.2.2")) || !d.CheckDnsHijack(net.ParseIP("192.0.2.3")) {
		t.Fatal(d.localDNS)
	}
}
