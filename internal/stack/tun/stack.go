//go:build !android

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/client/easyconnect"
	"github.com/hazicy/sangfor-connect/internal/hook"
	"github.com/hazicy/sangfor-connect/internal/ippool"
	"github.com/hazicy/sangfor-connect/internal/ipresource"
	"github.com/hazicy/sangfor-connect/internal/localdns"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/resolve"
	"github.com/hazicy/sangfor-connect/internal/tcpip"
	"github.com/miekg/dns"
	tun "github.com/mythologyli/sing-tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	gvisorstack "gvisor.dev/gvisor/pkg/tcpip/stack"
)

const MTU uint32 = 1400
const maxInboundPacketSize = 1500

type Stack struct {
	endpoint            *Endpoint
	tcpListenerEndpoint *TCPListenerEndpoint
	tcpListenerStack    *gvisorstack.Stack
	l3Conn              io.ReadWriteCloser
	resolve             localdns.LocalServer
	ipResources         []client.IPResource
	resourceIndexOnce   sync.Once
	resourceIndex       *ipresource.Index
	resourceCache       *resourceDecisionCache
	ipPool              *ippool.IPPool[[]client.DomainResource]
	fakeIP              bool
}

func (s *Stack) SetupResolve(r localdns.LocalServer) {
	s.resolve = r
}

func (s *Stack) SetupIPPool(ipPool *ippool.IPPool[[]client.DomainResource]) {
	s.ipPool = ipPool
}

func (s *Stack) Start(fail func(error)) error {
	if s.endpoint.client.CanUseTCPTunnel() {
		err := s.CreateTCPListener()
		if err != nil {
			return err
		}
		hook.RegisterTerminalFunc("CloseTUNTCP", func(context.Context) error { s.tcpListenerStack.Close(); return nil })
		s.StartTCPListener()
	}

	var connErr error
	s.l3Conn, connErr = s.endpoint.client.NewL3Conn()
	if connErr != nil {
		return connErr
	}
	hook.RegisterTerminalFunc("CloseL3", func(context.Context) error { return s.l3Conn.Close() })

	// Read from VPN server and send to TUN stack
	go func() {
		buf := make([]byte, maxInboundPacketSize+tun.PacketOffset)
		for {
			n, err := s.l3Conn.Read(buf)
			if err != nil {
				if hook.IsTerminal() {
					return
				}
				fail(err)
				return
			}
			log.DebugPrintf("Recv: read %d bytes", n)
			log.DebugDumpHex(buf[:n])

			err = s.endpoint.Write(buf[:n])
			if err != nil {
				if hook.IsTerminal() {
					return
				} else {
					log.Printf("Error occurred while writing to TUN stack: %v", err)
					fail(err)
					return
				}
			}
		}
	}()

	go s.readTUN(fail)
	return nil
}

func (s *Stack) readTUN(fail func(error)) {
	buf := make([]byte, MTU+tun.PacketOffset)
	for {
		n, err := s.endpoint.Read(buf)
		if err != nil {
			if hook.IsTerminal() {
				return
			} else {
				log.Printf("Error occurred while reading from TUN stack: %v", err)
				fail(err)
				return
			}
		}

		if n < tcpip.IPv4PacketMinLength {
			continue
		}

		// whether this should be a blocking operation?
		packet := buf[tun.PacketOffset:n]
		switch ipVersion := packet[0] >> 4; ipVersion {
		case tcpip.IPv4Version:
			err = s.processIPV4(packet)
		default:
			err = fmt.Errorf("unsupport IP version %d", ipVersion)
		}
		if err != nil {
			if errors.Is(err, easyconnect.ErrSangforShutdown) {
				fail(err)
				return
			}
			log.DebugPrintf("Error occurred while processing IP packet: %v", err)
			continue
		}

	}
}

func (s *Stack) processIPV4(packet tcpip.IPv4Packet) error {
	protocol := ""
	port := -1
	switch packet.Protocol() {
	case tcpip.TCP:
		protocol = "tcp"
		port = int(tcpip.TCPPacket(packet.Payload()).DestinationPort())
	case tcpip.UDP:
		udpPacket := tcpip.UDPPacket(packet.Payload())
		if s.shouldHijackUDPDns(packet, udpPacket) {
			newPacket := make(tcpip.IPv4Packet, len(packet))
			copy(newPacket, packet)
			newUdpPacket := tcpip.UDPPacket(newPacket.Payload())
			// need to be non-blocking
			go s.doHijackUDPDns(newPacket, newUdpPacket)
			return nil
		}

		protocol = "udp"
		port = int(tcpip.UDPPacket(packet.Payload()).DestinationPort())
	case tcpip.ICMP:
		protocol = "icmp"
	default:
		return fmt.Errorf("protocol %d not supported, skip", packet.Protocol())
	}

	domain, resources, ok := s.ipPool.GetDomain(packet.DestinationIP())
	if ok {
		log.DebugPrintf("IP to domain %s", domain)

		if _, matched := client.MatchDomainResource(resources, protocol, port); matched {
			if protocol == "tcp" {
				_, tcpTunnelMatched := client.MatchDomainResourceWhere(resources, protocol, port, func(resource client.DomainResource) bool {
					return !resource.EnableTCPPrefL3
				})
				return s.processIPV4TCP(packet, packet.Payload(), tcpTunnelMatched)
			} else {
				return s.processIPV4UDP(packet, packet.Payload())
			}
		}
	}

	if _, matched := s.matchStaticResource(packet.DestinationIP(), protocol, port); matched {
		if protocol == "icmp" {
			return s.processIPV4ICMP(packet, packet.Payload())
		}
		if protocol == "tcp" {
			_, tcpTunnelMatched := s.resourceIndex.MatchWhere(packet.DestinationIP(), protocol, port, func(resource client.IPResource) bool {
				return !resource.EnableTCPPrefL3
			})
			return s.processIPV4TCP(packet, packet.Payload(), tcpTunnelMatched)
		} else {
			return s.processIPV4UDP(packet, packet.Payload())
		}
	}

	if port != -1 {
		return fmt.Errorf("no VPN resources found for %s:%d, [%s], skip", packet.DestinationIP(), port, protocol)
	} else {
		return fmt.Errorf("no VPN resources found for %s, [%s], skip", packet.DestinationIP(), protocol)
	}
}

func (s *Stack) matchesStaticResource(destination net.IP, protocol string, port int) bool {
	ip, ok := ipresource.IPv4Uint32(destination)
	if !ok {
		return false
	}
	s.resourceIndexOnce.Do(func() {
		s.resourceIndex = ipresource.New(s.ipResources)
		s.resourceCache = newResourceDecisionCache()
	})
	key := resourceDecisionKey{ip: ip, protocol: protocol, port: port}
	if decision, ok := s.resourceCache.get(key); ok {
		return decision
	}
	_, decision := s.resourceIndex.Match(destination, protocol, port)
	s.resourceCache.set(key, decision)
	return decision
}

func (s *Stack) matchStaticResource(destination net.IP, protocol string, port int) (client.IPResource, bool) {
	s.resourceIndexOnce.Do(func() {
		s.resourceIndex = ipresource.New(s.ipResources)
		s.resourceCache = newResourceDecisionCache()
	})
	return s.resourceIndex.Match(destination, protocol, port)
}

func (s *Stack) processIPV4TCP(packet tcpip.IPv4Packet, tcpPacket tcpip.TCPPacket, useTCPTunnel bool) error {
	log.DebugPrintf("receive tcp %s:%d -> %s:%d", packet.SourceIP(), tcpPacket.SourcePort(), packet.DestinationIP(), tcpPacket.DestinationPort())

	if !packet.DestinationIP().IsGlobalUnicast() {
		return s.endpoint.Write(packet)
	}

	if useTCPTunnel && s.endpoint.client.CanUseTCPTunnel() {
		pkt := gvisorstack.NewPacketBuffer(gvisorstack.PacketBufferOptions{
			Payload: buffer.MakeWithData(packet),
		})
		defer pkt.DecRef()
		s.tcpListenerEndpoint.dispatcher.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
		return nil
	}

	return s.writePacket(packet)
}

func (s *Stack) processIPV4UDP(packet tcpip.IPv4Packet, udpPacket tcpip.UDPPacket) error {
	log.DebugPrintf("receive udp %s:%d -> %s:%d", packet.SourceIP(), udpPacket.SourcePort(), packet.DestinationIP(), udpPacket.DestinationPort())

	if !packet.DestinationIP().IsGlobalUnicast() {
		return s.endpoint.Write(packet)
	}

	return s.writePacket(packet)
}

func (s *Stack) processIPV4ICMP(packet tcpip.IPv4Packet, icmpHeader tcpip.ICMPPacket) error {
	log.DebugPrintf("receive icmp %s -> %s", packet.SourceIP(), packet.DestinationIP())
	if icmpHeader.Code() != 0 {
		return nil
	}

	return s.writePacket(packet)
}

// only can handle udp dns query!
func (s *Stack) shouldHijackUDPDns(ipHeader tcpip.IPv4Packet, udpHeader tcpip.UDPPacket) bool {
	if udpHeader.DestinationPort() != 53 {
		return false
	}
	return s.resolve.CheckDnsHijack(ipHeader.DestinationIP())
}

func (s *Stack) doHijackUDPDns(ipHeader tcpip.IPv4Packet, udpHeader tcpip.UDPPacket) {
	log.DebugPrintf("hijack dns %s:%d -> %s:%d", ipHeader.SourceIP(), udpHeader.SourcePort(), ipHeader.DestinationIP(), udpHeader.DestinationPort())
	msg := dns.Msg{}
	if err := msg.Unpack(udpHeader.Payload()); err != nil {
		log.Printf("unpack dns msg error: %v", err)
		return
	}
	ctx := context.Background()
	if s.fakeIP && s.endpoint.client.CanUseTCPTunnel() {
		ctx = context.WithValue(ctx, resolve.ContextKeyFakeIP, true)
	}
	resMsg, err := s.resolve.HandleDnsMsg(ctx, &msg)
	if err != nil {
		log.Printf("hijack dns %s:%d -> %s:%d error: %v", ipHeader.SourceIP(), udpHeader.SourcePort(), ipHeader.DestinationIP(), udpHeader.DestinationPort(), err)
		return
	}

	resByte, err := resMsg.Pack()
	if err != nil {
		log.Printf("pack dns msg error: %v", err)
		return
	}

	totalLen := int(ipHeader.HeaderLen()) + tcpip.UDPHeaderSize + len(resByte)

	newPacket := make(tcpip.IPv4Packet, totalLen)
	copy(newPacket, ipHeader[:ipHeader.HeaderLen()])
	newPacket.SetTotalLength(uint16(totalLen))
	newPacket.SetSourceIP(ipHeader.DestinationIP())
	newPacket.SetDestinationIP(ipHeader.SourceIP())

	newUDPHeader := tcpip.UDPPacket(newPacket.Payload())
	newUDPHeader.SetSourcePort(udpHeader.DestinationPort())
	newUDPHeader.SetDestinationPort(udpHeader.SourcePort())
	newUDPHeader.SetLength(tcpip.UDPHeaderSize + uint16(len(resByte)))
	copy(newUDPHeader.Payload(), resByte)

	newUDPHeader.ResetChecksum(newPacket.PseudoSum())
	newPacket.ResetChecksum()
	_ = s.endpoint.Write(newPacket)
}

func (s *Stack) writePacket(packet []byte) error {
	n, err := s.l3Conn.Write(packet)
	if err == nil {
		log.DebugPrintf("Send: wrote %d bytes", n)
		log.DebugDumpHex(packet[:n])
	}
	return err
}
