package easyconnect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/hazicy/sangfor-connect/internal/ipresource"
)

// Sangfor's DNS relay.
//
// The official client resolves domains that match the server-issued
// `<Dns filter="...">` list by opening a *separate* TCP connection to the VPN
// server port (443) and speaking a fixed "fake TLS" handshake followed by one
// 261-byte record that carries the domain name:
//
//	ClientHello (82 bytes, constant)  ->  ServerHello + CCS + Finished
//	CCS + Finished (43 bytes, constant) ->
//	17 03 01 | len | ~domain | 00...00  (261 bytes total, "~" = ^0xFF)
//	<- 17 03 01 | len | ~(header + IPs)
//
// The response body, after the ^0xFF, is:
//
//	00 00 00 00 | count (2 bytes, big endian) | count * IPv4 (4 bytes, little endian)
//
// This traffic does not travel through the L3 tunnel; it goes straight to the
// gateway, which is why the official client can resolve intranet names while
// its tunnel only carries IP packets.
//
// Both handshake messages are byte-for-byte identical on every connection
// (verified by capturing the official client twice), so they are kept as
// constants here.

// vpnDNSHello is the exact ClientHello sent by the official client.
var vpnDNSHello = []byte{
	0x16, 0x03, 0x01, 0x00, 0x4d, 0x01, 0x00, 0x00, 0x49, 0x03, 0x01,
	0x46, 0x83, 0x74, 0x24, 0x01, 0x43, 0x16, 0x29, 0x1f, 0x95, 0x3e, 0xc9, 0x63, 0xb9, 0xfc, 0xb6,
	0x16, 0x00, 0xaa, 0x20, 0x15, 0xeb, 0x75, 0x07, 0x59, 0x40, 0x8b, 0x8d, 0x0c, 0xe1, 0x60, 0x88,
	0x20,
	0xb1, 0x65, 0xf6, 0x7f, 0x5a, 0x6d, 0x2c, 0x54, 0xd2, 0x71, 0x69, 0x97, 0x72, 0x58, 0x65, 0xc3,
	0x40, 0x9a, 0x8a, 0x0f, 0xcd, 0x81, 0xd8, 0x2e, 0xdb, 0x7b, 0x8f, 0xf7, 0x1b, 0xc1, 0x80, 0xc6,
	0x00, 0x02, 0x00, 0x39, 0x01, 0x00,
}

// vpnDNSClientFinished is the exact CCS + Finished sent by the official client.
var vpnDNSClientFinished = []byte{
	0x14, 0x03, 0x01, 0x00, 0x01, 0x01,
	0x16, 0x03, 0x01, 0x00, 0x20,
	0x2b, 0xd1, 0xdf, 0x0e, 0xe2, 0x4c, 0xda, 0x7a, 0x36, 0x0e, 0xde, 0x24, 0x81, 0xb9, 0x79, 0x32,
	0x67, 0x8f, 0xf2, 0x88, 0x8c, 0xef, 0xa3, 0x7e, 0x50, 0x1c, 0x09, 0x6b, 0x09, 0x9c, 0x5a, 0x0d,
}

const (
	vpnDNSFrameSize  = 261 // 5 byte record header + 256 byte payload area
	vpnDNSMaxAnswers = 16
)

// DNSFilter returns the domain suffixes the server asked us to resolve through
// the gateway (`<Dns filter="*.js.design;...">`).
func (c *Client) DNSFilter() []string {
	return append([]string(nil), c.dnsFilter...)
}

// ResolveDomainViaGateway asks the VPN gateway's DNS relay for the IPv4
// addresses of host. It is used for domains matching DNSFilter, mirroring the
// official client.
func (c *Client) ResolveDomainViaGateway(ctx context.Context, host string) ([]net.IP, error) {
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("vpn dns: invalid domain %q", host)
	}

	conn, err := c.dialContext(ctx, "tcp", c.server)
	if err != nil {
		return nil, fmt.Errorf("vpn dns: dial: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// One query per connection, exactly like the official client.
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write(vpnDNSHello); err != nil {
		return nil, fmt.Errorf("vpn dns: send hello: %w", err)
	}
	if err := consumeHandshake(conn); err != nil {
		return nil, err
	}
	if _, err := conn.Write(vpnDNSClientFinished); err != nil {
		return nil, fmt.Errorf("vpn dns: send finished: %w", err)
	}

	if _, err := conn.Write(vpnDNSQueryFrame(host)); err != nil {
		return nil, fmt.Errorf("vpn dns: send query: %w", err)
	}

	recordType, payload, err := readTLSRecord(conn)
	if err != nil {
		return nil, fmt.Errorf("vpn dns: read response: %w", err)
	}
	if recordType != 0x17 {
		return nil, fmt.Errorf("vpn dns: unexpected record type 0x%02x", recordType)
	}

	return parseVPNDNSResponse(payload)
}

// vpnDNSQueryFrame builds the fixed size record carrying the domain name.
func vpnDNSQueryFrame(host string) []byte {
	encoded := make([]byte, len(host))
	for i := 0; i < len(host); i++ {
		encoded[i] = host[i] ^ 0xFF
	}

	frame := make([]byte, vpnDNSFrameSize)
	frame[0], frame[1], frame[2] = 0x17, 0x03, 0x01
	binary.BigEndian.PutUint16(frame[3:5], uint16(len(encoded)))
	copy(frame[5:], encoded)

	return frame
}

// parseVPNDNSResponse decodes the ^0xFF encoded answer body.
//
//	00 00 00 00 | count (uint16 BE) | count * IPv4 (little endian)
func parseVPNDNSResponse(payload []byte) ([]net.IP, error) {
	body := make([]byte, len(payload))
	for i := 0; i < len(payload); i++ {
		body[i] = payload[i] ^ 0xFF
	}

	if len(body) < 6 {
		return nil, fmt.Errorf("vpn dns: short response (%d bytes)", len(body))
	}

	count := int(binary.BigEndian.Uint16(body[4:6]))
	if count <= 0 {
		return nil, errors.New("vpn dns: no address in response")
	}
	if count > vpnDNSMaxAnswers {
		return nil, fmt.Errorf("vpn dns: too many answers (%d)", count)
	}
	if len(body) < 6+count*4 {
		return nil, fmt.Errorf("vpn dns: truncated response (%d bytes, %d answers)", len(body), count)
	}

	ips := make([]net.IP, 0, count)
	for i := 0; i < count; i++ {
		raw := body[6+i*4 : 10+i*4]
		// The gateway sends the address in little endian order.
		ips = append(ips, net.IPv4(raw[3], raw[2], raw[1], raw[0]).To4())
	}

	return ips, nil
}

// consumeHandshake reads ServerHello, ChangeCipherSpec and Finished. Their
// content is fixed filler produced by the gateway, so it is only validated
// loosely.
func consumeHandshake(r io.Reader) error {
	sawServerHello := false
	for {
		recordType, payload, err := readTLSRecord(r)
		if err != nil {
			return fmt.Errorf("vpn dns: read handshake: %w", err)
		}

		switch recordType {
		case 0x16: // handshake
			if len(payload) == 0 {
				return errors.New("vpn dns: empty handshake record")
			}
			if payload[0] == 0x02 {
				sawServerHello = true
				continue
			}
			// Finished terminates the (fake) handshake.
			if sawServerHello {
				return nil
			}
		case 0x14: // change_cipher_spec
			continue
		case 0x15: // alert
			return fmt.Errorf("vpn dns: server alert %x", payload)
		default:
			return fmt.Errorf("vpn dns: unexpected handshake record 0x%02x", recordType)
		}
	}
}

// readTLSRecord reads one TLS record and returns its type and payload.
func readTLSRecord(r io.Reader) (byte, []byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(r, header); err != nil {
		return 0, nil, err
	}

	length := int(binary.BigEndian.Uint16(header[3:5]))
	if length > 16384 {
		return 0, nil, fmt.Errorf("vpn dns: record too large (%d)", length)
	}

	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}

	return header[0], payload, nil
}

// DNSServerTCPAllowed reports whether the server's remote DNS server may be
// reached over TCP:53. Querying it over TCP when only UDP is whitelisted makes
// sangfor terminate the whole L3 session (cmd 0x08 SHUTDOWN).
func (c *Client) DNSServerTCPAllowed() bool {
	server := net.ParseIP(c.dnsServer)
	if server == nil || c.ipResources == nil {
		// Without a resource list we cannot tell; stay on the safe side.
		return false
	}

	index := ipresource.New(c.ipResources)
	_, allowed := index.Match(server, "tcp", 53)

	return allowed
}
