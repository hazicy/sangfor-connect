package atrust

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"

	"github.com/hazicy/sangfor-connect/internal/log"
)

func (c *l3TunnelConn) authTunnel() error {
	sid, err := c.info.currentSID()
	if err != nil {
		return err
	}
	req, err := json.Marshal(authRequestSID{Sid: sid})
	if err != nil {
		return err
	}

	packet := wrapAuthReqData(req, 1)
	if err := c.writeRaw("send tunnel auth", packet); err != nil {
		return err
	}

	method := make([]byte, 2)
	if _, err := io.ReadFull(c.reader, method); err != nil {
		return err
	}
	log.DebugPrintf("l3-tunnel recv tunnel auth method len=%d", len(method))
	log.DebugDumpHex(method)
	if method[0] != l3Version || method[1] != 0xD0 {
		return fmt.Errorf("l3-tunnel unexpected auth method resp: %02x %02x", method[0], method[1])
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(c.reader, header); err != nil {
		return err
	}
	log.DebugPrintf("l3-tunnel recv tunnel auth header len=%d", len(header))
	log.DebugDumpHex(header)
	if header[0] != 0x53 {
		return fmt.Errorf("l3-tunnel unexpected auth resp version: 0x%02x", header[0])
	}
	status := header[1]
	length := int(binary.BigEndian.Uint16(header[2:4]))
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return err
		}
	}
	log.DebugPrintf("l3-tunnel recv tunnel auth payload len=%d status=%d", len(payload), status)
	log.DebugDumpHex(payload)
	if len(payload) > 0 {
		var resp authResponseSID
		if err := json.Unmarshal(payload, &resp); err != nil {
			return err
		}
		if resp.Code == 10000004 || resp.Code == 75500002 {
			return invalidSessionError(resp.Code, resp.Message)
		}
		if resp.Code != 0 {
			return fmt.Errorf("l3-tunnel tunnel auth failed: %d %s", resp.Code, resp.Message)
		}
	}
	if status != 0 {
		return fmt.Errorf("l3-tunnel tunnel auth status %d", status)
	}

	vipHeader := make([]byte, 4)
	if _, err := io.ReadFull(c.reader, vipHeader); err != nil {
		return err
	}
	log.DebugPrintf("l3-tunnel recv tunnel vip header len=%d", len(vipHeader))
	log.DebugDumpHex(vipHeader)
	dataLen, err := parseInitialVIPHeader(vipHeader)
	if err != nil {
		return err
	}
	vipData := make([]byte, dataLen)
	if _, err := io.ReadFull(c.reader, vipData); err != nil {
		return err
	}
	log.DebugPrintf("l3-tunnel recv tunnel vip data len=%d", len(vipData))
	log.DebugDumpHex(vipData)
	c.initialVIP = parseVirtualIPData(vipData)
	return nil
}

func wrapAuthReqData(payload []byte, addrType byte) []byte {
	header := make([]byte, 4+len(payload))
	header[0] = 0x53
	header[1] = 0x00
	binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)))
	copy(header[4:], payload)

	buf := make([]byte, 0, 3+len(header)+10)
	buf = append(buf, l3Version, 0x01, 0xD0)
	buf = append(buf, header...)
	buf = append(buf, 0x05, 0x04, 0x00, addrType, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	return buf
}

func parseInitialVIPHeader(header []byte) (int, error) {
	if len(header) != 4 {
		return 0, fmt.Errorf("l3-tunnel invalid vip header length %d", len(header))
	}
	if header[0] != l3Version {
		return 0, fmt.Errorf("l3-tunnel unexpected vip version: %02x", header[0])
	}
	if header[1] != 0 {
		return 0, fmt.Errorf("l3-tunnel vip status %d", header[1])
	}
	switch header[3] {
	case 1:
		return 6, nil
	case 4:
		return 18, nil
	case 5:
		return 22, nil
	default:
		return 0, fmt.Errorf("l3-tunnel unsupported vip address type %d", header[3])
	}
}

func parseVirtualIPData(data []byte) []net.IP {
	var ips []net.IP
	switch len(data) {
	case 6:
		ips = append(ips, net.IPv4(data[0], data[1], data[2], data[3]))
	case 18:
		ips = append(ips, net.IP(data[:16]))
	case 22:
		ips = append(ips, net.IPv4(data[0], data[1], data[2], data[3]))
		ips = append(ips, net.IP(data[4:20]))
	}
	return ips
}

func extractVIPs(payload []byte) []net.IP {
	type virtualIPs struct {
		VIP      string `json:"vip"`
		VIP6     string `json:"vip6"`
		VIPType  any    `json:"vip_type"`
		VIP6Type any    `json:"vip6_type"`
	}
	var resp struct {
		virtualIPs
		Data virtualIPs `json:"data"`
	}
	if err := json.Unmarshal(payload, &resp); err != nil {
		return nil
	}
	values := resp.virtualIPs
	if values.VIP == "" && values.VIP6 == "" {
		values = resp.Data
	}
	ips := make([]net.IP, 0, 2)
	if ip := net.ParseIP(values.VIP); ip != nil && ip.To4() != nil {
		ips = append(ips, ip.To4())
	}
	if ip := net.ParseIP(values.VIP6); ip != nil && ip.To4() == nil {
		ips = append(ips, ip.To16())
	}
	return ips
}
