package atrust

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/tcpip"
)

type dataFrame struct {
	payload []byte
}

var dataFramePool = sync.Pool{
	New: func() any {
		return &dataFrame{payload: make([]byte, 0, 2048)}
	},
}

type packetMeta struct {
	atype   int
	proto   int
	srcIP   net.IP
	dstIP   net.IP
	srcPort uint16
	dstPort uint16
	key     string
}

type frame struct {
	cmd     byte
	status  byte
	payload []byte
}

func (c *l3TunnelConn) readFrame() (frame, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(c.reader, header); err != nil {
		return frame{}, err
	}
	if header[0] != l3Version {
		logFrame("recv unknown", header)
		return frame{}, fmt.Errorf("unexpected L3 tunnel version 0x%02x", header[0])
	}

	cmd := header[1]
	switch cmd {
	case cmdAuthResp, cmdSecondVipResp:
		statusLen := make([]byte, 3)
		if _, err := io.ReadFull(c.reader, statusLen); err != nil {
			return frame{}, err
		}
		status := statusLen[0]
		payloadLen := int(binary.BigEndian.Uint16(statusLen[1:3]))
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return frame{}, err
		}
		if log.DebugEnabled() {
			raw := append(append(header, statusLen...), payload...)
			logFrame("recv", raw)
		}
		return frame{cmd: cmd, status: status, payload: payload}, nil
	case cmdDataResp, cmdHeartbeatResp:
		payload, err := readDataRespPayload(c.reader)
		if err != nil {
			return frame{}, err
		}
		if log.DebugEnabled() {
			lenBytes := make([]byte, 2)
			binary.BigEndian.PutUint16(lenBytes, uint16(len(payload)))
			raw := append(append(append([]byte{}, header...), lenBytes...), payload...)
			logFrame("recv", raw)
		}
		return frame{cmd: cmd, payload: payload}, nil
	default:
		logFrame("recv unknown", header)
		return frame{}, fmt.Errorf("unexpected L3 tunnel command 0x%02x", cmd)
	}
}

func (c *l3TunnelConn) writeFrame(data []byte) error {
	var err error
	if c.writeFrameHook != nil {
		err = c.writeFrameHook(data)
	} else {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		logFrame("send", data)
		err = writeTunnelFrame(c.tlsConn, data, tunnelIOTimeout)
	}
	if err != nil {
		_ = c.closeWithReason("write: " + err.Error())
		// Any failed frame invalidates the stream. Keep the cause for diagnostics.
		return fmt.Errorf("%w: %w", net.ErrClosed, err)
	}
	c.heartbeatActivity.Or(heartbeatWrite)
	return nil
}

func writeTunnelFrame(conn net.Conn, data []byte, timeout time.Duration) error {
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	n, err := conn.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return conn.SetWriteDeadline(time.Time{})
}

func (c *l3TunnelConn) writeRaw(label string, data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	log.DebugPrintf("l3-tunnel %s len=%d", label, len(data))
	log.DebugDumpHex(data)
	_, err := c.tlsConn.Write(data)
	return err
}

func getDataPayload(token string, packet []byte) *dataFrame {
	frame := dataFramePool.Get().(*dataFrame)
	payload := frame.payload[:0]
	required := 8 + len(token) + len(packet)
	if cap(payload) < required {
		payload = make([]byte, 0, required)
	}
	payload = append(payload, l3Version, cmdDataReq, byte(len(token)))
	payload = append(payload, token...)
	payload = append(payload, 0x00, 0x00, 0x01, 0x00, 0x00)
	binary.BigEndian.PutUint16(payload[len(payload)-2:], uint16(len(packet)))
	payload = append(payload, packet...)
	frame.payload = payload
	return frame
}

func putDataPayload(frame *dataFrame) {
	// Avoid retaining unexpectedly large packets in the process-wide pool.
	if cap(frame.payload) > maxPooledDataPayload {
		return
	}
	frame.payload = frame.payload[:0]
	dataFramePool.Put(frame)
}

const maxPooledDataPayload = 4096

func parseDataPayload(payload []byte) ([][]byte, error) {
	if len(payload) < 4 {
		return nil, fmt.Errorf("payload too short")
	}
	tokenLen := int(payload[0])
	idx := 1 + tokenLen
	if len(payload) < idx+3 {
		return nil, fmt.Errorf("payload token overflow")
	}
	idx += 2 // reserved
	count := int(payload[idx])
	idx++

	packets := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		if idx+2 > len(payload) {
			return nil, fmt.Errorf("packet length overflow")
		}
		plen := int(binary.BigEndian.Uint16(payload[idx : idx+2]))
		idx += 2
		if idx+plen > len(payload) {
			return nil, fmt.Errorf("packet data overflow")
		}
		pkt := make([]byte, plen)
		copy(pkt, payload[idx:idx+plen])
		idx += plen
		packets = append(packets, pkt)
	}
	return packets, nil
}

func readDataRespPayload(r *bufio.Reader) ([]byte, error) {
	var lenBytes [2]byte
	if _, err := io.ReadFull(r, lenBytes[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, int(binary.BigEndian.Uint16(lenBytes[:])))
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func splitIncomingIPPackets(stream []byte) ([][]byte, []byte, error) {
	var packets [][]byte
	for len(stream) > 0 {
		var packetLen int
		switch stream[0] >> 4 {
		case tcpip.IPv4Version:
			if len(stream) < 4 {
				return packets, stream, nil
			}
			headerLen := int(stream[0]&0x0f) * 4
			packetLen = int(binary.BigEndian.Uint16(stream[2:4]))
			if headerLen < 20 || packetLen < headerLen {
				return nil, nil, fmt.Errorf("invalid IPv4 packet length %d with header length %d", packetLen, headerLen)
			}
		case 6:
			if len(stream) < 6 {
				return packets, stream, nil
			}
			packetLen = 40 + int(binary.BigEndian.Uint16(stream[4:6]))
		default:
			return nil, nil, fmt.Errorf("unexpected IP version %d", stream[0]>>4)
		}
		if len(stream) < packetLen {
			return packets, stream, nil
		}
		packet := append([]byte(nil), stream[:packetLen]...)
		packets = append(packets, packet)
		stream = stream[packetLen:]
	}
	return packets, nil, nil
}

func formatMeta(meta packetMeta) string {
	return fmt.Sprintf("atype=%d proto=%s %s:%d -> %s:%d", meta.atype, protoName(meta.proto), meta.srcIP, meta.srcPort, meta.dstIP, meta.dstPort)
}

func logFrame(prefix string, data []byte) {
	if !log.DebugEnabled() {
		return
	}
	if len(data) >= 2 {
		log.DebugPrintf("l3-tunnel %s frame cmd=0x%02x len=%d", prefix, data[1], len(data))
	} else {
		log.DebugPrintf("l3-tunnel %s frame len=%d", prefix, len(data))
	}
	log.DebugDumpHex(data)
}

func protoName(proto int) string {
	switch proto {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmp6"
	default:
		return "ip"
	}
}
