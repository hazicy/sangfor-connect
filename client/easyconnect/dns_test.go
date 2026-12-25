package easyconnect

import (
	"bytes"
	"testing"
)

func TestVPNDNSQueryFrame(t *testing.T) {
	frame := vpnDNSQueryFrame("rabbitmq2.js.design")

	// Captured from the official client (Reqable/tcpdump on the server port).
	want := []byte{
		0x17, 0x03, 0x01, 0x00, 0x13,
		0x8d, 0x9e, 0x9d, 0x9d, 0x96, 0x8b, 0x92, 0x8e, 0xcd, 0xd1,
		0x95, 0x8c, 0xd1, 0x9b, 0x9a, 0x8c, 0x96, 0x98, 0x91,
	}
	if !bytes.HasPrefix(frame, want) {
		t.Fatalf("frame = %x, want prefix %x", frame[:len(want)], want)
	}
	if len(frame) != vpnDNSFrameSize {
		t.Fatalf("frame length = %d, want %d", len(frame), vpnDNSFrameSize)
	}
	for i, b := range frame[len(want):] {
		if b != 0 {
			t.Fatalf("padding byte %d is 0x%02x, want 0", i, b)
		}
	}
}

func TestParseVPNDNSResponse(t *testing.T) {
	// Captured: 17 03 01 00 0a | ff ff ff ff ff fe f3 ab ee 53
	// (jumpserver.js.design) -> 00000000 0001 | 0c5411ac -> 172.17.84.12
	raw := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xf3, 0xab, 0xee, 0x53}
	ips, err := parseVPNDNSResponse(raw)
	if err != nil {
		t.Fatalf("parseVPNDNSResponse: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "172.17.84.12" {
		t.Fatalf("ips = %v, want [172.17.84.12]", ips)
	}

	// www.baidu.com returns two addresses.
	raw = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xfd, 0xdc, 0x4d, 0x12, 0x83, 0x2b, 0x4d, 0x12, 0x83}
	ips, err = parseVPNDNSResponse(raw)
	if err != nil {
		t.Fatalf("parseVPNDNSResponse: %v", err)
	}
	if len(ips) != 2 || ips[0].String() != "124.237.178.35" || ips[1].String() != "124.237.178.212" {
		t.Fatalf("ips = %v", ips)
	}

	if _, err := parseVPNDNSResponse([]byte{0x00}); err == nil {
		t.Fatal("expected error for short response")
	}
}
