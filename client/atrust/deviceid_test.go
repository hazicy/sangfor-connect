package atrust

import (
	"crypto/md5"
	"encoding/hex"
	"net"
	"strings"
	"testing"
)

func TestCalculateDeviceID(t *testing.T) {
	t.Run("ospid only", func(t *testing.T) {
		got := calculateDeviceID("C02TESTSERIAL", nil, nil, "")
		sum := md5.Sum([]byte("C02TESTSERIALmd5"))
		want := strings.ToUpper(hex.EncodeToString(sum[:]))
		if got != want {
			t.Fatalf("calculateDeviceID = %q, want %q", got, want)
		}
	})

	t.Run("with windows install date", func(t *testing.T) {
		got := calculateDeviceID("00330-80000-00000-AA000", nil, nil, "2025/08/05, 18:14:23")
		sum := md5.Sum([]byte("00330-80000-00000-AA0002025/08/05, 18:14:23md5"))
		want := strings.ToUpper(hex.EncodeToString(sum[:]))
		if got != want {
			t.Fatalf("calculateDeviceID = %q, want %q", got, want)
		}
	})

	t.Run("with sorted disk and mac factors", func(t *testing.T) {
		got := calculateDeviceID("OSPID", []string{"DISK-B", "DISK-A"}, []string{"ff:ee:dd:cc:bb:aa", "00:11:22:33:44:55"}, "")
		sum := md5.Sum([]byte("OSPIDDISK-A00:11:22:33:44:55md5"))
		want := strings.ToUpper(hex.EncodeToString(sum[:]))
		if got != want {
			t.Fatalf("calculateDeviceID = %q, want %q", got, want)
		}
	})

	t.Run("all empty", func(t *testing.T) {
		if got := calculateDeviceID("", nil, nil, ""); got != "" {
			t.Fatalf("calculateDeviceID = %q, want empty", got)
		}
	})
}

func TestIsUsableHardwareMAC(t *testing.T) {
	tests := []struct {
		mac  string
		want bool
	}{
		{"00:11:22:33:44:55", true},
		{"3c:22:fb:12:34:56", true},
		{"02:11:22:33:44:55", false}, // locally administered
		{"01:11:22:33:44:55", false}, // multicast
		{"00:00:00:00:00:00", false}, // all zero
		{"ff:ff:ff:ff:ff:ff", false}, // broadcast
	}
	for _, tt := range tests {
		hw, err := net.ParseMAC(tt.mac)
		if err != nil {
			t.Fatalf("ParseMAC(%q): %v", tt.mac, err)
		}
		if got := isUsableHardwareMAC(hw); got != tt.want {
			t.Errorf("isUsableHardwareMAC(%q) = %v, want %v", tt.mac, got, tt.want)
		}
	}
}

func TestCollectDeviceIDDeterministic(t *testing.T) {
	id1 := collectDeviceID()
	id2 := collectDeviceID()
	if len(id1) != 32 {
		t.Fatalf("collectDeviceID() len = %d, want 32 (%q)", len(id1), id1)
	}
	if id1 != id2 {
		t.Fatalf("collectDeviceID() not deterministic: %q != %q", id1, id2)
	}
}

func TestCollectMACAddresses(t *testing.T) {
	macs := collectMACAddresses()
	if len(macs) == 0 {
		t.Fatal("collectMACAddresses() returned empty slice")
	}
	for _, m := range macs {
		if _, err := net.ParseMAC(m); err != nil {
			t.Errorf("invalid MAC %q: %v", m, err)
		}
	}
}
