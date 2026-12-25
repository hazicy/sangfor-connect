package hardid

import (
	"errors"
	"path/filepath"
	"testing"
)

// Synthetic test vectors for EasyConnect 7.6.7 HardId calculation.
const (
	realSerial       = "TESTSERIAL01"
	realMAC          = "02-11-22-33-44-55"
	realComputerName = "Test-Mac\n"

	realHostName = "VGVzdC1NYWMK"
)

func TestMD5Hex(t *testing.T) {
	diskID := md5Hex(realSerial)
	if !isHexUpper(diskID, 32) {
		t.Fatalf("md5Hex(%q) = %q, want 32 upper hex chars", realSerial, diskID)
	}

	macID := md5Hex(realMAC)
	if !isHexUpper(macID, 32) {
		t.Fatalf("md5Hex(%q) = %q, want 32 upper hex chars", realMAC, macID)
	}
}

func TestAddHardID(t *testing.T) {
	diskID := md5Hex(realSerial)
	macID := md5Hex(realMAC)
	deviceID := addHardID(diskID, macID)
	if !isHexUpper(deviceID, 32) || deviceID == diskID || deviceID == macID {
		t.Fatalf("addHardID() = %q, want distinct 32 upper hex chars", deviceID)
	}

	if got := addHardID(diskID, "too-short"); got != "" {
		t.Fatalf("addHardID() with bad input = %q, want empty", got)
	}
}

func TestNewMatchesEasyConnect(t *testing.T) {
	diskID := md5Hex(realSerial)
	macID := md5Hex(realMAC)
	wantDeviceID := addHardID(diskID, macID)
	wantHID := md5Hex(wantDeviceID)

	info := New(realSerial, realMAC, realComputerName)

	if info.DeviceID != wantDeviceID {
		t.Errorf("DeviceID = %q, want %q", info.DeviceID, wantDeviceID)
	}
	if info.HID != wantHID {
		t.Errorf("HID = %q, want %q", info.HID, wantHID)
	}
	if info.MAC != realMAC {
		t.Errorf("MAC = %q, want %q", info.MAC, realMAC)
	}
	if info.HostName != realHostName {
		t.Errorf("HostName = %q, want %q", info.HostName, realHostName)
	}
	wantRaw := wantDeviceID + "|" + realMAC + "|" + realHostName
	if info.Raw != wantRaw {
		t.Errorf("Raw = %q, want %q", info.Raw, wantRaw)
	}
}

func TestNewWithoutMAC(t *testing.T) {
	diskID := md5Hex(realSerial)
	info := New(realSerial, "", "host")

	if info.MAC != placeholderMAC {
		t.Errorf("MAC = %q, want %q", info.MAC, placeholderMAC)
	}
	if info.DeviceID != diskID {
		t.Errorf("DeviceID = %q, want %q", info.DeviceID, diskID)
	}
	if info.HID != md5Hex(diskID) {
		t.Errorf("HID = %q, want %q", info.HID, md5Hex(diskID))
	}
}

// The Android client submits a single MD5 of the device identifier, e.g. for
// IMEI "864000000000000" (EasyConnect 7.6.8.64, ab.m()).
func TestNewSingleHash(t *testing.T) {
	info := newSingleHash("02:00:00:00:00:00", "Pixel 7", "02:00:00:00:00:00")

	if want := md5Hex("02:00:00:00:00:00"); info.HID != want {
		t.Fatalf("HID = %q, want %q", info.HID, want)
	}
	if info.MAC != "02:00:00:00:00:00" {
		t.Fatalf("MAC = %q", info.MAC)
	}
	// BASE64(Build.MODEL)
	if info.HostName != "UGl4ZWwgNw==" {
		t.Fatalf("HostName = %q, want %q", info.HostName, "UGl4ZWwgNw==")
	}
}

func TestUsableMAC(t *testing.T) {
	cases := map[string]bool{
		"10-9f-41-df-b2-e3": true,
		"10:9f:41:df:b2:e3": true,
		"36-f3-94-c6-81-00": false, // locally administered (private Wi-Fi)
		"82-ef-89-20-31-8d": false, // locally administered
		"00-00-00-00-00-00": false, // placeholder
		"ff-ff-ff-ff-ff-ff": false, // broadcast
		"01-00-5e-00-00-01": false, // multicast
		"":                  false,
		"not-a-mac":         false,
	}
	for mac, want := range cases {
		if got := usableMAC(mac); got != want {
			t.Errorf("usableMAC(%q) = %v, want %v", mac, got, want)
		}
	}
}

func TestCacheRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hardid.json")
	info := New(realSerial, realMAC, realComputerName)

	if err := Save(path, info); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got != info {
		t.Fatalf("Load = %+v, want %+v", got, info)
	}
}

func TestCollectCachedKeepsPreviousIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hardid.json")
	cached := New(realSerial, realMAC, realComputerName)

	fresh := cached

	calls := 0
	collect := func() (Info, error) {
		calls++
		if calls == 1 {
			return fresh, nil
		}
		// The adapter disappeared: only the placeholder MAC is available.
		unusable := fresh
		unusable.MAC = placeholderMAC
		return unusable, nil
	}

	if _, err := collectCached(path, collect); err != nil {
		t.Fatalf("first collect: %v", err)
	}
	got, err := collectCached(path, collect)
	if err != nil {
		t.Fatalf("second collect: %v", err)
	}
	if got.MAC != realMAC {
		t.Fatalf("MAC = %q, want cached %q", got.MAC, realMAC)
	}

	// A failing collect also falls back to the cache.
	got, err = collectCached(path, func() (Info, error) { return Info{}, errors.New("no serial") })
	if err != nil {
		t.Fatalf("fallback collect: %v", err)
	}
	wantHID := New(realSerial, realMAC, realComputerName).HID
	if got.HID != wantHID {
		t.Fatalf("HID = %q, want %q", got.HID, wantHID)
	}
	if calls != 2 {
		t.Fatalf("collect calls = %d, want 2", calls)
	}
}
