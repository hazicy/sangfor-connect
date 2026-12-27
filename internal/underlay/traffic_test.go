package underlay

import (
	"io"
	"net"
	"testing"
)

func TestVPNByteCounts(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	meter := new(Meter)
	c := &meteredConn{a, meter}
	go func() {
		_, _ = io.CopyN(io.Discard, b, 3)
		_, _ = b.Write([]byte("response"))
	}()
	if _, err := c.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if meter.Upload.Load() != 3 || meter.Download.Load() != 8 {
		t.Fatal("incorrect traffic counters")
	}
}
