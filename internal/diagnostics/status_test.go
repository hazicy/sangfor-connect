package diagnostics

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestStatusFormats(t *testing.T) {
	s := Snapshot{State: "running", PID: 42, Protocol: "atrust", Tunnel: "connected", Gateway: "gateway.test:443", Download: 1536, Uptime: 65}
	var b bytes.Buffer
	if err := s.Print(&b, "status"); err != nil || !strings.Contains(b.String(), "1.5 KiB") || !strings.Contains(b.String(), "1m5s") {
		t.Fatal(b.String(), err)
	}
	if !strings.Contains(b.String(), "运行中") || !strings.Contains(b.String(), "已连接") || strings.Contains(b.String(), "\x1b[") {
		t.Fatal(b.String())
	}
	b.Reset()
	if err := s.Print(&b, "status-json"); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b.Bytes(), &fields); err != nil || fields["tunnel"] != "connected" || fields["state"] != "running" || fields["download_bytes"] != float64(1536) {
		t.Fatal(b.String(), err)
	}
	s.Add("DNS", "SKIP", "disabled")
	if err := s.Print(&b, "doctor"); err != nil {
		t.Fatal(err)
	}
	s.Add("HTTP", "FAIL", "closed")
	if err := s.Print(&b, "doctor"); err == nil {
		t.Fatal("failed check returned success")
	}
}
