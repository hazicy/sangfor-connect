package auth

import (
	"runtime"
	"testing"
)

func TestBuildReportEnvEndpoint(t *testing.T) {
	ep := buildReportEnvEndpoint("0123456789abcdef0123456789abcdef", []string{"00:11:22:33:44:55"})

	if ep["device_id"] != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected device_id: %v", ep["device_id"])
	}
	dev, ok := ep["device"].(map[string]interface{})
	if !ok || dev["type"] != "pc" {
		t.Fatalf("unexpected device: %#v", ep["device"])
	}
	osInfo, ok := ep["os"].(map[string]interface{})
	if !ok || osInfo["family"] == "" || osInfo["arch"] == "" {
		t.Fatalf("unexpected os: %#v", ep["os"])
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		if ver, _ := osInfo["version"].(string); ver == "" {
			t.Fatalf("expected non-empty os.version on %s", runtime.GOOS)
		}
	}
	clientInfo, ok := ep["atrust_client"].(map[string]interface{})
	if !ok || clientInfo["version"] != clientVersion(runtime.GOOS) {
		t.Fatalf("unexpected atrust_client: %#v", ep["atrust_client"])
	}
}
