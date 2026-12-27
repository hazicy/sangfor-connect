//go:build !tun && (darwin || linux)

package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentDigestTracksContents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sconnect")
	install := func(value string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0700); err != nil {
			t.Fatal(err)
		}
		digest, err := agentDigest(path)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	first := install("version1")
	if install("version1") != first || install("version2") == first {
		t.Fatal("agent identity must change only when binary contents change")
	}
}

func TestSigningFailure(t *testing.T) {
	const reason = "last exit reason = OS_REASON_CODESIGNING"
	for state, want := range map[string]bool{
		"state = not running\n" + reason + "\njob state = spawn failed": true,
		"state = running\n" + reason:                                    false,
		"state = not running\nlast exit code = 1":                       false,
	} {
		if signingFailure(state) != want {
			t.Errorf("unexpected classification for %q", state)
		}
	}
}
