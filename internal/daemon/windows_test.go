//go:build !tun && windows

package daemon

import (
	"testing"
)

func TestWindowsLockAndStoppedCheck(t *testing.T) {
	dir := t.TempDir()
	if err := CheckStopped(dir); err != nil {
		t.Fatalf("CheckStopped on empty dir failed: %v", err)
	}
	lock, err := takeLock(dir, "background.lock")
	if err != nil {
		t.Fatalf("takeLock failed: %v", err)
	}
	defer lock.Close()

	if err := CheckStopped(dir); err == nil {
		t.Fatal("CheckStopped succeeded while background.lock was held")
	}
}

func TestWindowsControlWhenNotRunning(t *testing.T) {
	dir := t.TempDir()
	if err := Control(dir, "status"); err != nil {
		t.Fatalf("Control(status) when stopped failed: %v", err)
	}
}
