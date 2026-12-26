package log

import (
	"bytes"
	stdlog "log"
	"strings"
	"testing"
)

func TestDebugPrintfHonorsEnabledState(t *testing.T) {
	var output bytes.Buffer
	previous := stdlog.Writer()
	stdlog.SetOutput(&output)
	t.Cleanup(func() {
		DisableDebug()
		stdlog.SetOutput(previous)
	})

	DisableDebug()
	DebugPrintf("hidden %d", 1)
	if output.Len() != 0 {
		t.Fatalf("disabled debug output = %q, want empty", output.String())
	}

	EnableDebug()
	DebugPrintf("visible %d", 2)
	if !strings.Contains(output.String(), "[DEBUG]") || !strings.Contains(output.String(), "visible 2") {
		t.Fatalf("enabled debug output = %q, want [DEBUG] and visible message", output.String())
	}
}

func TestLogLevelsAndNoColorForNonTTY(t *testing.T) {
	var output bytes.Buffer
	previous := stdlog.Writer()
	stdlog.SetOutput(&output)
	t.Cleanup(func() {
		stdlog.SetOutput(previous)
	})

	Infof("hello %s", "info")
	Warnf("watch %s", "warn")
	Errorf("boom %s", "err")

	got := output.String()
	for _, want := range []string{"[INFO ] hello info", "[WARN ] watch warn", "[ERROR] boom err"} {
		if !strings.Contains(got, want) {
			t.Fatalf("output %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "\033[") {
		t.Fatalf("non-TTY output should not contain ANSI color codes: %q", got)
	}
}
