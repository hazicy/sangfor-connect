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
	for _, want := range []string{"[INFO] hello info", "[WARN] watch warn", "[ERROR] boom err"} {
		if !strings.Contains(got, want) {
			t.Fatalf("output %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "\033[") {
		t.Fatalf("non-TTY output should not contain ANSI color codes: %q", got)
	}
}

func TestColorizePlainLine(t *testing.T) {
	line := "2026-12-26 16:45:00 [WARN] L3 tunnel disconnected"
	colored := colorizePlainLine(line)
	if !strings.Contains(colored, ansiYellow+"[WARN]"+ansiReset) || !strings.Contains(colored, ansiDim+"2026-12-26 16:45:00"+ansiReset) {
		t.Fatalf("unexpected colored line: %q", colored)
	}
	var buf bytes.Buffer
	if got := ColorizeLine(&buf, line); got != line {
		t.Fatalf("non-TTY ColorizeLine = %q, want unchanged", got)
	}
}
