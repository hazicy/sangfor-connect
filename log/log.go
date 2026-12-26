package log

import (
	"encoding/hex"
	"fmt"
	"io"
	stdlog "log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/term"
)

// Level represents the severity of a log entry.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

const (
	ansiReset   = "\033[0m"
	ansiDim     = "\033[90m"
	ansiCyan    = "\033[36m"
	ansiYellow  = "\033[33m"
	ansiRed     = "\033[31m"
	ansiMagenta = "\033[35m"
)

var (
	debug   atomic.Bool
	writeMu sync.Mutex
)

func Init() {
	stdlog.SetOutput(os.Stdout)
	stdlog.SetFlags(0)
}

func EnableDebug() {
	debug.Store(true)
}

func DisableDebug() {
	debug.Store(false)
}

func DebugEnabled() bool {
	return debug.Load()
}

func shouldColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func levelTag(level Level, color bool) string {
	var tag, ansi string
	switch level {
	case LevelDebug:
		tag, ansi = "DEBUG", ansiMagenta
	case LevelWarn:
		tag, ansi = "WARN", ansiYellow
	case LevelError:
		tag, ansi = "ERROR", ansiRed
	default:
		tag, ansi = "INFO", ansiCyan
	}
	if !color {
		return "[" + tag + "]"
	}
	return ansi + "[" + tag + "]" + ansiReset
}

func output(level Level, msg string) {
	msg = strings.TrimRight(msg, "\r\n")
	w := stdlog.Writer()
	color := shouldColor(w)
	ts := time.Now().Format("2006-01-02 15:04:05")
	var line string
	if color {
		line = fmt.Sprintf("%s%s%s %s %s\n", ansiDim, ts, ansiReset, levelTag(level, true), msg)
	} else {
		line = fmt.Sprintf("%s %s %s\n", ts, levelTag(level, false), msg)
	}
	writeMu.Lock()
	_, _ = io.WriteString(w, line)
	writeMu.Unlock()
}

func Info(v ...any) {
	output(LevelInfo, fmt.Sprintln(v...))
}

func Infof(format string, v ...any) {
	output(LevelInfo, fmt.Sprintf(format, v...))
}

func Warn(v ...any) {
	output(LevelWarn, fmt.Sprintln(v...))
}

func Warnf(format string, v ...any) {
	output(LevelWarn, fmt.Sprintf(format, v...))
}

func Error(v ...any) {
	output(LevelError, fmt.Sprintln(v...))
}

func Errorf(format string, v ...any) {
	output(LevelError, fmt.Sprintf(format, v...))
}

func Debug(v ...any) {
	if debug.Load() {
		output(LevelDebug, fmt.Sprintln(v...))
	}
}

func Debugf(format string, v ...any) {
	if debug.Load() {
		output(LevelDebug, fmt.Sprintf(format, v...))
	}
}

func Print(v ...any) {
	output(LevelInfo, fmt.Sprint(v...))
}

func DebugPrint(v ...any) {
	if debug.Load() {
		output(LevelDebug, fmt.Sprint(v...))
	}
}

func Println(v ...any) {
	output(LevelInfo, fmt.Sprintln(v...))
}

func DebugPrintln(v ...any) {
	if debug.Load() {
		output(LevelDebug, fmt.Sprintln(v...))
	}
}

func Printf(format string, v ...any) {
	output(LevelInfo, fmt.Sprintf(format, v...))
}

func DebugPrintf(format string, v ...any) {
	if debug.Load() {
		output(LevelDebug, fmt.Sprintf(format, v...))
	}
}

func Fatal(v ...any) {
	output(LevelError, fmt.Sprint(v...))
	os.Exit(1)
}

func Fatalf(format string, v ...any) {
	output(LevelError, fmt.Sprintf(format, v...))
	os.Exit(1)
}

func DumpHex(buf []byte) {
	stdoutDumper := hex.Dumper(stdlog.Writer())
	defer func(stdoutDumper io.WriteCloser) {
		_ = stdoutDumper.Close()
	}(stdoutDumper)
	_, _ = stdoutDumper.Write(buf)
}

func DebugDumpHex(buf []byte) {
	if debug.Load() {
		stdoutDumper := hex.Dumper(stdlog.Writer())
		defer func(stdoutDumper io.WriteCloser) {
			_ = stdoutDumper.Close()
		}(stdoutDumper)
		_, _ = stdoutDumper.Write(buf)
	}
}

func NewLogger(prefix string) *stdlog.Logger {
	return stdlog.New(stdlog.Writer(), prefix, stdlog.LstdFlags)
}

// ColorizeLine highlights a plain-text log line when w is a color-capable terminal.
func ColorizeLine(w io.Writer, line string) string {
	if !shouldColor(w) {
		return line
	}
	return colorizePlainLine(line)
}

func colorizePlainLine(line string) string {
	if len(line) < 20 || line[4] != '-' || line[7] != '-' || line[10] != ' ' || line[13] != ':' || line[16] != ':' || line[19] != ' ' {
		return line
	}
	ts := line[:19]
	rest := line[20:]
	for _, item := range []struct {
		prefix string
		level  Level
	}{
		{"[INFO]", LevelInfo},
		{"[WARN]", LevelWarn},
		{"[ERROR]", LevelError},
		{"[DEBUG]", LevelDebug},
		{"[INFO ]", LevelInfo},
		{"[WARN ]", LevelWarn},
	} {
		if strings.HasPrefix(rest, item.prefix) {
			return fmt.Sprintf("%s%s%s %s%s", ansiDim, ts, ansiReset, levelTag(item.level, true), rest[len(item.prefix):])
		}
	}
	return line
}
