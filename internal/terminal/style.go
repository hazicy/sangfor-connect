// Package terminal styles human-readable output on interactive terminals.
package terminal

import (
	"io"
	"os"

	"golang.org/x/term"
)

func ColorEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

type Style string

const (
	Prompt  Style = "\033[36m"
	Success Style = "\033[32m"
	Warning Style = "\033[33m"
	Failure Style = "\033[31m"
	Heading Style = "\033[1m"
)

func (s Style) Text(out io.Writer, text string) string {
	if !ColorEnabled(out) || text == "" {
		return text
	}
	return string(s) + text + "\033[0m"
}
