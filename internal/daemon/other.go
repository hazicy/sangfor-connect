//go:build !tun && !darwin && !linux && !windows

package daemon

import (
	"errors"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/diagnostics"
)

var errBackgroundUnsupported = errors.New("background service is not supported on this platform")

func Initialize([]string) (config.Config, error) { return config.Config{}, errBackgroundUnsupported }
func CheckStopped(string) error                  { return errBackgroundUnsupported }
func Launch(string, config.Config) error         { return errBackgroundUnsupported }
func Control(string, string) error               { return errBackgroundUnsupported }
func Challenge() authchallenge.Handler           { return nil }
func Stop() <-chan struct{}                      { return nil }
func NotifyReady(diagnostics.Collect) error      { return nil }
func Complete(string)                            {}
