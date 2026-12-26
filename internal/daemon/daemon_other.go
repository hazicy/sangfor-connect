//go:build !tun && !darwin && !linux && !windows

package daemon

import (
	"errors"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/configs"
)

var errBackgroundUnsupported = errors.New("background service is not supported on this platform")

func Initialize([]string) (configs.Config, error) { return configs.Config{}, errBackgroundUnsupported }
func CheckStopped(string) error                   { return errBackgroundUnsupported }
func Launch(string, configs.Config) error         { return errBackgroundUnsupported }
func Control(string, string) error                { return errBackgroundUnsupported }
func Challenge() authchallenge.Handler            { return nil }
func Stop() <-chan struct{}                       { return nil }
func NotifyReady(func() string) error             { return nil }
func Complete(string)                             {}
