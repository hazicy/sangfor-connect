//go:build !tun

package cli

import (
	"github.com/hazicy/sangfor-connect/configs"
	"github.com/hazicy/sangfor-connect/internal/app"
	"github.com/hazicy/sangfor-connect/internal/daemon"
)

var conf configs.Config

// SetVersion configures the build version metadata injected by package main.
func SetVersion(version, commitID string) {
	if version != "" {
		zjuConnectVersion = version
	}
	if commitID != "" {
		CommitID = commitID
	}
}

// Main executes the zju-connect CLI with the provided arguments and returns the exit code.
func Main(args []string) int {
	if exitCode := initializeCommand(args); exitCode >= 0 {
		return exitCode
	}
	return app.Run(conf, app.Hooks{
		Version:     zjuConnectVersionString(),
		Challenge:   daemon.Challenge(),
		Stop:        daemon.Stop(),
		NotifyReady: daemon.NotifyReady,
		Complete:    daemon.Complete,
	})
}
