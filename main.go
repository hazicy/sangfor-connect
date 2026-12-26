//go:build !tun

package main

import (
	"os"

	"github.com/hazicy/sangfor-connect/internal/cli"
)

var (
	sconnectVersion = "dev"
	CommitID        string
)

func main() {
	cli.SetVersion(sconnectVersion, CommitID)
	os.Exit(cli.Main(os.Args[1:]))
}
