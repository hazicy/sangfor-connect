//go:build !tun

package main

import (
	"os"

	"github.com/hazicy/sangfor-connect/internal/cli"
)

var (
	zjuConnectVersion = "dev"
	CommitID          string
)

func main() {
	cli.SetVersion(zjuConnectVersion, CommitID)
	os.Exit(cli.Main(os.Args[1:]))
}
