// File: main.go
package main

import (
	"os"

	"github.com/fortress-trace/fortress-trace/cmd"
)

var (
	CommitSHA string = "dev"
	BuildDate string = "dev"
)

func main() {
	cmd.Execute(CommitSHA, BuildDate)
	os.Exit(0)
}
