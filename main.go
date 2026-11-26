// Command rbac-paths finds privilege-escalation paths in Kubernetes RBAC.
package main

import (
	"os"

	"github.com/denisrastezh/rbac-paths/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}))
}
