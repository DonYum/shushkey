package main

import (
	"errors"
	"fmt"
	"github.com/DonYum/shushkey/cmd/shushkey/cli"
	"os"
	"os/exec"
)

func main() {
	if err := cli.NewRootCmd().Execute(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
