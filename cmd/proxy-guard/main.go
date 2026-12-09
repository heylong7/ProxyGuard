package main

import (
	"context"
	"fmt"
	"os"

	"github.com/mattn/go-isatty"

	"proxy-guard/internal/cli"
	"proxy-guard/internal/sys"
)

func main() {
	err := cli.Run(context.Background(), os.Args[1:], cli.Deps{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Runner: sys.ExecRunner{},
		IsInteractive: func() bool {
			fd := os.Stdin.Fd()
			return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
