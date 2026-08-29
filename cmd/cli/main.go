package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/gotozayozo/tangem-keystore/internal/app"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: tangem-keystore <scan|validate> [flags]")
	}
	service := app.NewRecoveryService()
	switch args[0] {
	case "scan":
		return runScan(service, args[1:])
	case "validate":
		return runValidate(service, args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

