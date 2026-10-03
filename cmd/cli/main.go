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

func runScan(service *app.RecoveryService, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	dir := fs.String("dir", ".", "directory containing .ks backups")
	if err := fs.Parse(args); err != nil {
		return err
	}
	result, err := service.ScanDirectory(*dir)
	if err != nil {
		return err
	}
	return app.NewReportRenderer(os.Stdout).Render(result)
}

func runValidate(service *app.RecoveryService, args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	mnemonic := fs.String("mnemonic", "", "space separated mnemonic phrase")
	passphrase := fs.String("passphrase", "", "optional recovery passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := service.ValidateMnemonic(*mnemonic); err != nil {
		return err
	}
	if *passphrase != "" {
		if err := service.ValidatePassword(*passphrase); err != nil {
			return err
		}
	}
	fmt.Fprintln(os.Stdout, "mnemonic format valid")
	return nil
}
