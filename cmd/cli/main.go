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
