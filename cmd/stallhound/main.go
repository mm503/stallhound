// Command stallhound diagnoses intermittent per-connection transfer faults
// on a home connection, on demand.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Println("stallhound", version)
			return
		}
	}
	fmt.Fprintln(os.Stderr, "usage: stallhound version")
	os.Exit(2)
}
