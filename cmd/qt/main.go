// Command qt is the quarantine CLI.
package main

import (
	"os"

	"github.com/demotica2341-beep/Quaarant/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
