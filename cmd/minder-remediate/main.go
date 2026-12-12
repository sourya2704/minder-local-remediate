// Command minder-remediate previews and applies Minder remediations
// locally, with the user's own credentials.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/sourya2704/minder-local-remediate/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := cli.NewRootCmd().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		stop()
		os.Exit(1)
	}
}
