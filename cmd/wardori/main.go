// Command wardori scans code, dependencies, containers and infrastructure.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/spf13/cobra"
)

// version is set by -ldflags "-X main.version=...".
var version = "dev"

// Exit codes: 0 clean, 1 policy violations, 2 could not complete the job.
const (
	exitViolations = 1
	exitError      = 2
)

var (
	errViolations      = errors.New("policy violations found")
	errIncomplete      = errors.New("coverage incomplete")
	errReceiptMismatch = errors.New("receipt digest mismatch")
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := rootCmd().ExecuteContext(ctx)
	switch {
	case err == nil:
	case errors.Is(err, errViolations):
		os.Exit(exitViolations)
	case errors.Is(err, errReceiptMismatch):
		fmt.Fprintln(os.Stderr, "wardori: "+err.Error())
		os.Exit(exitViolations)
	case errors.Is(err, errIncomplete):
		fmt.Fprintln(os.Stderr, "wardori: "+err.Error())
		os.Exit(exitError)
	default:
		fmt.Fprintln(os.Stderr, "wardori: "+err.Error())
		os.Exit(exitError)
	}
}

func rootCmd() *cobra.Command {
	c := &cobra.Command{
		Use:           "wardori",
		Short:         "Find, rank and fix vulnerabilities in code, dependencies, containers and infrastructure",
		Version:       versionString(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	c.AddCommand(scanCmd(), verifyCmd(), receiptCmd(), hookCmd(), containerCmd(), sbomCmd(), fixCmd(), diffCmd(), commentCmd(),
		initCmd(), toolsCmd(), serveCmd(), userCmd(), licensesCmd(), mcpCmd(), updateCmd(), admitCmd(), doctorCmd())
	return c
}

func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return "dev-" + s.Value[:12]
			}
		}
	}
	return version
}
