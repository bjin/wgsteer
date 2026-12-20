// Command wgsteer keeps one WireGuard client peer on the best of
// several equivalent UDP endpoints.
//
// Exit codes: 0 clean stop (SIGTERM/SIGINT), -help or -version, 1 invalid
// flags or a startup failure, 3 event-loop watchdog. Switch mode
// (--switch, internal/oneshot): 0 switched (or already there), 1 refused or
// failed.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/bjin/wgsteer/internal/daemon"
	"github.com/bjin/wgsteer/internal/oneshot"
)

func main() {
	os.Exit(run())
}

func run() int {
	f := daemon.NewFlags(daemon.DefaultConfig(), os.Stderr)
	sw := oneshot.AddFlags(f.Set)
	err := f.Set.Parse(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err == nil && f.Version() {
		fmt.Println(daemon.Version())
		return 0
	}
	var switchMode bool
	if err == nil {
		switchMode, err = sw.Requested()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "wgsteer:", err)
		return 1
	}
	if switchMode {
		return sw.Run(os.Stderr)
	}
	cfg, err := f.Config()
	if err != nil {
		fmt.Fprintln(os.Stderr, "wgsteer:", err)
		return 1
	}
	logging := daemon.OpenLogging(cfg, os.Stderr)
	err = daemon.Run(cfg, logging)
	logging.Close()
	if err != nil {
		return 1
	}
	return 0
}
