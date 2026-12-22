// Command wafdrill runs and measures E04.2 high-availability failure drills.
//
// It never injects faults itself. An operator (or lab automation) partitions
// the network, restarts processes or hosts, rotates certificates, upgrades
// nodes or restores backups; wafdrill drives steady traffic through the VIP
// while that happens, receives the backend and security-event side of the
// same requests, and reports failover time, request loss and duplication,
// which WAF node actually served each second, session continuity and event
// loss. Pass/fail only exists for limits supplied in an approved thresholds
// file; otherwise the verdict is NOT_APPROVED.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "backend":
		err = runBackend(os.Args[2:])
	case "traffic":
		err = runTrafficCmd(os.Args[2:])
	case "events":
		err = runEvents(os.Args[2:])
	case "analyze":
		err = runAnalyze(os.Args[2:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		usage()
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "wafdrill:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: wafdrill <command> [flags]

  backend   receipt-logging application behind the WAF nodes
  traffic   fixed-rate traffic through the VIP with traceable request IDs
  events    webhook / syslog receiver recording drill IDs in WAF events
  analyze   failover time, loss, duplicates, node timeline, sessions, events

See qualification/e04.2/README.md for drill procedures.
`)
}
