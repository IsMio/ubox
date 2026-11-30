package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/IsMio/ubox/internal/tunnel"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	file := fs.String("config", "return-tunnel.json", "configuration file")
	_ = fs.Parse(os.Args[2:])
	cfg, err := tunnel.LoadConfig(*file)
	if err != nil {
		fatal(err)
	}
	switch os.Args[1] {
	case "check":
		if err := tunnel.ValidateSingBoxConfig(cfg); err != nil {
			fatal(err)
		}
		fmt.Println("configuration OK")
	case "doctor":
		if err := tunnel.ValidateSingBoxConfig(cfg); err != nil {
			fatal(err)
		}
		fmt.Println("role=" + cfg.Role + " config=OK")
	case "run":
		if err := tunnel.Run(cfg, slog.New(slog.NewJSONHandler(os.Stderr, nil))); err != nil {
			fatal(err)
		}
	default:
		usage()
	}
}
func usage() {
	fmt.Fprintln(os.Stderr, "usage: return-tunnel {run|check|doctor} -config FILE")
	os.Exit(2)
}
func fatal(err error) { slog.Error(err.Error()); os.Exit(1) }
