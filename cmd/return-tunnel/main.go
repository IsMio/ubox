package main

import (
	"example.com/return-tunnel/internal/tunnel"
	"flag"
	"fmt"
	"log/slog"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	file := fs.String("config", "return-tunnel.yaml", "configuration file")
	_ = fs.Parse(os.Args[2:])
	cfg, err := tunnel.LoadConfig(*file)
	if err != nil {
		fatal(err)
	}
	switch os.Args[1] {
	case "check":
		fmt.Println("configuration OK")
	case "doctor":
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
