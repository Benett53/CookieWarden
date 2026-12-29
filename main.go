// CookieWarden restricts access to browser session data on Linux.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
)

var version = "0.1.0-dev"

const usage = `usage: cookiewarden <command> [-config file]

  run      guard browser stores (root)
  check    list the stores that would be guarded
  status   query the running daemon
  version  print the version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	fl := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path := fl.String("config", "/etc/cookiewarden/config.json", "configuration file")
	fl.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "run":
		err = run(*path)
	case "check":
		err = check(*path)
	case "status":
		err = showStatus(statusPath, os.Stdout)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cookiewarden:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	g, err := newGuard(cfg)
	if err != nil {
		return err
	}
	// Events must be answered before the first mark exists.
	done := make(chan error, 1)
	go func() { done <- g.run() }()
	g.scan()
	go g.inotifyLoop()
	go g.scanLoop()
	listener, err := g.listenStatus(statusPath)
	if err != nil {
		slog.Warn("status unavailable", "err", err)
	} else {
		defer listener.Close()
	}
	stats := g.snapshot()
	slog.Info("guarding", "mode", cfg.Mode, "files", stats.files, "directories", stats.dirs, "failed_marks", stats.failed)
	if s := os.Getenv("NOTIFY_SOCKET"); s != "" {
		if c, err := net.Dial("unixgram", s); err == nil {
			c.Write([]byte("READY=1"))
			c.Close()
		}
	}
	return <-done
}

type printer struct{ files int }

func (p *printer) dir(int, string, fileID, trackedDir) {}
func (p *printer) file(_ int, path string, _ fileID, s *store) {
	p.files++
	fmt.Printf("%-10s %s\n", s.browser.Name, path)
}

func check(path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	users, err := accounts()
	if err != nil {
		return err
	}
	p := &printer{}
	scan(cfg.Browsers, users, p)
	fmt.Printf("%d files\n", p.files)
	return nil
}
