package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const statusPath = "/run/cookiewarden/status.sock"

type scanStats struct {
	files, dirs, failed int
	finished            time.Time
}

// The service manager owns and cleans up the runtime directory.
func (g *guard) listenStatus(path string) (net.Listener, error) {
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.SetWriteDeadline(time.Now().Add(time.Second))
			s := g.snapshot()
			age := "never"
			if !s.finished.IsZero() {
				age = time.Since(s.finished).Truncate(time.Second).String() + " ago"
			}
			fmt.Fprintf(c, "Service       running\nMode          %s\nGuarded files %d\nDirectories   %d\nFailed marks  %d\nLast scan     %s\n", g.cfg.Mode, s.files, s.dirs, s.failed, age)
			c.Close()
		}
	}()
	return l, nil
}

func showStatus(path string, out io.Writer) error {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return fmt.Errorf("daemon status unavailable: %w", err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, err := io.ReadAll(io.LimitReader(c, 1024))
	if err != nil {
		return err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return io.ErrUnexpectedEOF
	}
	_, err = out.Write(data)
	return err
}
