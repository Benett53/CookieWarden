package main

import (
	"context"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type notificationKey struct {
	uid uint32
	exe string
}

// Limit desktop notifications per user and program.
type notifier struct {
	bin  string
	mu   sync.Mutex
	last map[notificationKey]time.Time
}

func newNotifier(enabled bool) *notifier {
	n := &notifier{last: map[notificationKey]time.Time{}}
	if enabled {
		n.bin, _ = exec.LookPath("notify-send")
	}
	return n
}

func (n *notifier) send(u account, browser, exe, reason string, blocked bool) {
	if n.bin == "" {
		return
	}
	if n.recent(u.uid, exe, time.Now()) {
		return
	}
	bus := fmt.Sprintf("/run/user/%d/bus", u.uid)
	if _, err := os.Stat(bus); err != nil {
		return
	}
	title := "Access to browser session data blocked"
	if !blocked {
		title = "Access to browser session data detected"
	}
	body := html.EscapeString(fmt.Sprintf("%s tried to read %s data: %s", filepath.Base(exe), browser, reason))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.bin, "--app-name=CookieWarden", "--icon=security-high", "--", title, body)
	cmd.Env = []string{"DBUS_SESSION_BUS_ADDRESS=unix:path=" + bus}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: u.uid, Gid: u.gid}}
	_ = cmd.Run()
}

func (n *notifier) recent(uid uint32, exe string, now time.Time) bool {
	n.mu.Lock()
	key := notificationKey{uid, exe}
	for k, t := range n.last {
		if now.Sub(t) > 30*time.Second {
			delete(n.last, k)
		}
	}
	_, recent := n.last[key]
	if !recent {
		n.last[key] = now
	}
	n.mu.Unlock()
	return recent
}
