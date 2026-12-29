package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSensitiveName(t *testing.T) {
	for _, c := range []struct {
		k    kind
		name string
		want bool
	}{
		{firefoxKind, "cookies.sqlite", true}, {firefoxKind, "cookies.sqlite-wal", true},
		{firefoxKind, "sessionstore.jsonlz4.tmp", true}, {firefoxKind, "places.sqlite", false},
		{firefoxKind, "prefs.js", false}, {chromiumKind, "Cookies-journal", true},
		{chromiumKind, "Login Data For Account", true}, {chromiumKind, "History", false},
	} {
		if got := sensitiveName(c.k, c.name); got != c.want {
			t.Errorf("%s %q = %v", c.k, c.name, got)
		}
	}
}

func TestAutomationFlag(t *testing.T) {
	for _, a := range []string{"--remote-debugging-port=9222", "-remote-debugging-port", "--marionette", "-MARIONETTE", "--load-extension=/x"} {
		if automationFlag([]string{"browser", a}) == "" {
			t.Errorf("%s not detected", a)
		}
	}
	if f := automationFlag([]string{"browser", "--new-window", "https://example.com/?a=--marionette"}); f != "" {
		t.Errorf("unexpected match %s", f)
	}
}

func TestConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	if c, err := loadConfig(p); err != nil || c.Mode != "enforce" {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for _, bad := range []string{`{"mode":"off"}`, `{"mdoe":"monitor"}`, `{"browsers":[{"name":"x","kind":"firefox","roots":["../etc"]}]}`} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := loadConfig(p); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	os.WriteFile(p, []byte(`{"browsers":[{"name":"firefox","kind":"firefox","exe":["/x"],"roots":["a"]}]}`), 0o600)
	c, err := loadConfig(p)
	if err != nil || len(c.Browsers) != len(builtinBrowsers) || c.Browsers[0].Exe[0] != "/x" {
		t.Fatalf("override: %+v %v", c, err)
	}
}

func TestEventLog(t *testing.T) {
	l := newEventLog(t.TempDir())
	now := time.Now()
	l.add(event{Time: now, Exe: "/a", File: "f"})
	l.add(event{Time: now.Add(time.Second), Exe: "/a", File: "f"})
	l.add(event{Time: now.Add(2 * time.Minute), Exe: "/a", File: "f"})
	b, err := os.ReadFile(l.path)
	if err != nil || strings.Count(string(b), "\n") != 2 {
		t.Fatalf("want 2 lines, got %q %v", b, err)
	}
	l.limit = 1
	l.add(event{Time: now, Exe: "/b", File: "f"})
	old, _ := os.ReadFile(l.path + ".1")
	cur, _ := os.ReadFile(l.path)
	if string(old) != string(b) || strings.Count(string(cur), "\n") != 1 {
		t.Fatalf("rotation: %q %q", old, cur)
	}
	newEventLog("").add(event{}) // must not write anywhere
}

func TestEventLogRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	l := newEventLog(dir)
	e := event{Time: time.Now(), Exe: "/a", File: "f"}
	l.add(e)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.Time = e.Time.Add(time.Second)
	l.add(e)
	b, err := os.ReadFile(l.path)
	if err != nil || strings.Count(string(b), "\n") != 1 {
		t.Fatalf("retry: %q %v", b, err)
	}
}

func TestNotificationUsers(t *testing.T) {
	n := newNotifier(false)
	now := time.Now()
	if n.recent(1000, "/a", now) || n.recent(1001, "/a", now) || n.recent(1000, "/b", now) || !n.recent(1000, "/a", now) || n.recent(1000, "/a", now.Add(31*time.Second)) {
		t.Fatal("expected a separate 30 second window per user and executable")
	}
}

func TestMarkRetry(t *testing.T) {
	calls := 0
	g := &guard{files: map[fileID]*store{}, dirs: map[fileID]trackedDir{}, ino: -1, mark: func(fd int, mask uint64) error {
		calls++
		if calls <= 2 {
			return os.ErrPermission
		}
		return nil
	}}
	for i := 0; i < 2; i++ {
		m := &markScan{guard: g, seen: make(map[fileID]struct{})}
		m.dir(-1, "profile", fileID{1, 1}, trackedDir{})
		m.file(-1, "cookies.sqlite", fileID{1, 2}, &store{})
		m.file(-1, "link", fileID{1, 2}, &store{})
		if m.stats.files != i || m.stats.dirs != i || m.stats.failed != 2-2*i || calls != 2*(i+1) {
			t.Fatalf("scan %d: %+v, calls %d", i, m.stats, calls)
		}
	}
}
