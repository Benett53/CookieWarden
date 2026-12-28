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
