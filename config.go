package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is read from /etc/cookiewarden/config.json. A missing file means defaults.
type Config struct {
	// Mode is "enforce" (block) or "monitor" (log only).
	Mode string `json:"mode"`
	// Notify sends a desktop notification to the affected user.
	Notify bool `json:"notify"`
	// AllowAutomation accepts browsers started with remote control flags.
	AllowAutomation bool `json:"allow_automation"`
	// Allow lists additional root-owned binaries that may read every store,
	// for example a backup tool. Never list interpreters or cp/cat here.
	Allow []string `json:"allow"`
	// Browsers adds definitions or replaces built-in ones with the same name.
	Browsers []Browser `json:"browsers"`
}

func loadConfig(path string) (*Config, error) {
	c := &Config{Mode: "enforce", Notify: true}
	f, err := os.Open(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		defer f.Close()
		d := json.NewDecoder(f)
		d.DisallowUnknownFields()
		if err := d.Decode(c); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if c.Mode != "enforce" && c.Mode != "monitor" {
		return nil, fmt.Errorf("mode must be enforce or monitor, not %q", c.Mode)
	}
	merged := append([]Browser{}, builtinBrowsers...)
	for _, b := range c.Browsers {
		if b.Name == "" || (b.Kind != firefoxKind && b.Kind != chromiumKind) {
			return nil, fmt.Errorf("browser %q: name and kind (firefox or chromium) are required", b.Name)
		}
		for _, r := range b.Roots {
			if !filepath.IsLocal(r) {
				return nil, fmt.Errorf("browser %q: root %q must be relative to the home directory", b.Name, r)
			}
		}
		replaced := false
		for i := range merged {
			if merged[i].Name == b.Name {
				merged[i], replaced = b, true
			}
		}
		if !replaced {
			merged = append(merged, b)
		}
	}
	c.Browsers = merged
	return c, nil
}

type account struct {
	uid, gid uint32
	home     string
}

// accounts returns the regular users from /etc/passwd.
func accounts() ([]account, error) {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	var out []account
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 || !filepath.IsAbs(f[5]) || f[5] == "/" {
			continue
		}
		uid, err1 := strconv.ParseUint(f[2], 10, 32)
		gid, err2 := strconv.ParseUint(f[3], 10, 32)
		if err1 != nil || err2 != nil || uid < 1000 || uid >= 65534 {
			continue
		}
		out = append(out, account{uint32(uid), uint32(gid), f[5]})
	}
	return out, nil
}
