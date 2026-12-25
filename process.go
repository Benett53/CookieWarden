package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func procPath(pid int, name string) string { return fmt.Sprintf("/proc/%d/%s", pid, name) }

type procStatus struct {
	ppid, tracer int
	root         bool // real, effective, saved and fs uid are all 0 in the host namespace
}

func readStatus(pid int) (procStatus, error) {
	var s procStatus
	data, err := os.ReadFile(procPath(pid, "status"))
	if err != nil {
		return s, err
	}
	seen := 0
	for _, line := range strings.Split(string(data), "\n") {
		key, val, _ := strings.Cut(line, ":")
		f := strings.Fields(val)
		switch key {
		case "PPid", "TracerPid":
			if len(f) != 1 {
				return s, errors.New("malformed status")
			}
			n, err := strconv.Atoi(f[0])
			if err != nil {
				return s, err
			}
			if key == "PPid" {
				s.ppid = n
			} else {
				s.tracer = n
			}
			seen++
		case "Uid":
			s.root = strings.Join(f, " ") == "0 0 0 0"
			seen++
		}
	}
	if seen != 3 {
		return s, errors.New("incomplete status")
	}
	return s, nil
}

func rootOwned(st *unix.Stat_t) bool { return st.Uid == 0 && st.Mode&0o022 == 0 }

// runsBinary reports whether pid executes one of the given installed binaries.
// The path alone proves nothing: in a user namespace anything can be mounted
// over it. The comparison therefore uses device and inode.
func runsBinary(pid int, paths []string) bool {
	var exe unix.Stat_t
	if unix.Stat(procPath(pid, "exe"), &exe) != nil || !rootOwned(&exe) {
		return false
	}
	link, _ := os.Readlink(procPath(pid, "exe"))
	for _, p := range paths {
		var want unix.Stat_t
		if unix.Stat(p, &want) != nil || !rootOwned(&want) {
			continue
		}
		if idOf(&exe) == idOf(&want) {
			return true
		}
		// A package update replaced the binary while the browser was running.
		if exe.Nlink == 0 && exe.Dev == want.Dev && link == p+" (deleted)" {
			return true
		}
	}
	return false
}

var automationFlags = map[string]bool{
	"remote-debugging-port": true, "remote-debugging-pipe": true, "remote-debugging-address": true,
	"load-extension": true, "renderer-cmd-prefix": true, "utility-cmd-prefix": true, "gpu-launcher": true,
	"marionette": true, "start-debugger-server": true,
}

func automationFlag(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if automationFlags[strings.ToLower(name)] {
			return a
		}
	}
	return ""
}

func splitNul(b []byte) []string {
	return strings.Split(string(bytes.TrimRight(b, "\x00")), "\x00")
}

// The NVIDIA driver places generated code in memfds with these names. The name
// can be forged; see "Limits" in the README.
func driverMemfd(path string) bool {
	return strings.HasPrefix(path, "/memfd:/.nvidia_drv.") || strings.HasPrefix(path, "/memfd:/.gl")
}

// foreignCode returns an executable mapping that is not backed by a root-owned
// file, for example a library injected with LD_PRELOAD.
func foreignCode(pid int) (string, error) {
	data, err := os.ReadFile(procPath(pid, "maps"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.SplitN(line, " ", 6) // range perms offset dev inode path
		if len(f) < 6 || !strings.Contains(f[1], "x") || f[4] == "0" {
			continue
		}
		path := strings.TrimSpace(f[5])
		if driverMemfd(path) {
			continue
		}
		var st unix.Stat_t
		err := unix.Stat(procPath(pid, "map_files/"+f[0]), &st)
		if errors.Is(err, unix.ENOENT) {
			continue // unmapped in the meantime
		}
		if err != nil {
			return "", err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFREG && !rootOwned(&st) {
			return path, nil
		}
	}
	return "", nil
}

// judge decides whether pid may open a store of b. An empty reason means yes.
func judge(c *Config, pid int, b *Browser) (reason string) {
	st, err := readStatus(pid)
	if err != nil {
		return "process could not be inspected"
	}
	if st.root {
		return "" // root can stop the daemon anyway
	}
	allowed := b.Exe
	if !runsBinary(pid, b.Exe) {
		if !runsBinary(pid, c.Allow) {
			return "not the owning browser"
		}
		allowed = c.Allow
	}
	// Chromium opens cookies in a helper process that does not carry all flags
	// of the main process, so parents running the same binary are checked too.
	for i := 0; i < 8; i++ {
		if st.tracer != 0 {
			return "browser is being traced"
		}
		if !c.AllowAutomation {
			cmdline, err := os.ReadFile(procPath(pid, "cmdline"))
			if err != nil {
				return "process could not be inspected"
			}
			if f := automationFlag(splitNul(cmdline)); f != "" {
				return "browser is remote controlled (" + f + ")"
			}
			env, err := os.ReadFile(procPath(pid, "environ"))
			if err != nil {
				return "process could not be inspected"
			}
			for _, e := range splitNul(env) {
				if strings.HasPrefix(e, "MOZ_MARIONETTE=") {
					return "browser is remote controlled (" + e + ")"
				}
			}
		}
		code, err := foreignCode(pid)
		if err != nil {
			return "process could not be inspected"
		}
		if code != "" {
			return "foreign code in browser (" + code + ")"
		}
		pid = st.ppid
		if pid <= 1 || !runsBinary(pid, allowed) {
			return ""
		}
		if st, err = readStatus(pid); err != nil {
			return "process could not be inspected"
		}
	}
	return ""
}
