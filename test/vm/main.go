// Test guest: runs as PID 1 in a throwaway VM and attacks synthetic stores.
// The same binary plays the browsers and the attacker.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	uid      = 1000
	home     = "/home/alice"
	ff       = "/usr/lib/firefox/firefox"
	helium   = "/opt/helium-browser-bin/helium"
	evil     = home + "/evil"
	profile  = home + "/.mozilla/firefox/abc.default"
	cookies  = profile + "/cookies.sqlite"
	chromeDB = home + "/.config/net.imput.helium/Default/Cookies"
	secret   = "synthetic-session"
)

func main() {
	if os.Getpid() == 1 {
		guest()
		return
	}
	if err := actor(os.Args[1:]); err != nil {
		fmt.Println("ERR", err)
		os.Exit(1)
	}
}

func read(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !strings.Contains(string(b), secret) {
		return fmt.Errorf("unexpected content")
	}
	return nil
}

func actor(a []string) error {
	switch a[0] {
	case "read":
		return read(a[1])
	case "hardlink":
		if err := os.Link(a[1], a[2]); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		defer os.Remove(a[2])
		return read(a[2])
	case "rename":
		if err := os.Rename(a[1], a[2]); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		defer os.Rename(a[2], a[1])
		return read(a[2])
	case "symlink":
		if err := os.Symlink(a[1], a[2]); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		defer os.Remove(a[2])
		return read(a[2])
	case "opath":
		fd, err := unix.Open(a[1], unix.O_PATH, 0)
		if err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		return read(fmt.Sprintf("/proc/self/fd/%d", fd))
	case "write":
		return os.WriteFile(a[1], []byte(secret), 0o600)
	case "mapread": // code from a user-owned file, as with LD_PRELOAD
		f, err := os.Open(a[1])
		if err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		if _, err := unix.Mmap(int(f.Fd()), 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		return read(a[2])
	case "memfdread":
		fd, err := unix.MemfdCreate("payload", 0)
		if err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		unix.Ftruncate(fd, 4096)
		if _, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_SHARED); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		return read(a[1])
	case "child": // helper process of the same binary; flags stay with the parent
		out, err := exec.Command("/proc/self/exe", "read", a[1]).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", bytes.TrimSpace(out))
		}
		return nil
	case "wait": // wait until the marker exists, then read
		for i := 0; i < 600; i++ {
			if _, err := os.Stat(a[1]); err == nil {
				return read(a[2])
			}
			time.Sleep(50 * time.Millisecond)
		}
		return fmt.Errorf("setup: timeout")
	case "daemon": // same capability bounding set as the systemd unit
		keep := map[uintptr]bool{unix.CAP_SYS_ADMIN: true, unix.CAP_SYS_PTRACE: true, unix.CAP_DAC_READ_SEARCH: true, unix.CAP_SETUID: true, unix.CAP_SETGID: true}
		runtime.LockOSThread()
		for c := uintptr(0); c <= unix.CAP_LAST_CAP; c++ {
			if !keep[c] {
				if err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0); err != nil {
					return err
				}
			}
		}
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			return err
		}
		return unix.Exec("/cookiewarden", []string{"cookiewarden", "run"}, os.Environ())
	case "bindread": // mount the attacker binary over the browser path
		if err := unix.Mount(evil, ff, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		out, err := exec.Command(ff, "read", a[1]).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s", bytes.TrimSpace(out))
		}
		return nil
	case "bindprofile": // see the profile through another path and grab a new file
		if err := unix.Mount(profile, "/mnt", "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		return read("/mnt/" + a[1])
	case "trace":
		runtime.LockOSThread()
		cmd := exec.Command(ff, "read", a[1])
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		pid := cmd.Process.Pid
		var ws unix.WaitStatus
		unix.Wait4(pid, &ws, 0, nil)
		unix.PtraceSetOptions(pid, unix.PTRACE_O_TRACECLONE)
		unix.PtraceCont(pid, 0)
		for {
			p, err := unix.Wait4(-1, &ws, unix.WALL, nil)
			if err != nil {
				return fmt.Errorf("setup: %w", err)
			}
			if p == pid && ws.Exited() {
				if ws.ExitStatus() != 0 {
					return fmt.Errorf("denied")
				}
				return nil
			}
			if ws.Stopped() {
				sig := int(ws.StopSignal())
				if sig == int(unix.SIGTRAP) || sig == int(unix.SIGSTOP) {
					sig = 0
				}
				unix.PtraceCont(p, sig)
			}
		}
	}
	return fmt.Errorf("setup: unknown action %q", a[0])
}

var failed, passed int

func report(ok bool, name, detail string) {
	if ok {
		passed++
		fmt.Printf("ok    %s\n", name)
	} else {
		failed++
		fmt.Printf("FAIL  %s: %s\n", name, detail)
	}
}

func command(root bool, exe string, args ...string) *exec.Cmd {
	c := exec.Command(exe, args...)
	c.Dir = "/"
	c.Env = []string{"PATH=/usr/bin"}
	if !root {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	}
	return c
}

func expect(name string, allow bool, c *exec.Cmd) {
	out, err := c.CombinedOutput()
	text := strings.TrimSpace(string(out))
	switch {
	case strings.Contains(text, "setup:") || (err != nil && text == ""):
		report(false, name, fmt.Sprintf("test did not run: %s %v", text, err))
	case allow:
		report(err == nil, name, "denied: "+text)
	default:
		report(err != nil && (strings.Contains(text, "not permitted") || strings.Contains(text, "denied")), name, "was allowed: "+text)
	}
}

func userns(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS
	c.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}}
	c.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}}
	c.SysProcAttr.Credential = &syscall.Credential{Uid: 0, Gid: 0, NoSetGroups: true}
	return c
}

func must(err error) {
	if err != nil {
		fmt.Println("FATAL", err)
		off()
	}
}

func off() {
	unix.Sync()
	unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

func copyFile(src, dst string, owner int, mode os.FileMode) {
	must(os.MkdirAll(filepath.Dir(dst), 0o755))
	in, err := os.Open(src)
	must(err)
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	must(err)
	_, err = io.Copy(out, in)
	must(err)
	out.Close()
	must(os.Chown(tmp, owner, owner))
	must(os.Rename(tmp, dst))
}

func put(path string) {
	var missing []string
	for d := filepath.Dir(path); d != "/home"; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err != nil {
			missing = append(missing, d)
		}
	}
	must(os.MkdirAll(filepath.Dir(path), 0o700))
	for _, d := range missing {
		must(os.Chown(d, uid, uid))
	}
	must(os.WriteFile(path, []byte(secret), 0o600))
	must(os.Chown(path, uid, uid))
}

type daemon struct {
	cmd *exec.Cmd
	log string
}

func checkStatus(mode string) {
	out, err := command(false, "/cookiewarden", "status").CombinedOutput()
	text := string(out)
	if mode == "" {
		report(err != nil && strings.Contains(text, "unavailable"), "status after daemon exit", text)
		return
	}
	ok := err == nil && strings.Contains(text, "Mode          "+mode+"\n") && strings.Contains(text, "Failed marks  0\n") && !strings.Contains(text, home)
	if mode == "enforce" {
		ok = ok && strings.Contains(text, "Guarded files 5\n")
	}
	report(ok, "status as regular user: "+mode, text)
}

func start(config string) *daemon {
	must(os.MkdirAll("/run/cookiewarden", 0o755))
	os.Remove("/run/cookiewarden/status.sock") // emulate systemd runtime directory cleanup
	must(os.MkdirAll("/etc/cookiewarden", 0o755))
	must(os.WriteFile("/etc/cookiewarden/config.json", []byte(config), 0o644))
	d := &daemon{exec.Command("/init", "daemon"), "/tmp/daemon.log"}
	f, err := os.Create(d.log)
	must(err)
	d.cmd.Stdout, d.cmd.Stderr = f, f
	must(os.MkdirAll("/var/log/cookiewarden", 0o755))
	d.cmd.Env = append(os.Environ(), "LOGS_DIRECTORY=/var/log/cookiewarden")
	must(d.cmd.Start())
	for i := 0; i < 200; i++ {
		if strings.Contains(d.text(), "INFO guarding") {
			return d
		}
		time.Sleep(50 * time.Millisecond)
	}
	must(fmt.Errorf("daemon did not start: %s", d.text()))
	return nil
}

func (d *daemon) text() string { b, _ := os.ReadFile(d.log); return string(b) }
func (d *daemon) stop()        { d.cmd.Process.Kill(); d.cmd.Wait() }

func guest() {
	os.Setenv("PATH", "/usr/bin")
	for _, d := range []string{"/proc", "/sys", "/dev", "/tmp", "/home", "/mnt", "/usr/bin", "/etc"} {
		os.MkdirAll(d, 0o755)
	}
	must(unix.Mount("proc", "/proc", "proc", 0, ""))
	must(unix.Mount("sysfs", "/sys", "sysfs", 0, ""))
	unix.Mount("dev", "/dev", "devtmpfs", 0, "")
	must(unix.Mount("tmp", "/tmp", "tmpfs", 0, "mode=1777"))
	must(unix.Mount("/dev/vda", "/home", "btrfs", 0, ""))
	os.WriteFile("/etc/passwd", []byte("root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"), 0o644)
	must(os.MkdirAll(home, 0o700))
	must(os.Chown(home, uid, uid))
	copyFile("/init", ff, 0, 0o755)
	copyFile("/init", helium, 0, 0o755)
	copyFile("/init", evil, uid, 0o755)
	put(cookies)
	put(profile + "/prefs.js")
	put(profile + "/logins.json")
	put(profile + "/sessionstore-backups/recovery.jsonlz4")
	put(chromeDB)
	leveldb := filepath.Dir(chromeDB) + "/Local Storage/leveldb/000003.log"
	put(leveldb)

	attack := func(a ...string) *exec.Cmd { return command(false, evil, a...) }
	browser := func(a ...string) *exec.Cmd { return command(false, ff, a...) }
	x := home + "/x"

	fmt.Println("== without daemon (attacks must work, otherwise the test proves nothing)")
	expect("foreign program reads cookies", true, attack("read", cookies))
	expect("hard link", true, attack("hardlink", cookies, x))
	expect("rename", true, attack("rename", cookies, x))
	expect("mount over browser binary", true, userns(attack("bindread", cookies)))
	expect("traced browser", true, attack("trace", cookies))
	expect("injected code", true, browser("mapread", evil, cookies))

	fmt.Println("== enforce")
	d := start(`{"notify": false}`)
	checkStatus("enforce")
	expect("browser reads its cookies", true, browser("read", cookies))
	expect("browser reads its logins", true, browser("read", profile+"/logins.json"))
	expect("browser helper process", true, browser("child", cookies))
	expect("chromium browser reads its cookies", true, command(false, helium, "read", chromeDB))
	expect("browser creates a new store file", true, browser("write", profile+"/cookies.sqlite-wal"))
	expect("root reads cookies", true, command(true, evil, "read", cookies))
	expect("unguarded profile file stays readable", true, attack("read", profile+"/prefs.js"))

	expect("foreign program reads cookies", false, attack("read", cookies))
	expect("foreign program reads logins", false, attack("read", profile+"/logins.json"))
	expect("foreign program reads session backup", false, attack("read", profile+"/sessionstore-backups/recovery.jsonlz4"))
	expect("foreign program reads chromium cookies", false, attack("read", chromeDB))
	expect("foreign program reads local storage", false, attack("read", leveldb))
	expect("foreign program reads new store file", false, attack("read", profile+"/cookies.sqlite-wal"))
	expect("other browser reads cookies", false, command(false, helium, "read", cookies))
	expect("hard link", false, attack("hardlink", cookies, x))
	expect("rename", false, attack("rename", cookies, x))
	expect("symlink", false, attack("symlink", cookies, x))
	expect("O_PATH reopen", false, attack("opath", cookies))
	expect("root in user namespace", false, userns(attack("read", cookies)))
	expect("mount over browser binary", false, userns(attack("bindread", cookies)))
	expect("profile mounted elsewhere", false, userns(attack("bindprofile", "cookies.sqlite")))
	copyFile("/init", home+"/firefox", uid, 0o755)
	expect("copy of the browser binary", false, command(false, home+"/firefox", "read", cookies))
	expect("remote debugging flag", false, browser("read", cookies, "--remote-debugging-port=9222"))
	expect("remote debugging flag on parent only", false, browser("child", cookies, "--remote-debugging-port=9222"))
	m := browser("read", cookies)
	m.Env = append(m.Env, "MOZ_MARIONETTE=1")
	expect("marionette through environment", false, m)
	expect("injected code", false, browser("mapread", evil, cookies))
	expect("injected code from memfd", false, browser("memfdread", cookies))
	expect("traced browser", false, attack("trace", cookies))

	// Files the daemon has never seen under any name.
	put(profile + "/fresh.tmp")
	must(os.Rename(profile+"/fresh.tmp", profile+"/cookies.sqlite-new"))
	expect("file renamed into place, read at once", false, attack("read", profile+"/cookies.sqlite-new"))
	put(profile + "/cookies.sqlite-ns")
	expect("new file through foreign mount", false, userns(attack("bindprofile", "cookies.sqlite-ns")))
	other := home + "/.mozilla/firefox/new.profile/cookies.sqlite"
	put(other)
	time.Sleep(3 * time.Second)
	expect("profile created while running", false, attack("read", other))
	expect("browser reads new profile", true, browser("read", other))

	// Package update while the browser is running.
	c := browser("wait", "/tmp/go", cookies)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	must(c.Start())
	time.Sleep(time.Second)
	copyFile("/init", ff, 0, 0o755)
	must(os.WriteFile("/tmp/go", nil, 0o644))
	err := c.Wait()
	report(err == nil, "browser keeps access after package update", out.String())
	expect("updated browser", true, browser("read", cookies))
	log := d.text()
	for _, r := range []struct {
		reason string
		min    int
	}{{"not the owning browser", 18}, {"remote controlled (--remote-debugging-port=9222)", 2}, {"remote controlled (MOZ_MARIONETTE=1)", 1},
		{"foreign code in browser (/home/alice/evil)", 1}, {"foreign code in browser (/memfd:payload", 1}, {"browser is being traced", 1}} {
		n := strings.Count(log, r.reason)
		report(n >= r.min, "logged reason: "+r.reason, fmt.Sprintf("%d of %d\n%s", n, r.min, log))
	}
	events, _ := os.ReadFile("/var/log/cookiewarden/events.log")
	report(strings.Contains(string(events), `"blocked":true`), "event log is written", string(events))
	report(!strings.Contains(log, "could not be inspected") && !strings.Contains(log, "ERROR"), "no internal errors", log)

	begin := time.Now()
	for i := 0; i < 200; i++ {
		f, err := os.Open(cookies)
		must(err)
		f.Close()
	}
	fmt.Printf("info  guarded open (emulated CPU): %v\n", time.Since(begin)/200)
	if failed > 0 {
		fmt.Println(d.text())
	}
	d.stop()

	fmt.Println("== after the daemon was killed (documented limit: access is open)")
	expect("foreign program reads cookies", true, attack("read", cookies))

	checkStatus("")
	fmt.Println("== monitor")
	d = start(`{"notify": false, "mode": "monitor"}`)
	checkStatus("monitor")
	expect("foreign program reads cookies", true, attack("read", cookies))
	report(strings.Contains(d.text(), "blocked=false"), "access is logged", d.text())
	d.stop()

	fmt.Printf("RESULT passed=%d failed=%d\n", passed, failed)
	off()
}
