package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type guard struct {
	cfg      *Config
	fan, ino int
	rescan   chan struct{}
	notifier *notifier
	events   *eventLog

	scanMu sync.Mutex
	last   scanStats
	mark   func(int, uint64) error
	mu     sync.Mutex
	files  map[fileID]*store
	dirs   map[fileID]trackedDir
	repMu  sync.Mutex
}

func newGuard(cfg *Config) (*guard, error) {
	fan, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_UNLIMITED_MARKS|unix.FAN_UNLIMITED_QUEUE,
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_LARGEFILE|unix.O_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("fanotify_init (root and CONFIG_FANOTIFY_ACCESS_PERMISSIONS are required): %w", err)
	}
	in, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("inotify_init: %w", err)
	}
	return &guard{cfg: cfg, fan: fan, ino: in, rescan: make(chan struct{}, 1), notifier: newNotifier(cfg.Notify),
		mark: func(fd int, mask uint64) error {
			return unix.FanotifyMark(fan, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, fdPath(fd))
		},
		events: newEventLog(os.Getenv("LOGS_DIRECTORY")),
		files:  map[fileID]*store{}, dirs: map[fileID]trackedDir{}}, nil
}

func fdPath(fd int) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }

// Keep lookup metadata even if a mark fails. A parent directory may still
// deliver permission events. Refresh marks independently on every scan.
type markScan struct {
	*guard
	seen  map[fileID]struct{}
	stats scanStats
}

func (m *markScan) dir(fd int, path string, id fileID, d trackedDir) {
	m.mu.Lock()
	m.dirs[id] = d
	m.mu.Unlock()
	if m.record(fd, path, id, unix.FAN_OPEN_PERM|unix.FAN_EVENT_ON_CHILD) {
		m.stats.dirs++
	}
	if _, err := unix.InotifyAddWatch(m.ino, fdPath(fd), unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_ONLYDIR); err != nil {
		slog.Warn("directory changes are only picked up periodically", "path", path, "err", err)
	}
}

func (m *markScan) file(fd int, path string, id fileID, s *store) {
	m.remember(id, s)
	if m.record(fd, path, id, unix.FAN_OPEN_PERM) {
		m.stats.files++
	}
}

// FAN_MARK_ADD is idempotent. Count each inode once, including hard links.
func (m *markScan) record(fd int, path string, id fileID, mask uint64) bool {
	if _, seen := m.seen[id]; seen {
		return false
	}
	err := m.mark(fd, mask)
	m.seen[id] = struct{}{}
	if err != nil {
		m.stats.failed++
		slog.Error("mark failed", "path", path, "err", err)
	}
	return err == nil
}

func (g *guard) remember(id fileID, s *store) {
	g.mu.Lock()
	g.files[id] = s
	g.mu.Unlock()
}

func (g *guard) scan() {
	g.scanMu.Lock()
	defer g.scanMu.Unlock()
	users, err := accounts()
	if err != nil {
		slog.Error("cannot read accounts", "err", err)
		return
	}
	m := &markScan{guard: g, seen: make(map[fileID]struct{})}
	scan(g.cfg.Browsers, users, m)
	m.stats.finished = time.Now()
	g.mu.Lock()
	g.last = m.stats
	g.mu.Unlock()
}

func (g *guard) snapshot() scanStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.last
}

// scanLoop picks up new profiles and replaced files.
func (g *guard) scanLoop() {
	for {
		select {
		case <-g.rescan:
			time.Sleep(200 * time.Millisecond)
		case <-time.After(30 * time.Second):
		}
		g.scan()
	}
}

func (g *guard) inotifyLoop() {
	buf := make([]byte, 64<<10)
	for {
		n, err := unix.Read(g.ino, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			slog.Error("inotify stopped", "err", err)
			return
		}
		select {
		case g.rescan <- struct{}{}:
		default:
		}
	}
}

// run answers permission events until the descriptor fails.
func (g *guard) run() error {
	buf := make([]byte, 64<<10)
	const size = int(unsafe.Sizeof(unix.FanotifyEventMetadata{}))
	for {
		n, err := unix.Read(g.fan, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("fanotify read: %w", err)
		}
		for off := 0; off+size <= n; {
			ev := *(*unix.FanotifyEventMetadata)(unsafe.Pointer(&buf[off]))
			if ev.Vers != unix.FANOTIFY_METADATA_VERSION || int(ev.Event_len) < size {
				return fmt.Errorf("unsupported fanotify metadata version %d", ev.Vers)
			}
			off += int(ev.Event_len)
			if ev.Fd >= 0 {
				go g.handle(int(ev.Fd), int(ev.Pid))
			}
		}
	}
}

func (g *guard) handle(fd, pid int) {
	defer unix.Close(fd)
	verdict := uint32(unix.FAN_ALLOW)
	defer func() {
		r := unix.FanotifyResponse{Fd: int32(fd), Response: verdict}
		b := unsafe.Slice((*byte)(unsafe.Pointer(&r)), unsafe.Sizeof(r))
		g.repMu.Lock()
		defer g.repMu.Unlock()
		if _, err := unix.Write(g.fan, b); err != nil && err != unix.ENOENT {
			slog.Error("fanotify response failed", "err", err)
		}
	}()
	if pid == os.Getpid() {
		return
	}
	s := g.lookup(fd)
	if s == nil {
		return
	}
	reason := judge(g.cfg, pid, s.browser)
	if reason == "" {
		return
	}
	enforce := g.cfg.Mode == "enforce"
	if enforce {
		verdict = unix.FAN_DENY
	}
	exe, _ := os.Readlink(procPath(pid, "exe"))
	file, _ := os.Readlink(fdPath(fd))
	slog.Warn("foreign access", "blocked", enforce, "browser", s.browser.Name, "exe", exe, "pid", pid, "file", file, "reason", reason)
	go g.events.add(event{time.Now(), enforce, s.browser.Name, exe, pid, file, reason})
	go g.notifier.send(s.owner, s.browser.Name, exe, reason, enforce)
}

// lookup returns the store that the opened file belongs to, or nil.
func (g *guard) lookup(fd int) *store {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil
	}
	id := idOf(&st)
	g.mu.Lock()
	s := g.files[id]
	g.mu.Unlock()
	if s != nil {
		if st.Uid != s.owner.uid {
			return nil
		}
		return s
	}
	// Unknown file in a guarded directory: either harmless or just created.
	path, err := os.Readlink(fdPath(fd))
	if err != nil {
		return nil
	}
	path = strings.TrimSuffix(path, " (deleted)")
	var pst unix.Stat_t
	if unix.Stat(filepath.Dir(path), &pst) == nil {
		g.mu.Lock()
		d, ok := g.dirs[idOf(&pst)]
		g.mu.Unlock()
		if ok {
			if st.Uid != d.store.owner.uid || (!d.all && !sensitiveName(d.store.browser.Kind, filepath.Base(path))) {
				return nil
			}
			g.remember(id, d.store)
			if err := g.mark(fd, unix.FAN_OPEN_PERM); err != nil {
				slog.Error("file mark failed", "path", path, "err", err)
			}
			return d.store
		}
	}
	// The path belongs to another mount namespace. Find the file by identity.
	g.scan()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.files[id]
}
