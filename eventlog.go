package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// eventLog keeps findings in a file of its own, because the journal may be
// small and rotated by unrelated output. One JSON object per line. The previous
// file is kept as events.log.1, which bounds the total size.
type eventLog struct {
	path  string
	limit int64
	mu    sync.Mutex
	last  map[string]time.Time
}

type event struct {
	Time    time.Time `json:"time"`
	Blocked bool      `json:"blocked"`
	Browser string    `json:"browser"`
	Exe     string    `json:"exe"`
	Pid     int       `json:"pid"`
	File    string    `json:"file"`
	Reason  string    `json:"reason"`
}

// newEventLog returns a log in dir, or one that discards everything if dir is empty.
func newEventLog(dir string) *eventLog {
	l := &eventLog{limit: 1 << 20, last: map[string]time.Time{}}
	if dir != "" {
		l.path = filepath.Join(dir, "events.log")
	}
	return l
}

// add writes e unless the same program, file and reason was logged within a minute.
func (l *eventLog) add(e event) {
	if l.path == "" {
		return
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, t := range l.last {
		if e.Time.Sub(t) > time.Minute {
			delete(l.last, k)
		}
	}
	key := e.Exe + "\x00" + e.File + "\x00" + e.Reason
	if _, recent := l.last[key]; recent {
		return
	}
	if st, err := os.Stat(l.path); err == nil && st.Size() >= l.limit {
		if err := os.Rename(l.path, l.path+".1"); err != nil {
			slog.Error("event log rotation failed", "err", err)
		}
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		slog.Error("event log is not writable", "err", err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		slog.Error("event log is not writable", "err", err)
		return
	}
	l.last[key] = e.Time
}
