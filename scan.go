package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// fileID identifies a file independent of its path, so renamed, hard-linked
// and bind-mounted stores are still recognised.
type fileID struct{ dev, ino uint64 }

func idOf(st *unix.Stat_t) fileID { return fileID{uint64(st.Dev), st.Ino} }

type store struct {
	browser *Browser
	owner   account
}

type trackedDir struct {
	store *store
	all   bool // every file below is sensitive
}

// visitor receives open O_PATH/O_RDONLY descriptors that are valid only during the call.
type visitor interface {
	dir(fd int, path string, id fileID, d trackedDir)
	file(fd int, path string, id fileID, s *store)
}

const maxDepth = 5

// scan walks all profile roots. Users control these directories while the
// daemon runs as root, so symlinks are never followed below the home
// directory and entries must belong to the user.
func scan(browsers []Browser, users []account, v visitor) {
	for _, u := range users {
		for i := range browsers {
			s := &store{&browsers[i], u}
			for _, root := range browsers[i].Roots {
				fd, err := openBelow(u.home, root)
				if err != nil {
					continue
				}
				walk(fd, filepath.Join(u.home, root), s, 0, false, v)
			}
		}
	}
}

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func openBelow(home, rel string) (int, error) {
	fd, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(filepath.Clean(rel), "/") {
		next, err := unix.Openat(fd, part, dirFlags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// walk takes ownership of fd.
func walk(fd int, path string, s *store, depth int, all bool, v visitor) {
	d := os.NewFile(uintptr(fd), path)
	defer d.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != s.owner.uid {
		return
	}
	if depth <= 1 || all {
		// Mark before listing so files created in between raise events.
		v.dir(fd, path, idOf(&st), trackedDir{s, all})
	}
	names, _ := d.Readdirnames(-1)
	marked := depth <= 1 || all
	for _, name := range names {
		var est unix.Stat_t
		if unix.Fstatat(fd, name, &est, unix.AT_SYMLINK_NOFOLLOW) != nil {
			continue
		}
		child := filepath.Join(path, name)
		switch est.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if depth+1 > maxDepth || (!all && skippedDirs[name]) {
				continue
			}
			if cfd, err := unix.Openat(fd, name, dirFlags, 0); err == nil {
				walk(cfd, child, s, depth+1, all || sensitiveDirs[s.browser.Kind][name], v)
			}
		case unix.S_IFREG:
			if !all && !sensitiveName(s.browser.Kind, name) {
				continue
			}
			if !marked {
				v.dir(fd, path, idOf(&st), trackedDir{s, all})
				marked = true
			}
			// O_PATH does not raise an open event for the daemon itself.
			ffd, err := unix.Openat(fd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				continue
			}
			if unix.Fstat(ffd, &est) == nil && est.Mode&unix.S_IFMT == unix.S_IFREG && est.Uid == s.owner.uid {
				v.file(ffd, child, idOf(&est), s)
			}
			unix.Close(ffd)
		}
	}
}
