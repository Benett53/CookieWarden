package main

import "strings"

// kind selects the profile layout of a browser family.
type kind string

const (
	firefoxKind  kind = "firefox"
	chromiumKind kind = "chromium"
)

// Browser describes one browser: which binaries may open its stores and where
// its profiles live, relative to a home directory.
type Browser struct {
	Name  string   `json:"name"`
	Kind  kind     `json:"kind"`
	Exe   []string `json:"exe"`
	Roots []string `json:"roots"`
}

var builtinBrowsers = []Browser{
	{"firefox", firefoxKind, []string{"/usr/lib/firefox/firefox", "/usr/lib64/firefox/firefox"}, []string{".mozilla/firefox", ".config/mozilla/firefox"}},
	{"librewolf", firefoxKind, []string{"/usr/lib/librewolf/librewolf", "/usr/share/librewolf/librewolf"}, []string{".librewolf", ".config/librewolf/librewolf"}},
	{"zen", firefoxKind, []string{"/opt/zen-browser-bin/zen-bin", "/usr/lib/zen-browser/zen-bin"}, []string{".zen", ".config/zen"}},
	{"helium", chromiumKind, []string{"/opt/helium-browser-bin/helium"}, []string{".config/net.imput.helium"}},
	{"chromium", chromiumKind, []string{"/usr/lib/chromium/chromium", "/usr/lib64/chromium-browser/chromium-browser"}, []string{".config/chromium"}},
	{"chrome", chromiumKind, []string{"/opt/google/chrome/chrome"}, []string{".config/google-chrome"}},
	{"brave", chromiumKind, []string{"/opt/brave-bin/brave", "/opt/brave.com/brave/brave"}, []string{".config/BraveSoftware/Brave-Browser"}},
	{"vivaldi", chromiumKind, []string{"/opt/vivaldi/vivaldi-bin"}, []string{".config/vivaldi"}},
	{"edge", chromiumKind, []string{"/opt/microsoft/msedge/msedge"}, []string{".config/microsoft-edge"}},
}

// Prefixes also cover SQLite side files (-wal, -shm, -journal) and temp files.
var sensitivePrefixes = map[kind][]string{
	firefoxKind:  {"cookies.sqlite", "key4.db", "key3.db", "logins", "sessionstore"},
	chromiumKind: {"Cookies", "Login Data", "Web Data", "Account Web Data"},
}

// Directories in which every file is sensitive, including subdirectories.
var sensitiveDirs = map[kind]map[string]bool{
	firefoxKind:  {"sessionstore-backups": true},
	chromiumKind: {"Sessions": true, "Sessions_Encrypted": true, "Session Storage": true, "Local Storage": true, "Local Extension Settings": true},
}

// Large directories without guarded files.
var skippedDirs = map[string]bool{
	"storage": true, "cache2": true, "extensions": true, "startupCache": true, "datareporting": true,
	"crashes": true, "saved-telemetry-pings": true, "Crash Reports": true,
	"Cache": true, "Code Cache": true, "GPUCache": true, "IndexedDB": true, "Extensions": true,
	"Service Worker": true, "blob_storage": true, "File System": true,
}

func sensitiveName(k kind, name string) bool {
	for _, p := range sensitivePrefixes[k] {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
