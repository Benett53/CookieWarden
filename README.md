# CookieWarden

Linux daemon that lets only the owning browser open its cookies, sessions and saved logins. Other programs of the same user are refused and reported.

Status: prototype.

## How it works

Browser profiles are readable by every program the user runs. CookieWarden places fanotify permission marks on the session files and decides on each open:

| Check | Refused |
|---|---|
| Binary | Anything except the installed, root-owned browser binary, compared by device and inode |
| Remote control | Browsers started with `--remote-debugging-port`, `--load-extension`, Marionette and similar |
| Injected code | Browsers with executable mappings from files not owned by root, e.g. `LD_PRELOAD` |
| Debugger | Browsers that are being traced |

Files are tracked by inode, so renaming, hard links and bind mounts do not remove the protection.

| Browsers | Guarded data |
|---|---|
| Firefox, LibreWolf, Zen | Cookies, session restore, logins, key database |
| Chromium, Chrome, Brave, Vivaldi, Edge, Helium | Cookies, logins, web data, sessions, local storage, extension settings |

Binary and profile paths follow common distribution packages. `cookiewarden check` lists the files found for the current user. Other locations can be added in the configuration.

## Limits

- No protection against root, malicious browser extensions or phishing pages that relay a login.
- No protection against reading the screen, keyboard input or network traffic.
- If the daemon stops, access is open until systemd restarts it.
- Injected code can hide by removing its mapping or by using the memfd names of the NVIDIA driver, which are accepted.
- Not guarded: Firefox site storage (`storage/`), Chromium IndexedDB, Flatpak and Snap browsers, browsers installed in the home directory, Electron apps.
- Backups and snapshots of a profile are separate files and not guarded.

## Install

Requires Go, systemd and a kernel with `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`.

```bash
CGO_ENABLED=0 go build -o cookiewarden .
sudo ./install.sh
tail -F /var/log/cookiewarden/events.log
```

Findings are written to the journal and to `/var/log/cookiewarden/events.log` (JSON lines, at most about 2 MB, repeated entries once per minute). The file is readable by all local users.

The installed configuration starts in `monitor` mode, which only logs. When the log shows no unexpected entries, set `"mode": "enforce"` in `/etc/cookiewarden/config.json` and restart the service. Remove with `sudo ./install.sh --uninstall`.

## Configuration

| Key | Meaning |
|---|---|
| `mode` | `enforce` or `monitor` |
| `notify` | Desktop notification through `notify-send` |
| `allow_automation` | Accept remote-controlled browsers |
| `allow` | Additional root-owned binaries that may read all stores, e.g. a backup tool. Do not list interpreters or tools like `cp`. |
| `browsers` | Additional browsers: `name`, `kind` (`firefox` or `chromium`), `exe`, `roots` (relative to the home directory) |

## Tests

```bash
go test .
test/vm/run.sh
```

The second command boots the installed kernel in QEMU and runs the attacks against synthetic files. It needs no root.

Parts of this project were created with AI assistance.
