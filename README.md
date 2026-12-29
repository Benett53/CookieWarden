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

Requires systemd and a Linux kernel with `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`. Desktop notifications use `notify-send`.

Download the [Linux x86_64 installer and its SHA-256 file](https://github.com/Benett53/CookieWarden/releases/latest) into the same directory. Run these commands there to install or update the service:

```bash
sha256sum -c cookiewarden-0.1.0-linux-x86_64.run.sha256
sudo bash cookiewarden-0.1.0-linux-x86_64.run
cookiewarden status
```

To remove the service, configuration and event logs, run `sudo bash cookiewarden-0.1.0-linux-x86_64.run --uninstall`.

### Build from source

Building locally requires Go.

```bash
CGO_ENABLED=0 go build -o cookiewarden .
sudo ./install.sh
cookiewarden status
tail -F /var/log/cookiewarden/events.log
```

Findings are written to the journal and to `/var/log/cookiewarden/events.log` (JSON lines, at most about 2 MB, repeated entries once per minute). The file is readable by all local users.

The installed configuration starts in `monitor` mode, which only logs. When the log shows no unexpected entries, set `"mode": "enforce"` in `/etc/cookiewarden/config.json` and restart the service. For a source installation, remove with `sudo ./install.sh --uninstall`.

## Service status

`cookiewarden status` queries the running daemon through `/run/cookiewarden/status.sock`. All local users can read the mode, scan age and aggregate counts. No profile paths or user IDs are returned. The command exits with an error if the daemon cannot be reached.

File and directory counts include successful fanotify marks from the last completed scan, counted once per inode. Failed marks are reported separately and retried on the next scan if the entry is still present. Zero failures does not guarantee that every profile was discovered. In monitor mode the marks only trigger logging.

When upgrading, run the installer again to update both the binary and the systemd unit. The unit creates the runtime directory for the socket. An existing configuration is preserved.

## Configuration

| Key | Meaning |
|---|---|
| `mode` | `enforce` or `monitor` |
| `notify` | Desktop notification through `notify-send` |
| `allow_automation` | Accept remote-controlled browsers |
| `allow` | Additional root-owned binaries that may read all stores, e.g. a backup tool. Do not list interpreters or tools like `cp`. |
| `browsers` | Additional browsers: `name`, `kind` (`firefox` or `chromium`), `exe`, `roots` (relative to the home directory) |

## Release build

Run `packaging/release.sh` on Linux x86_64 with Go, GNU tar and gzip. The installer and checksum are written to `dist/`. Run `test/installer.sh dist/cookiewarden-0.1.0-linux-x86_64.run fced793` to test a staged installation, upgrade from the prototype, VM checks and removal.

## Tests

```bash
go test .
test/vm/run.sh
```

The second command boots the installed kernel in QEMU and runs the attacks against synthetic files. It needs no root.

Parts of this project were created with AI assistance.
