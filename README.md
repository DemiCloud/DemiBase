# DemiBase

What DemiCloud's Go applications share, with no GUI code: application folders (per-user, portable or system), file I/O, secrets, passkey sign-in, HTTP timeouts, bills of materials, WSL paths, and release and CI tooling.

```go
dirs, err := demibase.Find("acme/tool", "config.toml")
cfg := defaults()
err = demibase.LoadTOML(filepath.Join(dirs.Config, "config.toml"), &cfg)
err = demibase.SaveJSON(filepath.Join(dirs.State, "state.json"), state)
```

## Who owns what

| Kind | Owner | Rule |
|---|---|---|
| Config | user | TOML; written only on an explicit save |
| State | app | JSON; machine-local, written silently, safe to lose |
| Data | app or its service | must not be lost; one process writes it |
| Cache | app | can be deleted at any time |

## Folders

| | Linux | Windows | Other | Portable |
|---|---|---|---|---|
| Config | `$XDG_CONFIG_HOME/<id>` | `%AppData%\<id>` | user config dir | beside the executable |
| State | `$XDG_STATE_HOME/<id>` | `%LocalAppData%\<id>` | same as Config | `state/` |
| Data | `$XDG_DATA_HOME/<id>` | `%LocalAppData%\<id>\data` | same as Config | `data/` |
| Cache | `$XDG_CACHE_HOME/<id>` | `%LocalAppData%\<id>\cache` | user cache dir | `cache/` |

Logs are in `State/logs`. A field is `""` if the system has no such place, so check before joining.
An app is portable when one of the config names passed to `Find` sits beside its executable.
Pass no config names to get the installed folders, for example when the user names a config file with a flag.

## System install (Linux)

```go
dirs, err := demibase.FindWithSystem("tool", "/etc/tool", "config.toml")
```

This is a system install when `/etc/tool/config.toml` exists. A portable
config, or one in the user's own config folder, comes first. A system config
that may not be read is an error.

| Field | System install | systemd override |
|---|---|---|
| Config | the folder given | |
| State | `/var/lib/<id>` | `STATE_DIRECTORY` |
| Data | `State/data` | |
| Cache | `/var/cache/<id>` | `CACHE_DIRECTORY` |
| Logs | `/var/log/<id>` | `LOGS_DIRECTORY` |
| Runtime | `/run/<id>` | `RUNTIME_DIRECTORY` |

`Share` holds read-only shipped files: `<prefix>/share/<id>` when the program is
in `<prefix>/bin` or `<prefix>/sbin`, whether or not this is a system install.
`Runtime` is otherwise `$XDG_RUNTIME_DIR/<id>`.

DemiBase creates none of these. The installer must make `/var/lib/<id>` and the
rest writable by whoever runs the program. `SaveJSON` writes files that only
their owner can read, so one account should run it.

## Windows GUI programs

```go
demibase.AttachConsole() // output reaches the terminal that started the program
stop, err := demibase.CaptureCrashes(filepath.Join(dirs.Logs, "crash.log"))
if err == nil {
	defer stop()
}
```

`AttachConsole` does nothing on other systems. `CaptureCrashes` works everywhere.

## Private files

Go reports made-up modes on Windows, so testing `Mode().Perm()&0o077` there
says nothing. `CheckPrivate(path)` reads the mode on Unix and the access list on
Windows, and wraps `ErrNotPrivate` when other users can get at the file.
`WriteFile`, `SaveTOML` and `SaveJSON` limit the access list to match a private
mode, where the volume has access lists.

## Strict config

`LoadTOMLStrict` and `LoadJSONStrict` reject unknown or misspelled keys. A
missing key is not an error: set defaults before loading, or use pointer fields.

## HTTP

`httpclient.New(overall)` returns a client that gives up on a server that does
not connect or answer. `overall` limits the whole request; zero leaves large
downloads alone.

## Bill of materials

Package `bom` lists what a program is built from, for a version command or a
credits dialog. Go and the linked modules are read from the binary; pass
anything else it ships as arguments.

```go
for _, c := range bom.List(bom.Component{Name: "tool", Version: "1.0", URL: "https://example.com/tool"}) {
	fmt.Println(c.Name, c.Version, c.URL)
}
```

## WSL

Package `wsl` works with the Windows Subsystem for Linux.

```go
distros, err := wsl.Distros(ctx)              // Windows only; starts nothing
home, err := wsl.Home(ctx, distros[0].Name)   // Windows only; starts the distribution
path := wsl.UNC(distros[0].Name, home)        // \\wsl.localhost\Ubuntu\home\alice
```

`IsWSL` reports whether a Linux program runs under WSL.
`ToWindows` and `ToWSL` convert between `/mnt/c/...` and `C:\...`, and report `false` when a path has no equivalent.

## Secrets

Package `secret` keeps small secrets in a file encrypted with a key held by the system:
DPAPI on Windows, the Secret Service on Linux, the login keychain on macOS.

```go
store, err := secret.Open(ctx, "acme/tool", filepath.Join(dirs.State, "tokens"))
switch {
case errors.Is(err, secret.ErrUnavailable):
	// No keyring: store is nil, so keep the secrets in memory only.
case err != nil:
	return err
default:
	err = store.Set("alice@example.com", token)
	token, found, err := store.Get("alice@example.com")
	err = store.Delete("alice@example.com")
}
```

There is often no keyring under WSL, SSH or on a headless machine.
A locked keyring counts as unavailable: no prompt is asked for, though macOS may show its own for a locked keychain.
The encryption protects the file, not against other programs running as the same user.

On macOS the key is stored and read through `/usr/bin/security`, so no cgo is needed.
The keychain item trusts that tool, not the program, so an updated or unsigned build reads it without a prompt.

## Passkeys

Package `webauthn` signs in with a passkey or security key.
It does sign-in only, not registration, on Windows and Linux.

Windows shows its own prompt (`webauthn.dll`).
Linux has none, so the package talks to a FIDO2 USB security key itself: phones, Windows Hello and password-manager passkeys do not work there.
The app asks for the PIN and tells the user to touch the key:

```go
reply, err = webauthn.GetWith(ctx, origin, challenge, webauthn.Prompts{
	PIN:   func(ctx context.Context, retries int) (string, error) { return askPIN(retries) },
	Touch: func() { fmt.Println("Touch your security key") },
})
```

On Linux the user also needs access to `/dev/hidraw*`, which the FIDO udev rules give (shipped with systemd 252 and later, or with `libfido2`).

```go
if webauthn.Available() {
	reply, err = webauthn.Get(ctx, "https://idm.example.com", challenge)
}
```

`challenge` is the server's JSON `RequestChallengeResponse`, and `reply` the JSON
`PublicKeyCredential` to send back. Take the origin from the program's own
settings, never from the server: a challenge for another site is refused.
The check has no public suffix list. Extensions, including the U2F `appid`,
are ignored. The prompt belongs to the foreground window.
`webauthn.ErrCanceled` means the user closed it.

## Makefile

`mk/release.mk` adds the `help`, `release` and `clean` targets.
Set its variables, listed at the top of the file, and include it after your own targets.
This finds the file in the version of DemiBase that your `go.mod` requires:

```make
NAME := tool
DEMIBASE := github.com/DemiCloud/DemiBase
include $(shell go mod download $(DEMIBASE) && go list -m -f '{{.Dir}}' $(DEMIBASE))/mk/release.mk
```

`CMDS_<os>` builds a different set of commands for one system.
`WINDOWS_LDFLAGS` applies to every command built for Windows, and
`WINDOWS_LDFLAGS_<cmd>` replaces it for one command. This adds a window program
on Windows while `tool` keeps its console:

```make
CMDS := tool
CMDS_windows := tool tool-ui
WINDOWS_LDFLAGS_tool-ui := -H=windowsgui
```

`release` also writes a [CycloneDX](https://cyclonedx.org) SBOM beside each
binary, as `<asset>.cdx.json`: modules, versions, hashes, detected licences,
commit and build settings. Publish it with the binary. It lists Go modules
only. For embedded programs and assets, set `SBOM_EXTRA` to a command that
takes `<goos> <goarch> <file.cdx.json>` and calls
`bom.AddToCycloneDX(file, components...)`.

With `APP_ID` set and darwin in `PLATFORMS`, `release` ships `APP_CMD` for macOS
as `<asset>.zip` holding `<APP_NAME>.app`, with its SBOM beside it:

```make
NAME := tool
PLATFORMS := linux/amd64 windows/amd64 darwin/arm64 darwin/amd64
APP_ID := org.example.tool
APP_NAME := Tool
APP_ICON := assets/icon.png
```

The app is not signed with a developer certificate or notarised, so macOS
blocks a downloaded copy until the user allows it in Privacy & Security.

## Size check and CI

`cmd/sizecheck` builds each command stripped, then reports its size and linked
modules. With `-base` it compares with a git ref, warns on growth over 10% and
lists newly linked modules. Growth never fails the build.

```sh
go run github.com/DemiCloud/DemiBase/cmd/sizecheck@v0.13.0 -base main
```

`mk/ci.mk` adds it as `make sizecheck`.

The reusable workflow checks `go mod tidy`, runs `make test lint` and runs the
size check:

```yaml
jobs:
  check:
    uses: DemiCloud/DemiBase/.github/workflows/go-check.yml@v0.13.0
```

## Scope

New code enters DemiBase only when two apps already need it and it has no GUI or domain knowledge.
It is a library, not a framework.
