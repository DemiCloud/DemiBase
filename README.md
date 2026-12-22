# DemiBase

Per-user folders and file I/O for Go applications. No GUI code.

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

## Windows GUI programs

```go
demibase.AttachConsole() // output reaches the terminal that started the program
stop, err := demibase.CaptureCrashes(filepath.Join(dirs.Logs, "crash.log"))
if err == nil {
	defer stop()
}
```

`AttachConsole` does nothing on other systems. `CaptureCrashes` works everywhere.

## Makefile

`mk/release.mk` adds the `help`, `release` and `clean` targets.
Set its variables, listed at the top of the file, and include it after your own targets.
This finds the file in the version of DemiBase that your `go.mod` requires:

```make
NAME := tool
DEMIBASE := github.com/DemiCloud/DemiBase
include $(shell go mod download $(DEMIBASE) && go list -m -f '{{.Dir}}' $(DEMIBASE))/mk/release.mk
```

## Scope

New code enters DemiBase only when two apps already need it and it has no GUI or domain knowledge.
It is a library, not a framework.
