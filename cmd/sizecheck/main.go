// Command sizecheck reports the stripped size and linked modules of the
// repository's commands and warns when they grow against a git ref.
package main

import (
	"bytes"
	"cmp"
	"context"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	description = "sizecheck: report stripped binary size and linked modules of commands, warning on growth"
	usageLine   = "usage: sizecheck [-base REF] [-goos OS] [-goarch ARCH] [-tags TAGS] [-ldflags FLAGS] [-warn PCT] [package...]"
)

type options struct {
	base     string
	goos     string
	goarch   string
	tags     string
	ldflags  string
	warn     float64
	patterns []string
}

type command struct {
	name string // base name of the package directory
	rel  string // package directory relative to the current directory
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args, stdout)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "sizecheck: %v\n", err)
		return 2
	}
	// An interrupt stops the running command and still cleans up.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := check(ctx, opts, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "sizecheck: %v\n", err)
		return 1
	}
	return 0
}

func parseArgs(args []string, stdout io.Writer) (options, error) {
	var o options
	fset := flag.NewFlagSet("sizecheck", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	fset.StringVar(&o.base, "base", "", "compare against the git ref REF")
	fset.StringVar(&o.goos, "goos", "", "build for GOOS OS")
	fset.StringVar(&o.goarch, "goarch", "", "build for GOARCH ARCH")
	fset.StringVar(&o.tags, "tags", "", "build tags TAGS")
	fset.StringVar(&o.ldflags, "ldflags", "-s -w", "linker flags FLAGS")
	fset.Float64Var(&o.warn, "warn", 10, "warn when growth exceeds PCT percent")
	fset.Usage = func() { printHelp(fset, stdout) }
	if err := fset.Parse(args); err != nil {
		return options{}, err
	}
	o.patterns = fset.Args()
	return o, nil
}

func printHelp(fset *flag.FlagSet, w io.Writer) {
	fmt.Fprintln(w, description)
	fmt.Fprintln(w, usageLine)
	fset.VisitAll(func(f *flag.Flag) {
		line := fmt.Sprintf("  -%s  %s", f.Name, f.Usage)
		if f.DefValue != "" {
			line += fmt.Sprintf(" (default %q)", f.DefValue)
		}
		fmt.Fprintln(w, line)
	})
}

// check builds the commands at HEAD of the working tree and, when a base ref
// is given, at that ref, then prints the report to stdout.
func check(ctx context.Context, o options, stdout, stderr io.Writer) (err error) {
	tmp, err := os.MkdirTemp("", "sizecheck-")
	if err != nil {
		return err
	}
	defer func() {
		if rmErr := os.RemoveAll(tmp); rmErr != nil && err == nil {
			err = rmErr
		}
	}()

	cmds, err := findCommands(ctx, o, stderr)
	if err != nil {
		return err
	}

	headBins := make([]string, len(cmds))
	for i, c := range cmds {
		headBins[i] = filepath.Join(tmp, "head", strconv.Itoa(i), c.name)
		if err := buildBinary(ctx, "", c.rel, headBins[i], o); err != nil {
			return err
		}
	}

	comparing := false
	var baseRoot string
	if o.base != "" {
		sha, found := resolveRef(ctx, o.base)
		if !found {
			fmt.Fprintf(stdout, "sizecheck: base %s not found; not comparing\n", o.base)
		} else {
			prefix, perr := gitOut(ctx, "rev-parse", "--show-prefix")
			if perr != nil {
				return perr
			}
			wt := filepath.Join(tmp, "base")
			if _, aerr := gitOut(ctx, "worktree", "add", "--detach", wt, sha); aerr != nil {
				return aerr
			}
			defer func() {
				if _, rmErr := gitOut(context.WithoutCancel(ctx), "worktree", "remove", "--force", wt); rmErr != nil && err == nil {
					err = rmErr
				}
			}()
			comparing = true
			baseRoot = filepath.Join(wt, filepath.FromSlash(strings.TrimRight(prefix, "\n")))
		}
	}

	for i, c := range cmds {
		size, mods, err := measure(headBins[i])
		if err != nil {
			return err
		}
		if !comparing {
			fmt.Fprintln(stdout, sizeLine(c.name, size, len(mods)))
			continue
		}
		_, statErr := os.Stat(filepath.Join(baseRoot, c.rel))
		if errors.Is(statErr, fs.ErrNotExist) {
			fmt.Fprintln(stdout, sizeLine(c.name, size, len(mods))+" (new)")
			continue
		}
		if statErr != nil {
			return statErr
		}

		baseBin := filepath.Join(tmp, "base-bin", strconv.Itoa(i), c.name)
		if err := buildBinary(ctx, baseRoot, c.rel, baseBin, o); err != nil {
			fmt.Fprintf(stdout, "::warning::%s: base build failed\n", c.name)
			fmt.Fprintln(stdout, sizeLine(c.name, size, len(mods)))
			continue
		}
		baseSize, baseMods, err := measure(baseBin)
		if err != nil {
			return err
		}

		fmt.Fprintln(stdout, compareLine(c.name, size, baseSize))
		if w := growthWarning(c.name, pctChange(baseSize, size), o.warn); w != "" {
			fmt.Fprintln(stdout, w)
		}
		if added := newModules(baseMods, mods); len(added) > 0 {
			fmt.Fprintf(stdout, "new modules linked into %s:\n", c.name)
			for _, m := range added {
				fmt.Fprintf(stdout, "  %s\n", m)
			}
		}
	}
	return nil
}

// findCommands expands the package patterns with go list and returns the
// main packages found, sorted by relative directory.
func findCommands(ctx context.Context, o options, stderr io.Writer) ([]command, error) {
	patterns := o.patterns
	if len(patterns) == 0 {
		patterns = []string{"./cmd/*"}
	}
	args := []string{"list", "-e", "-f", `{{if eq .Name "main"}}{{.Dir}}{{end}}`}
	if o.tags != "" {
		args = append(args, "-tags", o.tags)
	}
	for _, p := range patterns {
		args = append(args, expandPattern(p))
	}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Env = toolEnv(o)
	cmd.Stderr = stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}

	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	root, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var cmds []command
	for line := range strings.SplitSeq(string(out), "\n") {
		dir := strings.TrimSpace(line)
		if dir == "" {
			continue
		}
		rel, err := relDir(root, dir)
		if err != nil {
			return nil, err
		}
		if seen[rel] {
			continue
		}
		seen[rel] = true
		cmds = append(cmds, command{name: filepath.Base(dir), rel: rel})
	}
	if len(cmds) == 0 {
		return nil, errors.New("no commands found")
	}
	slices.SortFunc(cmds, func(a, b command) int { return cmp.Compare(a.rel, b.rel) })
	return cmds, nil
}

func relDir(root, dir string) (string, error) {
	abs, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	return filepath.Rel(root, abs)
}

// buildBinary builds the package at ./rel inside dir (the current directory
// when empty) into out. Build output is included in the error.
func buildBinary(ctx context.Context, dir, rel, out string, o options) error {
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	args := []string{"build", "-trimpath"}
	if o.tags != "" {
		args = append(args, "-tags", o.tags)
	}
	args = append(args, "-ldflags", o.ldflags, "-o", out, "./"+filepath.ToSlash(rel))
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	cmd.Env = toolEnv(o, "CGO_ENABLED=0")
	msg, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("go build ./%s: %w\n%s", filepath.ToSlash(rel), err, bytes.TrimSpace(msg))
	}
	return nil
}

// measure returns the file size of a binary and the sorted paths of the
// modules it links.
func measure(path string) (int64, []string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, nil, err
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return 0, nil, fmt.Errorf("read build info of %s: %w", path, err)
	}
	mods := make([]string, 0, len(info.Deps))
	for _, d := range info.Deps {
		mods = append(mods, d.Path)
	}
	return fi.Size(), sortedUnique(mods), nil
}

// toolEnv returns the environment for a go command with GOOS and GOARCH set
// when requested, plus any extra variables.
func toolEnv(o options, extra ...string) []string {
	env := append(os.Environ(), extra...)
	if o.goos != "" {
		env = append(env, "GOOS="+o.goos)
	}
	if o.goarch != "" {
		env = append(env, "GOARCH="+o.goarch)
	}
	return env
}

// resolveRef returns the commit a ref names, and false if it names none.
func resolveRef(ctx context.Context, ref string) (string, bool) {
	sha, err := gitOut(ctx, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(sha), true
}

func gitOut(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return "", fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(ee.Stderr))
		}
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return string(out), nil
}

// expandPattern turns a trailing "/*" into "/..." so go list recurses.
func expandPattern(p string) string {
	if dir, ok := strings.CutSuffix(p, "/*"); ok {
		return dir + "/..."
	}
	return p
}

// pctChange returns the percentage change from base to size, or 0 when base
// is empty.
func pctChange(base, size int64) float64 {
	if base == 0 {
		return 0
	}
	return float64(size-base) * 100 / float64(base)
}

func sizeLine(name string, size int64, mods int) string {
	return fmt.Sprintf("%s: %d bytes, %d linked modules", name, size, mods)
}

func compareLine(name string, size, base int64) string {
	return fmt.Sprintf("%s: %d bytes (base %d, %+.1f%%)", name, size, base, pctChange(base, size))
}

// growthWarning returns a warning when pct exceeds warn, or "" otherwise.
func growthWarning(name string, pct, warn float64) string {
	if pct <= warn {
		return ""
	}
	return fmt.Sprintf("::warning::%s grew %.1f%% (threshold %g%%)", name, pct, warn)
}

// newModules returns the sorted modules in head that base does not contain.
func newModules(base, head []string) []string {
	have := make(map[string]bool, len(base))
	for _, m := range base {
		have[m] = true
	}
	var added []string
	for _, m := range head {
		if !have[m] {
			added = append(added, m)
		}
	}
	return sortedUnique(added)
}

// sortedUnique returns a sorted copy of paths without duplicates.
func sortedUnique(paths []string) []string {
	s := slices.Clone(paths)
	slices.Sort(s)
	return slices.Compact(s)
}
