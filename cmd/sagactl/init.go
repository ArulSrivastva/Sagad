package main

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

//go:embed templates
var starterTemplates embed.FS

// starterScripts lists the files written by `sagactl init`, in output order.
var starterScripts = []string{"probe.sh", "control_probe.sh", "act.sh", "undo.sh", "reset.sh"}

func newInitCmd() *cobra.Command {
	var template, dir string
	var force bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Scaffold starter probe, act, undo, and canary scripts for verify and score",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := writeStarterScripts(template, dir, force)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			for _, p := range paths {
				_, _ = fmt.Fprintf(out, "WROTE %s\n", p)
			}
			_, _ = fmt.Fprintf(out, "Next: edit the scripts, export the variables named at the top of each, then run:\n"+
				"  sagactl verify --probe %[1]q --control-probe %[2]q --act %[3]q --undo %[4]q\n",
				scriptArg(dir, "probe.sh"), scriptArg(dir, "control_probe.sh"),
				scriptArg(dir, "act.sh"), scriptArg(dir, "undo.sh"))
			return nil
		},
	}

	cmd.Flags().StringVar(&template, "template", "http", "Starter template: http or postgres")
	cmd.Flags().StringVar(&dir, "dir", ".", "Directory to write the scripts into")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing files")
	return cmd
}

// scriptArg returns a command the platform shell can execute. On Windows,
// cmd cannot run .sh files directly, so they are passed to bash.
func scriptArg(dir, name string) string {
	p := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		return "bash " + filepath.ToSlash(p)
	}
	if !filepath.IsAbs(p) {
		p = "." + string(filepath.Separator) + p
	}
	if strings.ContainsAny(p, " \t\"'$`;&|()<>*?") {
		p = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
	}
	return p
}

// writeStarterScripts checks every destination before writing any of them, so
// a conflict never leaves a half-scaffolded directory behind.
func writeStarterScripts(template, dir string, force bool) ([]string, error) {
	if template != "http" && template != "postgres" {
		return nil, fmt.Errorf("unknown --template %q (want http or postgres)", template)
	}
	if dir == "" {
		return nil, errors.New("--dir must not be empty")
	}

	paths := make([]string, len(starterScripts))
	for i, name := range starterScripts {
		paths[i] = filepath.Join(dir, name)
		info, err := os.Lstat(paths[i])
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, fmt.Errorf("inspect %s: %w", paths[i], err)
		case info.IsDir():
			return nil, fmt.Errorf("%s is a directory", paths[i])
		case !force:
			return nil, fmt.Errorf("%s already exists (use --force to overwrite)", paths[i])
		}
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create %s: %w", dir, err)
	}
	for i, name := range starterScripts {
		body, err := starterTemplates.ReadFile(path.Join("templates", template, name))
		if err != nil {
			return nil, fmt.Errorf("load template %s: %w", name, err)
		}
		if err := writeExecutable(paths[i], body, force); err != nil {
			return nil, err
		}
	}
	return paths, nil
}

func writeExecutable(p string, body []byte, force bool) (err error) {
	// Remove first: this replaces a symlink itself instead of writing through it.
	if force {
		if rmErr := os.Remove(p); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			return fmt.Errorf("replace %s: %w", p, rmErr)
		}
	}
	f, err := os.OpenFile(filepath.Clean(p), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", p, err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	if _, err := f.Write(body); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	// Chmod after create so the executable bit does not depend on the umask.
	if err := f.Chmod(0o750); err != nil { //nolint:gosec // G302: scripts must be executable
		return fmt.Errorf("chmod %s: %w", p, err)
	}
	return nil
}
