// Command skilltrail reviews agent skill packages without running their contents.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const version = "v1.0.0"

const usage = `skilltrail ` + version + `  ·  Review AI skills before you install them

  skilltrail [scan] [--json] [--offline] [PATH ...]
  skilltrail --installed [--json] [--offline]
  skilltrail --version [--json]
  skilltrail update --check [--json]

Search PATH (default .) for SKILL.md bundles. A manifest includes its
siblings. A single script, a .skill archive or a .zip also works.
Use -- before a path beginning with a dash. Nothing is executed.

  --installed  Check common user skill folders under your home directory
  --json       Print one JSON document and skip automatic update checks
  --offline    Skip the terminal's daily release check
  --help       Show this help

Exit codes for scans
  0  No rule matched     1  Review findings     2  Incomplete or invalid
`

type finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Title    string `json:"title"`
	Advice   string `json:"advice"`
	Encoding string `json:"encoding,omitempty"`
}

type problem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

type report struct {
	Schema   int       `json:"schema_version"`
	Version  string    `json:"version"`
	Status   string    `json:"status"`
	Skills   int       `json:"skills"`
	Files    int       `json:"files"`
	Media    int       `json:"media_files"`
	Findings []finding `json:"findings"`
	Errors   []problem `json:"errors"`
}

func (r *report) problem(path, message string) {
	r.Errors = append(r.Errors, problem{path, message})
}

func (r *report) finish() int {
	switch {
	case len(r.Errors) > 0:
		r.Status = "incomplete"
		return 2
	case len(r.Findings) > 0:
		r.Status = "review"
		return 1
	default:
		r.Status = "clean"
		return 0
	}
}

func (r report) print(out io.Writer) {
	fmt.Fprintln(out, "skilltrail", r.Version)
	for _, f := range r.Findings {
		fmt.Fprintf(out, "\n%-6s %s  %s:%d\n", strings.ToUpper(f.Severity), f.ID, quotePath(f.Path), f.Line)
		fmt.Fprint(out, "  ", f.Title)
		if f.Encoding != "" {
			fmt.Fprintf(out, " (%s)", f.Encoding)
		}
		fmt.Fprintln(out, "\n  "+f.Advice)
	}
	for _, e := range r.Errors {
		fmt.Fprintf(out, "\nERROR  %s  %s\n", quotePath(e.Path), e.Message)
	}
	if r.Media != 0 {
		fmt.Fprintf(out, "\n%s identified by type only (images or fonts).\n", count(r.Media, "file"))
	}
	fmt.Fprintf(out, "\n%s  ·  %s  ·  %s  ·  %s\n",
		strings.ToUpper(r.Status), count(r.Skills, "skill"), count(r.Files, "file"), count(len(r.Findings), "finding"))
}

func count(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

func quotePath(path string) string {
	// A filename can contain terminal escapes, newlines or a CI logging command.
	return strings.ReplaceAll(strconv.QuoteToASCII(path), "##[", `\x23#[`)
}

func writeJSON(out io.Writer, v any) int {
	data, err := json.Marshal(v)
	if err != nil {
		return 2
	}
	_, err = fmt.Fprintln(out, strings.ReplaceAll(string(data), "##[", `\u0023#[`))
	if err != nil {
		return 2
	}
	return 0
}

func installedPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var paths []string
	for _, dir := range []string{".agents", ".claude", ".codex", ".copilot", ".cursor", ".gemini", ".openclaw", ".openclaw/workspace"} {
		path := filepath.Join(home, dir, "skills")
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			paths = append(paths, path)
		}
	}
	return paths
}

func run(args []string, out, stderr io.Writer, terminal bool) int {
	var paths []string
	var machine, offline, installed, showVersion, update, check, invalid, scanning bool
parse:
	for i, arg := range args {
		switch arg {
		case "-h", "--help", "help":
			fmt.Fprint(out, usage)
			return 0
		case "--":
			paths = append(paths, args[i+1:]...)
			break parse
		case "--json":
			machine = true
		case "--offline":
			offline = true
		case "--installed":
			installed = true
		case "-v", "--version", "version":
			showVersion = true
		case "update":
			update = true
		case "--check":
			check = true
		case "scan":
			invalid = invalid || i != 0
			scanning = true
		default:
			if strings.HasPrefix(arg, "-") || arg == "" {
				invalid = true
			} else {
				paths = append(paths, arg)
			}
		}
	}
	if invalid || update != check || (update && (showVersion || offline)) ||
		((update || showVersion) && (scanning || installed || len(paths) != 0)) || (installed && len(paths) != 0) {
		if machine {
			writeJSON(out, map[string]string{"error": "invalid arguments, see skilltrail --help"})
		} else {
			fmt.Fprintln(stderr, "Invalid arguments. See skilltrail --help.")
		}
		return 2
	}
	if showVersion {
		if machine {
			return writeJSON(out, map[string]string{"version": version})
		}
		fmt.Fprintln(out, "skilltrail", version)
		return 0
	}
	if update {
		return checkUpdate(out, stderr, machine)
	}
	if installed {
		paths = installedPaths()
	} else if len(paths) == 0 {
		paths = []string{"."}
	}
	r := scan(paths)
	code := r.finish()
	if machine {
		if writeJSON(out, r) != 0 {
			return 2
		}
	} else {
		r.print(out)
		if terminal && !offline && os.Getenv("CI") == "" && os.Getenv("SKILLTRAIL_NO_UPDATE_CHECK") == "" {
			notifyUpdate(stderr)
		}
	}
	return code
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, isTerminal(os.Stdout) && isTerminal(os.Stderr)))
}
